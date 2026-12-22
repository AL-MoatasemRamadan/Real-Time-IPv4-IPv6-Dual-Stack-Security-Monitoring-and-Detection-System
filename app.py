import asyncio
import hmac
import os
import secrets
import sqlite3
import subprocess
import threading
import time
from collections import defaultdict
from datetime import datetime

import netifaces
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit

app = Flask(__name__)

# ====== Flask secret key ======
# Read from an environment variable first (recommended for production).
# If it isn't set, generate a random key for this run instead of using a
# fixed fallback string, so the app never ships with a predictable secret:
#   export FLASK_SECRET_KEY="<a long random string>"
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY') or secrets.token_hex(32)

# async_mode='threading' is important: it matches the capture thread model used below.
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# ====== Access control (Security Requirement E, Chapter 3: Simple access control) ======
# Credentials are read from environment variables first (recommended for security).
# A default is provided only as a fallback for quick local development/demo use.
# ALWAYS override these before any real/public deployment:
#   export DASHBOARD_USERNAME="engineer"
#   export DASHBOARD_PASSWORD="StrongPassword2026!"
DASHBOARD_USERNAME = os.environ.get('DASHBOARD_USERNAME', 'admin')
DASHBOARD_PASSWORD = os.environ.get('DASHBOARD_PASSWORD', 'ChangeThisPassword!2026')

if not os.environ.get('DASHBOARD_PASSWORD'):
    print("WARNING: DASHBOARD_PASSWORD is not set; using the built-in development "
          "default. Set a strong DASHBOARD_PASSWORD environment variable before "
          "any real or public deployment.")


def check_auth(username, password):
    """Timing-safe comparison (hmac.compare_digest) to avoid timing-attack leakage."""
    return (
        hmac.compare_digest(username or '', DASHBOARD_USERNAME) and
        hmac.compare_digest(password or '', DASHBOARD_PASSWORD)
    )


def _auth_challenge():
    return (
        'Authentication required to access the security dashboard.',
        401,
        {'WWW-Authenticate': 'Basic realm="Dual-Stack Security Monitor"'}
    )


@app.before_request
def require_login():
    """Applied to every page and API endpoint automatically, before any other handling (HTTP Basic Auth)."""
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        return _auth_challenge()
# =======================================================================================

# ====== Settings you may want to adjust ======
# Allowed router addresses (put the real link-local address of Core-RTR here).
# Find it on the router with: show ipv6 interface brief
ALLOWED_ROUTERS = {'fe80::1', '2001:db8:cafe:100::1'}

# Capture filter: restricted to the lab's own address ranges (IPv4 10.0.1.0/24 and
# IPv6 2001:db8:cafe:100::/64). Excludes unrelated backend traffic (SSH, dashboard
# updates) that isn't part of the monitored lab.
LAB_BPF = '(ip and net 10.0.1.0/24) or (ip6 and (icmp6 or net 2001:db8:cafe:100::/64))'

ALERT_COOLDOWN = 10     # seconds: the same alert won't repeat before this interval
EMIT_INTERVAL = 0.3     # maximum rate at which updates are pushed to the browser
SNAPSHOT_INTERVAL = 5   # seconds: how often a statistics snapshot is recorded in the database (for historical/forensic analysis)

# SQLite database for persistent storage of alerts and statistics (meets the report's storage requirement)
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'security_monitor.db')
# ==============================================

lock = threading.Lock()
last_alert_time = {}

# Table mapping an IPv6 address to the last MAC address seen claiming it
# (used to detect NDP Spoofing by comparing against the actual history).
# Updated only on detection, and read/written under lock.
ndp_table = {}

network_data = {
    'stats': {
        'total_packets': 0,
        'ipv4_count': 0,
        'ipv6_count': 0,
        'attack_count': 0,
        'bandwidth': 0
    },
    'alerts': [],
    'top_talkers': defaultdict(int),
    'protocol_distribution': {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'ICMPv6': 0, 'Other': 0}
}

# ====== Database (SQLite) ======
# A lock separate from the main one, so packet processing never stalls waiting on disk writes.
db_lock = threading.Lock()
db_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_next_alert_id = 1   # updated automatically from load_alerts_from_db() on startup

# Allowed review states for an alert (Idea 1: full log + engineer review)
ALERT_STATUSES = ('unreviewed', 'confirmed_threat', 'false_positive')


def init_db():
    """Creates the alerts and stats_history tables if they don't exist, and migrates an older database that has no status column."""
    with db_lock:
        db_conn.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source TEXT,
                target TEXT,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'unreviewed'
            )
        ''')
        # Migration: if the database was created by an earlier version without a status
        # column, add it now instead of deleting existing data.
        cols = [row[1] for row in db_conn.execute('PRAGMA table_info(alerts)').fetchall()]
        if 'status' not in cols:
            db_conn.execute("ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'unreviewed'")

        db_conn.execute('''
            CREATE TABLE IF NOT EXISTS stats_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                total_packets INTEGER,
                ipv4_count INTEGER,
                ipv6_count INTEGER,
                attack_count INTEGER
            )
        ''')
        db_conn.commit()


def save_alert_to_db(alert):
    """Persists a single alert to the database."""
    try:
        with db_lock:
            db_conn.execute(
                'INSERT INTO alerts (timestamp, type, severity, source, target, description, status) '
                'VALUES (?, ?, ?, ?, ?, ?, ?)',
                (alert['timestamp'], alert['type'], alert['severity'],
                 alert['source'], alert['target'], alert['description'],
                 alert.get('status', 'unreviewed'))
            )
            db_conn.commit()
    except Exception as e:
        print(f"DB alert save error: {e}")


def load_alerts_from_db(limit=500):
    """Loads the most recently stored alerts when the app starts, so they aren't lost after a restart."""
    global _next_alert_id
    try:
        with db_lock:
            cur = db_conn.execute(
                'SELECT id, timestamp, type, severity, source, target, description, status '
                'FROM alerts ORDER BY id DESC LIMIT ?',
                (limit,)
            )
            rows = cur.fetchall()

        rows = list(reversed(rows))  # oldest to newest (same order they were originally added)
        for row in rows:
            network_data['alerts'].append({
                'id': row[0],
                'timestamp': row[1],
                'type': row[2],
                'severity': row[3],
                'source': row[4],
                'target': row[5],
                'description': row[6],
                'status': row[7]
            })
        if rows:
            network_data['stats']['attack_count'] = len(network_data['alerts'])
            _next_alert_id = rows[-1][0] + 1
    except Exception as e:
        print(f"DB alert load error: {e}")


def save_stats_snapshot(stats):
    """Records a periodic statistics snapshot (for historical display and before/after-attack comparison)."""
    try:
        with db_lock:
            db_conn.execute(
                'INSERT INTO stats_history (timestamp, total_packets, ipv4_count, ipv6_count, attack_count) '
                'VALUES (?, ?, ?, ?, ?)',
                (datetime.now().isoformat(), stats['total_packets'], stats['ipv4_count'],
                 stats['ipv6_count'], stats['attack_count'])
            )
            db_conn.commit()
    except Exception as e:
        print(f"DB stats snapshot error: {e}")
# =======================================


def add_alert(alert_type, severity, source, target, description):
    """Creates an alert while suppressing rapid repeats, and persists it to the database. Returns the alert or None."""
    global _next_alert_id
    key = (alert_type, source, target)
    now = time.time()
    with lock:
        if now - last_alert_time.get(key, 0) < ALERT_COOLDOWN:
            return None
        last_alert_time[key] = now
        alert_id = _next_alert_id
        _next_alert_id += 1
        alert = {
            'id': alert_id,
            'timestamp': datetime.now().isoformat(),
            'type': alert_type,
            'severity': severity,
            'source': source,
            'target': target,
            'description': description,
            'status': 'unreviewed'
        }
        network_data['alerts'].append(alert)
        del network_data['alerts'][:-500]
        network_data['stats']['attack_count'] += 1
    save_alert_to_db(alert)
    socketio.emit('new_alert', alert)
    return alert


class PacketMonitor:
    def __init__(self, interface='any'):
        self.interface = interface
        self.thread = None
        self.stop_event = threading.Event()
        self.capture = None
        self.last_error = None
        self.started_at = None
        self._last_emit = 0
        self._last_snapshot = 0

    @property
    def running(self):
        return bool(self.thread and self.thread.is_alive() and not self.stop_event.is_set())

    def start_capture(self):
        if self.running:
            return
        self.stop_event = threading.Event()   # a dedicated event per capture (prevents duplicate threads)
        self.last_error = None
        self.started_at = time.time()
        self.thread = threading.Thread(
            target=self._capture_thread,
            args=(self.stop_event, self.interface),
            daemon=True
        )
        self.thread.start()

    def stop_capture(self):
        self.stop_event.set()
        cap = self.capture
        if cap is not None:
            try:
                cap.close()
            except Exception:
                pass

    def _capture_thread(self, stop_event, interface):
        # This line is the well-known fix: pyshark needs its own event loop inside any
        # thread other than the main one.
        asyncio.set_event_loop(asyncio.new_event_loop())

        capture = None
        try:
            import pyshark
            capture = pyshark.LiveCapture(
                interface=interface,
                bpf_filter=LAB_BPF
            )
            self.capture = capture
            for packet in capture.sniff_continuously():
                if stop_event.is_set():
                    break
                self._process_packet(packet)
        except Exception as e:
            if not stop_event.is_set():
                self.last_error = str(e)
                print(f"Capture error: {e}")
        finally:
            try:
                if capture is not None:
                    capture.close()
            except Exception:
                pass

    def _process_packet(self, packet):
        try:
            src_ip = None
            with lock:
                stats = network_data['stats']
                stats['total_packets'] += 1

                if hasattr(packet, 'ip'):
                    stats['ipv4_count'] += 1
                    src_ip = packet.ip.src
                elif hasattr(packet, 'ipv6'):
                    stats['ipv6_count'] += 1
                    src_ip = packet.ipv6.src

                if src_ip:
                    network_data['top_talkers'][src_ip] += 1
                self._update_protocol_stats(packet)
                snapshot = dict(network_data['stats'])

            # Detection runs outside the main lock, because it calls add_alert, which
            # takes the lock itself.
            if hasattr(packet, 'icmpv6'):
                self._detect_ipv6_attacks(packet)

            now = time.time()
            if now - self._last_emit >= EMIT_INTERVAL:
                self._last_emit = now
                socketio.emit('packet_update', snapshot)

            if now - self._last_snapshot >= SNAPSHOT_INTERVAL:
                self._last_snapshot = now
                save_stats_snapshot(snapshot)

        except Exception as e:
            print(f"Packet processing error: {e}")

    def _detect_ipv6_attacks(self, packet):
        try:
            icmp_type = int(packet.icmpv6.type)
        except Exception:
            return

        src_ip = packet.ipv6.src if hasattr(packet, 'ipv6') else 'unknown'
        # The actual sender MAC address (from the Ethernet frame), more reliable than
        # the optional NDP fields.
        src_mac = packet.eth.src if hasattr(packet, 'eth') else None

        if icmp_type == 136:  # Neighbor Advertisement
            target = None
            for attr in ('nd_na_target_address', 'na_target', 'target_address'):
                if hasattr(packet.icmpv6, attr):
                    target = getattr(packet.icmpv6, attr)
                    break

            if not target or not src_mac:
                return  # Can't compare safely, so don't raise a spurious alert

            with lock:
                prev_mac = ndp_table.get(target)
                if prev_mac is None:
                    # First time we see this address: record it as the baseline, not an attack.
                    ndp_table[target] = src_mac
                    is_mismatch = False
                elif prev_mac != src_mac:
                    # The same address is now claimed by a different MAC than previously
                    # observed: this is the actual spoofing.
                    ndp_table[target] = src_mac
                    is_mismatch = True
                else:
                    is_mismatch = False

            if is_mismatch:
                add_alert(
                    'ndp_spoofing', 'high', src_ip, target,
                    f'NDP Spoofing suspected: {target} was previously {prev_mac}, now claimed by {src_mac}'
                )

        elif icmp_type == 134:  # Router Advertisement
            if src_ip not in ALLOWED_ROUTERS:
                add_alert(
                    'rogue_router', 'critical', src_ip, 'network',
                    f'Rogue Router Advertisement from {src_ip}'
                )

    def _update_protocol_stats(self, packet):
        dist = network_data['protocol_distribution']
        if hasattr(packet, 'tcp'):
            dist['TCP'] += 1
        elif hasattr(packet, 'udp'):
            dist['UDP'] += 1
        elif hasattr(packet, 'icmp'):
            dist['ICMP'] += 1
        elif hasattr(packet, 'icmpv6'):
            dist['ICMPv6'] += 1
        else:
            dist['Other'] += 1


# ====== Initialize the database and load past alerts before starting any capture ======
init_db()
load_alerts_from_db()

monitor = PacketMonitor()


@app.route('/')
def dashboard():
    return render_template('index.html')


@app.route('/api/stats')
def get_stats():
    with lock:
        return jsonify(dict(network_data['stats']))


@app.route('/api/alerts')
def get_alerts():
    limit = request.args.get('limit', 50, type=int)
    with lock:
        return jsonify(list(reversed(network_data['alerts']))[:limit])   # newest first


@app.route('/api/top_talkers')
def get_top_talkers():
    with lock:
        top_10 = dict(sorted(network_data['top_talkers'].items(),
                             key=lambda x: x[1], reverse=True)[:10])
    return jsonify(top_10)


@app.route('/api/protocols')
def get_protocols():
    with lock:
        return jsonify(dict(network_data['protocol_distribution']))


@app.route('/api/status')
def get_status():
    uptime = int(time.time() - monitor.started_at) if monitor.running and monitor.started_at else 0
    return jsonify({
        'running': monitor.running,
        'interface': monitor.interface,
        'error': monitor.last_error,
        'uptime': uptime
    })


@app.route('/api/start_monitor', methods=['POST'])
def start_monitor():
    body = request.get_json(silent=True) or {}
    interface = body.get('interface', 'any')

    if monitor.running:
        return jsonify({'status': 'already running', 'interface': monitor.interface})

    monitor.interface = interface
    monitor.start_capture()
    time.sleep(1.5)   # if tshark or permissions fail, we'll know within a few moments

    if monitor.last_error:
        return jsonify({'status': 'error', 'error': monitor.last_error}), 500
    return jsonify({'status': 'started', 'interface': interface})


@app.route('/api/stop_monitor', methods=['POST'])
def stop_monitor():
    monitor.stop_capture()
    return jsonify({'status': 'stopped'})


@app.route('/api/interfaces')
def get_interfaces():
    return jsonify(['any'] + netifaces.interfaces())


def pick_iface():
    if monitor.interface and monitor.interface != 'any':
        return monitor.interface
    for name in netifaces.interfaces():
        if name != 'lo':
            return name
    return 'lo'


SEND_ATTACK_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'send_attack.py')


@app.route('/api/test_attack/<attack_type>', methods=['POST'])
def test_attack(attack_type):
    """Sends a test packet on the same interface being monitored (lab-only).

    The actual send happens in a separate subprocess (send_attack.py), invoked via
    sudo and running under the system Python, because sending a raw Ethernet frame
    (sendp) requires CAP_NET_RAW, a privilege that could not be granted directly to
    the venv's own Python binary in this environment.
    """
    if attack_type not in ('ndp_spoofing', 'rogue_router'):
        return jsonify({'success': False, 'error': 'Unknown attack type'})

    iface = pick_iface()
    try:
        result = subprocess.run(
            ['sudo', '-n', '/usr/bin/python3', SEND_ATTACK_SCRIPT, attack_type, iface],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            return jsonify({'success': True, 'message': f'{attack_type} sent on {iface}'})
        else:
            error_msg = result.stderr.strip() or result.stdout.strip() or 'send_attack.py failed'
            return jsonify({'success': False, 'error': error_msg})
    except subprocess.TimeoutExpired:
        return jsonify({'success': False, 'error': 'send_attack.py timed out'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/history')
def get_history():
    """Returns the historical statistics snapshots stored in the database (for forensic analysis / before-and-after-attack comparison)."""
    limit = request.args.get('limit', 200, type=int)
    with db_lock:
        cur = db_conn.execute(
            'SELECT timestamp, total_packets, ipv4_count, ipv6_count, attack_count '
            'FROM stats_history ORDER BY id DESC LIMIT ?',
            (limit,)
        )
        rows = cur.fetchall()
    rows = list(reversed(rows))  # oldest first, suitable for plotting on a timeline
    return jsonify([
        {
            'timestamp': r[0],
            'total_packets': r[1],
            'ipv4_count': r[2],
            'ipv6_count': r[3],
            'attack_count': r[4]
        }
        for r in rows
    ])


@app.route('/api/alerts/history')
def get_alerts_history():
    """Returns the full alert log from the database (not just the last 500 kept in memory), with each alert's review status."""
    limit = request.args.get('limit', 1000, type=int)
    with db_lock:
        cur = db_conn.execute(
            'SELECT id, timestamp, type, severity, source, target, description, status '
            'FROM alerts ORDER BY id DESC LIMIT ?',
            (limit,)
        )
        rows = cur.fetchall()
    return jsonify([
        {
            'id': r[0],
            'timestamp': r[1],
            'type': r[2],
            'severity': r[3],
            'source': r[4],
            'target': r[5],
            'description': r[6],
            'status': r[7]
        }
        for r in rows
    ])


@app.route('/api/alerts/<int:alert_id>/review', methods=['PATCH'])
def review_alert(alert_id):
    """Updates the engineer's review status for a given alert: confirmed_threat, false_positive, or unreviewed."""
    body = request.get_json(silent=True) or {}
    status = body.get('status')
    if status not in ALERT_STATUSES:
        return jsonify({'status': 'error', 'error': 'invalid status value'}), 400

    try:
        with db_lock:
            cur = db_conn.execute('UPDATE alerts SET status = ? WHERE id = ?', (status, alert_id))
            db_conn.commit()
            if cur.rowcount == 0:
                return jsonify({'status': 'error', 'error': 'alert not found'}), 404
    except Exception as e:
        return jsonify({'status': 'error', 'error': str(e)}), 500

    # Also update the live in-memory copy, if it's still among the last 500 alerts.
    with lock:
        for a in network_data['alerts']:
            if a['id'] == alert_id:
                a['status'] = status
                break

    return jsonify({'status': 'updated', 'id': alert_id, 'new_status': status})


@app.route('/api/db/clear', methods=['POST'])
def clear_db():
    """Deletes all permanently stored records (alerts + statistics history). Separate from /api/reset."""
    global _next_alert_id
    try:
        with db_lock:
            db_conn.execute('DELETE FROM alerts')
            db_conn.execute('DELETE FROM stats_history')
            db_conn.commit()
        _next_alert_id = 1
        return jsonify({'status': 'db cleared'})
    except Exception as e:
        return jsonify({'status': 'error', 'error': str(e)}), 500


@app.route('/api/reset', methods=['POST'])
def api_reset():
    """Resets only the current live view (the screen). Does not touch the permanent database, so the historical log remains available."""
    with lock:
        network_data['stats'].update(total_packets=0, ipv4_count=0, ipv6_count=0, attack_count=0)
        network_data['alerts'].clear()
        network_data['top_talkers'].clear()
        for k in network_data['protocol_distribution']:
            network_data['protocol_distribution'][k] = 0
        ndp_table.clear()
        last_alert_time.clear()
    return jsonify({'status': 'reset'})


@socketio.on('connect')
def handle_connect():
    # Same credentials (the browser sends them automatically with every request to
    # the same realm after the first successful login).
    auth = request.authorization
    if not auth or not check_auth(auth.username, auth.password):
        print('Rejected unauthenticated Socket.IO connection attempt')
        return False  # reject the connection before it's established
    print('Client connected')
    emit('connected', {'message': 'Connected to security monitor'})


@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')


if __name__ == '__main__':
    print("🚀 Dual-Stack Security Monitor Starting...")
    print("🌐 Dashboard: http://localhost:5050")
    # debug=False is important: the reloader would run the program twice and break capture.
    socketio.run(app, host='0.0.0.0', port=5050, debug=False,
                 allow_unsafe_werkzeug=True)
