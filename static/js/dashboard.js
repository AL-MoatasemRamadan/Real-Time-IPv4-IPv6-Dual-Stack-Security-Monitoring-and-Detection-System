const socket = io();

let trafficChart, protocolChart;
let isMonitoring = false;
let latest = null;      // latest stats received from the server
let prev = null;        // latest stats that were plotted
let startedAt = null;   // used to calculate uptime

function initCharts() {
    const trafficCtx = document.getElementById('trafficChart').getContext('2d');
    trafficChart = new Chart(trafficCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [
                {
                    label: 'IPv4 (pkt/s)',
                    data: [],
                    borderColor: 'rgb(54, 162, 235)',
                    backgroundColor: 'rgba(54, 162, 235, 0.2)',
                    tension: 0.4
                },
                {
                    label: 'IPv6 (pkt/s)',
                    data: [],
                    borderColor: 'rgb(255, 99, 132)',
                    backgroundColor: 'rgba(255, 99, 132, 0.2)',
                    tension: 0.4
                }
            ]
        },
        options: {
            responsive: true,
            animation: false,
            plugins: {
                legend: { position: 'top' },
                title: { display: true, text: 'Live Traffic' }
            },
            scales: { y: { beginAtZero: true } }
        }
    });

    const protocolCtx = document.getElementById('protocolChart').getContext('2d');
    protocolChart = new Chart(protocolCtx, {
        type: 'doughnut',
        data: {
            labels: ['TCP', 'UDP', 'ICMP', 'ICMPv6', 'Other'],
            datasets: [{
                data: [0, 0, 0, 0, 0],
                backgroundColor: ['#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF']
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: { position: 'right' },
                title: { display: true, text: 'Protocol Distribution' }
            }
        }
    });
}

// Updates the counters only (called on every update from the server)
function updateCounters(data) {
    latest = data;
    document.getElementById('totalPackets').textContent = data.total_packets.toLocaleString();
    document.getElementById('ipv4Count').textContent = data.ipv4_count.toLocaleString();
    document.getElementById('ipv6Count').textContent = data.ipv6_count.toLocaleString();
    document.getElementById('attackCount').textContent = data.attack_count;
    document.getElementById('lastUpdate').textContent = new Date().toLocaleTimeString();
}

// Plots a new data point every two seconds (the packet rate, not the cumulative count)
function sampleChart() {
    if (!latest) return;
    if (prev) {
        const dv4 = Math.max(0, latest.ipv4_count - prev.ipv4_count) / 2;
        const dv6 = Math.max(0, latest.ipv6_count - prev.ipv6_count) / 2;

        if (trafficChart.data.labels.length >= 30) {
            trafficChart.data.labels.shift();
            trafficChart.data.datasets[0].data.shift();
            trafficChart.data.datasets[1].data.shift();
        }
        trafficChart.data.labels.push(new Date().toLocaleTimeString());
        trafficChart.data.datasets[0].data.push(dv4);
        trafficChart.data.datasets[1].data.push(dv6);
        trafficChart.update();

        const trend = document.querySelector('.stat-trend');
        if (trend) trend.textContent = `+${(dv4 + dv6).toFixed(1)}/sec`;
    }
    prev = { ipv4_count: latest.ipv4_count, ipv6_count: latest.ipv6_count };
}

function updateAlerts(alerts) {
    const alertsList = document.getElementById('alertsList');
    alertsList.innerHTML = '';

    if (alerts.length === 0) {
        alertsList.innerHTML = '<p>No alerts detected.</p>';
        return;
    }

    // The server sends the newest alerts first
    alerts.slice(0, 10).forEach(alert => {
        const alertEl = document.createElement('div');
        alertEl.className = `alert-item alert-${alert.severity}`;
        alertEl.innerHTML = `
            <div class="alert-header">
                <span class="alert-type">${alert.type.toUpperCase()}</span>
                <span class="alert-time">${new Date(alert.timestamp).toLocaleTimeString()}</span>
            </div>
            <div class="alert-body">
                <strong>Source:</strong> ${alert.source}<br>
                <strong>Target:</strong> ${alert.target}<br>
                ${alert.description}
            </div>
        `;
        alertsList.appendChild(alertEl);
    });
}

function updateProtocols(data) {
    protocolChart.data.datasets[0].data = protocolChart.data.labels.map(l => data[l] || 0);
    protocolChart.update();
}

async function fetchAllData() {
    try {
        const [stats, alerts, protocols] = await Promise.all([
            fetch('/api/stats').then(r => r.json()),
            fetch('/api/alerts?limit=10').then(r => r.json()),
            fetch('/api/protocols').then(r => r.json())
        ]);

        updateCounters(stats);
        updateAlerts(alerts);
        updateProtocols(protocols);
    } catch (error) {
        console.error('Error fetching data:', error);
    }
}

function setMonitoringUI(running) {
    isMonitoring = running;
    const btn = document.getElementById('monitorBtn');
    btn.textContent = running ? 'Stop Monitoring' : 'Start Monitoring';
    btn.className = running ? 'btn-stop' : 'btn-start';
    document.getElementById('monitoringStatus').textContent = running ? 'Running' : 'Stopped';
    document.getElementById('activeMonitoring').textContent = running ? 'Yes' : 'No';
    if (!running) {
        startedAt = null;
        document.getElementById('uptime').textContent = '00:00:00';
    }
}

async function syncStatus() {
    try {
        const s = await fetch('/api/status').then(r => r.json());
        setMonitoringUI(s.running);
        if (s.running) startedAt = Date.now() - s.uptime * 1000;
    } catch (e) { /* ignore */ }
}

async function toggleMonitoring() {
    if (!isMonitoring) {
        const iface = document.getElementById('interfaceSelect').value;
        try {
            const response = await fetch('/api/start_monitor', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ interface: iface })
            });
            const result = await response.json();

            if (response.ok) {
                setMonitoringUI(true);
                startedAt = Date.now();
                showNotification('Monitoring started on ' + iface, 'success');
            } else {
                showNotification('Failed: ' + (result.error || 'unknown error'), 'error');
            }
        } catch (e) {
            showNotification('Failed to reach server', 'error');
        }
    } else {
        await fetch('/api/stop_monitor', { method: 'POST' });
        setMonitoringUI(false);
        showNotification('Monitoring stopped', 'info');
    }
}

async function simulateAttack(type) {
    const response = await fetch(`/api/test_attack/${type}`, { method: 'POST' });
    const result = await response.json();

    if (result.success) {
        showNotification(`${type} attack simulated`, 'warning');
    } else {
        showNotification(`Failed: ${result.error}`, 'error');
    }
}

async function resetCounters() {
    const ok = confirm(
        'This clears the live counters, the live alert view, top talkers, protocol stats, ' +
        'and the NDP baseline table. It does NOT touch the permanent SQLite history ' +
        '(alerts/history remain available there). Continue?'
    );
    if (!ok) return;

    try {
        const response = await fetch('/api/reset', { method: 'POST' });
        if (response.ok) {
            showNotification('Live counters reset', 'info');
            fetchAllData();
        } else {
            showNotification('Failed to reset', 'error');
        }
    } catch (error) {
        showNotification('Failed to reach server', 'error');
    }
}

function showNotification(message, type = 'info') {
    const notification = document.createElement('div');
    notification.className = `notification notification-${type}`;
    notification.textContent = message;
    document.body.appendChild(notification);
    setTimeout(() => notification.remove(), 3000);
}

async function loadInterfaces() {
    try {
        const interfaces = await fetch('/api/interfaces').then(r => r.json());
        const select = document.getElementById('interfaceSelect');
        select.innerHTML = '';
        interfaces.forEach(name => {
            const option = document.createElement('option');
            option.value = name;
            option.textContent = name;
            select.appendChild(option);
        });
    } catch (error) {
        console.error('Error loading interfaces:', error);
    }
}

function tickUptime() {
    if (!startedAt) return;
    const s = Math.floor((Date.now() - startedAt) / 1000);
    const pad = n => String(n).padStart(2, '0');
    document.getElementById('uptime').textContent =
        `${pad(Math.floor(s / 3600))}:${pad(Math.floor(s / 60) % 60)}:${pad(s % 60)}`;
}

// ====== Full alert log (modal) ======

function openAlertHistoryModal() {
    document.getElementById('alertHistoryModal').classList.remove('hidden');
    loadAlertHistory();
}

function closeAlertHistoryModal() {
    document.getElementById('alertHistoryModal').classList.add('hidden');
}

async function loadAlertHistory() {
    const tbody = document.getElementById('alertHistoryTableBody');
    tbody.innerHTML = '<tr><td colspan="6">Loading...</td></tr>';
    try {
        const rows = await fetch('/api/alerts/history?limit=1000').then(r => r.json());
        renderAlertHistoryTable(rows);
    } catch (error) {
        console.error('Error loading alert history:', error);
        tbody.innerHTML = '<tr><td colspan="6">Failed to load alert history.</td></tr>';
    }
}

function renderAlertHistoryTable(rows) {
    const tbody = document.getElementById('alertHistoryTableBody');
    tbody.innerHTML = '';

    if (!rows || rows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6">No alerts recorded yet.</td></tr>';
        return;
    }

    rows.forEach(alert => {
        const tr = document.createElement('tr');
        tr.dataset.alertId = alert.id;
        tr.innerHTML = `
            <td>${new Date(alert.timestamp).toLocaleString()}</td>
            <td>${alert.type}</td>
            <td>${alert.source}</td>
            <td>${alert.target}</td>
            <td><span class="status-badge status-${alert.status}">${alert.status.replace('_', ' ')}</span></td>
            <td class="row-actions">
                <button class="btn-confirm" onclick="reviewAlert(${alert.id}, 'confirmed_threat')">Confirm Threat</button>
                <button class="btn-false" onclick="reviewAlert(${alert.id}, 'false_positive')">False Positive</button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

async function reviewAlert(id, status) {
    try {
        const response = await fetch(`/api/alerts/${id}/review`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status })
        });

        if (response.ok) {
            const row = document.querySelector(`tr[data-alert-id="${id}"]`);
            if (row) {
                const badge = row.querySelector('.status-badge');
                badge.className = `status-badge status-${status}`;
                badge.textContent = status.replace('_', ' ');
            }
            showNotification('Alert marked as ' + status.replace('_', ' '), 'success');
        } else {
            showNotification('Failed to update alert status', 'error');
        }
    } catch (error) {
        showNotification('Failed to reach server', 'error');
    }
}

socket.on('connect', () => {
    const el = document.getElementById('connectionStatus');
    el.textContent = 'Connected';
    el.className = 'online';
});

socket.on('disconnect', () => {
    const el = document.getElementById('connectionStatus');
    el.textContent = 'Disconnected';
    el.className = 'offline';
});

socket.on('packet_update', (data) => updateCounters(data));

socket.on('new_alert', (alert) => {
    showNotification(`New alert: ${alert.type}`, 'warning');
    fetchAllData();
});

document.addEventListener('DOMContentLoaded', () => {
    initCharts();
    loadInterfaces();
    fetchAllData();
    syncStatus();

    setInterval(fetchAllData, 5000);
    setInterval(sampleChart, 2000);
    setInterval(tickUptime, 1000);

    document.getElementById('monitorBtn').addEventListener('click', toggleMonitoring);
    document.getElementById('refreshBtn').addEventListener('click', fetchAllData);
    document.getElementById('resetBtn').addEventListener('click', resetCounters);
    document.getElementById('testNdpBtn').addEventListener('click', () => simulateAttack('ndp_spoofing'));
    document.getElementById('testRouterBtn').addEventListener('click', () => simulateAttack('rogue_router'));

    document.getElementById('fullLogBtn').addEventListener('click', openAlertHistoryModal);
    document.getElementById('closeLogBtn').addEventListener('click', closeAlertHistoryModal);
    document.getElementById('alertHistoryModal').addEventListener('click', (e) => {
        if (e.target.id === 'alertHistoryModal') closeAlertHistoryModal();
    });
});
