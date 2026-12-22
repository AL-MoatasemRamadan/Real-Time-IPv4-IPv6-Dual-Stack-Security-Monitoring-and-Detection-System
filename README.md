# Real-Time IPv4/IPv6 Dual-Stack Security Monitoring and Detection System

A real-time passive security monitoring dashboard built to detect **IPv6-specific Layer 2 attacks**—specifically **NDP Spoofing** and **Rogue Router Advertisements (RA)**—in IPv4/IPv6 dual-stack networks.

---

## Problem Statement

As networks slowly transition from IPv4 to IPv6, most environments operate in **dual-stack mode** for extended periods. Traditional monitoring tools heavily focus on IPv4 traffic, leaving IPv6 control-plane protocols exposed. This project addresses that visibility gap by capturing, analyzing, and alerting on malicious IPv6 Neighbor Discovery Protocol (NDP) activity in real time without sitting inline in the forwarding path.

---

## Tech Stack & Tools

| Layer | Technology |
| :--- | :--- |
| **Simulation & Hosting** | GNS3 hosted on AWS EC2 |
| **Network Devices** | Cisco IOSv (single central dual-stack router) + Layer 2 Switch |
| **Traffic Visibility** | Switch Port Mirroring (**SPAN**) to external monitoring host |
| **Attacker Environment** | Docker container running **Kali Linux** (`Scapy`, `THC-IPv6`) |
| **Packet Capture & Analysis** | Python (`pyshark` / `tshark`) + `tcpdump` for debugging |
| **Backend & Real-Time UI** | Flask + **Flask-SocketIO** (WebSockets) |
| **Persistence** | SQLite (alert history storage) |
| **Attack Automation** | Isolated `send_attack.py` script with scoped `sudoers` privileges |

---

## Network Architecture

![Logical Network Design](assets/network-topology.png)



- **Central Router (Cisco IOSv):** Single dual-stack default gateway connecting the segment (no dynamic routing protocols like OSPF/BGP are required due to the single-router topology).
- **Layer 2 Switch:** Connects a legacy **IPv4-only host**, a modern **dual-stack host**, and the **Kali Linux attacker container**.
- **Passive Monitoring Host:** Runs directly on the AWS EC2 host OS (outside GNS3). The switch is configured with **Port Mirroring (SPAN)** to send a copy of all traffic to this host, allowing `pyshark`/`tshark` to inspect packets passively without affecting routing.

---

## Testing & Verification

1. **Baseline Connectivity:** Ran `ping` and `ping6` from the attacker container to the router gateway while verifying live IPv4/IPv6 traffic counters on the dashboard.
2. **Tool-Agnostic Attack Detection:**
   - Executed **NDP Spoofing** and **Rogue RA** attacks using `Scapy`.
   - Re-executed both attacks using an independent toolset (**THC-IPv6**: `atk6-fake_advertise6` and `atk6-fake_router6`) to confirm detection is **behavior-based**, not signature-based.
3. **Alert Persistence:** Verified that alerts remain stored in **SQLite** across application restarts.
4. **Packet-Level Debugging:** Used `tshark`, `pyshark`, and `tcpdump` manually prior to application integration to confirm mirrored packets reached the monitoring interface.

<!-- Add screenshots here once ready:
![Dashboard Preview](./assets/dashboard-preview.png)
-->

---

## Engineering Challenges & Solutions

### 1. Blind Spot in Initial Packet Capture
- **Challenge:** Attempting to capture packets directly on the cloud host's default network interface failed to see unicast traffic moving inside the GNS3 topology.
- **Solution:** Configured **Port Mirroring (SPAN)** on the GNS3 Layer 2 switch to mirror all segment traffic directly to the monitoring host interface.

### 2. HTTP 500 Errors & Privilege Escalation Risk in Attack Simulation
- **Challenge:** Triggering attack simulations from the Flask UI returned `500` errors due to a corrupted Python virtual environment after package installs. Additionally, sending raw packets directly from Flask required running the entire web server as `root`, creating a serious security risk.
- **Solution:** Rebuilt the environment and **decoupled raw packet injection** into a standalone `send_attack.py` script. Granted strictly scoped `sudo` execution permissions to that single script via `sudoers`, enforcing the **Principle of Least Privilege** so the main Flask app runs unprivileged.

---

## Suggested Repository Structure

```text
├── app.py                  # Flask + Flask-SocketIO backend
├── send_attack.py          # Isolated attack simulation script (scoped sudo)
├── requirements.txt         # Python dependencies (flask, flask-socketio, netifaces, pyshark, scapy)
├── README.md                # Project overview, setup & usage instructions
├── .gitignore                # Excludes security_monitor.db, venv/, __pycache__/
├── templates/
│   └── index.html           # Dashboard HTML page (served via Flask render_template)
├── static/
│   ├── css/
│   │   └── style.css        # Dashboard styling
│   └── js/
│       └── dashboard.js     # Frontend logic (Socket.IO client, charts, alert log)
├── assets/
│   ├── network-topology.png # Logical network design diagram
│   └── dashboard-preview.png# Screenshot of the live dashboard
└── configs/
    ├── core-router.txt      # Cisco IOSv router configuration (interfaces, IPv6, ACLs)
    └── switch-span.txt      # L2 switch SPAN/port-mirroring configuration


# Real-Time IPv4/IPv6 Dual-Stack Security Monitoring and Detection System

A real-time passive security monitoring dashboard built to detect **IPv6-specific Layer 2 attacks**—specifically **NDP Spoofing** and **Rogue Router Advertisements (RA)**—in IPv4/IPv6 dual-stack networks.

---

## Problem Statement

As networks slowly transition from IPv4 to IPv6, most environments operate in **dual-stack mode** for extended periods. Traditional monitoring tools heavily focus on IPv4 traffic, leaving IPv6 control-plane protocols exposed. This project addresses that visibility gap by capturing, analyzing, and alerting on malicious IPv6 Neighbor Discovery Protocol (NDP) activity in real time without sitting inline in the forwarding path.

---

## Tech Stack & Tools

| Layer | Technology |
| :--- | :--- |
| **Simulation & Hosting** | GNS3 hosted on AWS EC2 |
| **Network Devices** | Cisco IOSv (single central dual-stack router) + Layer 2 Switch |
| **Traffic Visibility** | Switch Port Mirroring (**SPAN**) to external monitoring host |
| **Attacker Environment** | Docker container running **Kali Linux** (`Scapy`, `THC-IPv6`) |
| **Packet Capture & Analysis** | Python (`pyshark` / `tshark`) + `tcpdump` for debugging |
| **Backend & Real-Time UI** | Flask + **Flask-SocketIO** (WebSockets) |
| **Persistence** | SQLite (alert history storage) |
| **Attack Automation** | Isolated `send_attack.py` script with scoped `sudoers` privileges |

---

## Network Architecture

![Logical Network Design](assets/network-topology.png)


- **Central Router (Cisco IOSv):** Single dual-stack default gateway connecting the segment (no dynamic routing protocols like OSPF/BGP are required due to the single-router topology).
- **Layer 2 Switch:** Connects a legacy **IPv4-only host**, a modern **dual-stack host**, and the **Kali Linux attacker container**.
- **Passive Monitoring Host:** Runs directly on the AWS EC2 host OS (outside GNS3). The switch is configured with **Port Mirroring (SPAN)** to send a copy of all traffic to this host, allowing `pyshark`/`tshark` to inspect packets passively without affecting routing.

---

## Testing & Verification

1. **Baseline Connectivity:** Ran `ping` and `ping6` from the attacker container to the router gateway while verifying live IPv4/IPv6 traffic counters on the dashboard.
2. **Tool-Agnostic Attack Detection:**
   - Executed **NDP Spoofing** and **Rogue RA** attacks using `Scapy`.
   - Re-executed both attacks using an independent toolset (**THC-IPv6**: `atk6-fake_advertise6` and `atk6-fake_router6`) to confirm detection is **behavior-based**, not signature-based.
3. **Alert Persistence:** Verified that alerts remain stored in **SQLite** across application restarts.
4. **Packet-Level Debugging:** Used `tshark`, `pyshark`, and `tcpdump` manually prior to application integration to confirm mirrored packets reached the monitoring interface.

<!-- Add screenshots here once ready:
![Dashboard Preview](./assets/dashboard-preview.png)
-->

---

## Engineering Challenges & Solutions

### 1. Blind Spot in Initial Packet Capture
- **Challenge:** Attempting to capture packets directly on the cloud host's default network interface failed to see unicast traffic moving inside the GNS3 topology.
- **Solution:** Configured **Port Mirroring (SPAN)** on the GNS3 Layer 2 switch to mirror all segment traffic directly to the monitoring host interface.

### 2. HTTP 500 Errors & Privilege Escalation Risk in Attack Simulation
- **Challenge:** Triggering attack simulations from the Flask UI returned `500` errors due to a corrupted Python virtual environment after package installs. Additionally, sending raw packets directly from Flask required running the entire web server as `root`, creating a serious security risk.
- **Solution:** Rebuilt the environment and **decoupled raw packet injection** into a standalone `send_attack.py` script. Granted strictly scoped `sudo` execution permissions to that single script via `sudoers`, enforcing the **Principle of Least Privilege** so the main Flask app runs unprivileged.

---

## Suggested Repository Structure

```text
├── app.py                  # Flask + Flask-SocketIO backend
├── send_attack.py          # Isolated attack simulation script (scoped sudo)
├── requirements.txt         # Python dependencies (flask, flask-socketio, netifaces, pyshark, scapy)
├── README.md                # Project overview, setup & usage instructions
├── .gitignore                # Excludes security_monitor.db, venv/, __pycache__/
├── templates/
│   └── index.html           # Dashboard HTML page (served via Flask render_template)
├── static/
│   ├── css/
│   │   └── style.css        # Dashboard styling
│   └── js/
│       └── dashboard.js     # Frontend logic (Socket.IO client, charts, alert log)
├── assets/
│   ├── network-topology.png # Logical network design diagram
│   └── dashboard-preview.png# Screenshot of the live dashboard
└── configs/
    ├── core-router.txt      # Cisco IOSv router configuration (interfaces, IPv6, ACLs)
    └── switch-span.txt      # L2 switch SPAN/port-mirroring configuration
