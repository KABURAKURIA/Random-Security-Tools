# OSI 7-Layer Offensive & Defensive Security Toolkit (Kali NetHunter)

A mobile-friendly **Gradio** web interface designed for **Termux / Kali NetHunter** that brings together Layer 1 through Layer 7 network diagnostic, reconnaissance, and defensive auditing tools—complete with automated security output interpretation, one-click multi-layer playbooks, and downloadable **PDF Security Reports**.

> **Legal Disclaimer:** This tool is intended strictly for educational purposes and authorized security assessments. Only test networks, domains, and devices you own or have explicit written permission to evaluate.

---

## Features

- **Full OSI Model Coverage (Layers 1–7):**
  - **Layer 7 (Application):** HTTP security headers audit, CORS & HTTP method probing, `robots.txt` / `security.txt` recon, DNS infrastructure recon (`A/AAAA/MX/NS`), SPF/DMARC email spoofing defense checks, and DNS zone transfer (`AXFR`) tests.
  - **Layer 6 (Presentation):** TLS handshake, protocol/cipher strength audit, X.509 certificate expiry & SAN subdomain extraction, and Base64/Hex encoding inspection.
  - **Layer 5 (Session):** Local listening socket audits, active established session / C2 hunting (`ss`), open network file descriptors (`lsof`), and HTTP `Set-Cookie` security flag audits.
  - **Layer 4 (Transport):** Rootless TCP connect & service scanning (`nmap -sT`), fast top-100 port sweeps, single-port firewall checks (`nc`), plus root-optional `hping3` SYN probes and UDP scans.
  - **Layer 3 (Network):** Interface/VPN IP audits (`ip addr`), routing table & gateway checks (`ip route`), ICMP reachability with passive TTL OS fingerprinting (`ping`), `traceroute`, and `mtr`.
  - **Layer 2 (Data Link):** ARP/neighbor cache inspection with automatic duplicate-MAC (ARP spoofing / MITM) detection, `ip link` promiscuous mode (`PROMISC`) sniffer detection, and `arping`.
  - **Layer 1 (Physical):** Rootless `sysfs` carrier/operstate & `rfkill` radio checks, Wi-Fi RSSI/BSSID telemetry (`iw link`), monitor mode checks (`iw dev`), and wired NIC status (`ethtool`).
- **Offensive & Defensive Role Filtering:** Filter tools by **All**, **Offensive (Red Team)**, or **Defensive (Blue Team)** with plain-English explanations of each check.
- **Automated Output Interpretation:** Parses raw CLI output to assign severity ratings (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) and generate actionable Red Team and Blue Team takeaways.
- **One-Click Multi-Layer Playbooks:** Run curated rootless-safe chains (*Full 7-Layer Baseline Sweep*, *Offensive External Recon*, or *Defensive Local & LAN Audit*) in a single tap.
- **PDF Security Report Export:** Export your entire session—including an executive severity breakdown, overview table, executed commands, interpretations, and raw terminal output—as a styled PDF saved to `~/osi_reports/`.

---

## Quick Start (Kali NetHunter)

### 1. Clone, Install Dependencies & Launch (First Time)
Copy and paste this single command into your Kali NetHunter terminal:

```bash
git clone https://github.com/KABURAKURIA/Random-Security-Tools.git && cd Random-Security-Tools && apt install -y python3-venv && python3 -m venv .venv && .venv/bin/pip install --upgrade pip gradio fpdf2 && .venv/bin/python osi_net_app.py
```

Once the server starts, open your phone's browser and navigate to:
**`http://127.0.0.1:7860`**

---

### 2. Optional: Install All Underlying CLI Tools
If any tool reports that a CLI binary is missing, install the full suite with:

```bash
apt update && apt install -y curl dnsutils openssl iproute2 lsof nmap netcat-openbsd iputils-ping traceroute mtr-tiny net-tools iw ethtool rfkill hping3 arping
```

---

## Everyday Usage

### Start the UI Anytime
```bash
cd ~/Random-Security-Tools && .venv/bin/python osi_net_app.py
```

### Add a One-Word Shortcut (`netgui`)
Run this once so you can launch the toolkit from anywhere by typing `netgui`:
```bash
echo 'alias netgui="cd ~/Random-Security-Tools && .venv/bin/python osi_net_app.py"' >> ~/.bashrc && source ~/.bashrc
```

### Update to the Latest Version
```bash
cd ~/Random-Security-Tools && git pull
```

---

## Rootless vs. Rooted NetHunter Notes

- Most tools in this suite are **rootless-friendly** and work out of the box on non-rooted Android devices (e.g., `curl`, `dig`, `openssl`, `ss`, `nmap -sT`, `nc`, `ip`, `sysfs`).
- Tools marked **`[Root]`** (such as `hping3`, `nmap -sU`, `arping`, `traceroute`, `mtr`, `iw link`, and `ethtool`) require raw socket (`CAP_NET_RAW`) or kernel/hardware access that non-rooted Android kernels restrict. If blocked, the app will automatically display a NetHunter note suggesting a rootless alternative.