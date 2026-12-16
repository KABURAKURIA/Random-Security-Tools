import datetime
import os
import re
import shlex
import subprocess
from typing import Any

import gradio as gr
from fpdf import FPDF

# ==============================================================================
# OSI 7-LAYER OFFENSIVE & DEFENSIVE TOOL CATALOG
# ==============================================================================
TOOLS: dict[str, dict[str, dict[str, Any]]] = {
    "Layer 7: Application": {
        "HTTP Security Headers Audit (curl)": {
            "id": "l7_headers",
            "role": "Both",
            "root": False,
            "desc": "Inspects HTTP response headers for missing browser protections (HSTS, CSP, X-Frame-Options) and server version leakage.",
            "cmd": ["curl", "-I", "-L", "-s", "-S", "--max-time", "15", "https://{target}"],
            "stdin_mode": None,
        },
        "HTTP Methods & CORS Misconfig Probe (curl)": {
            "id": "l7_cors",
            "role": "Offensive",
            "root": False,
            "desc": "Sends an OPTIONS preflight with an untrusted Origin header to detect overly permissive CORS policies or dangerous HTTP methods (PUT/DELETE/TRACE).",
            "cmd": [
                "curl", "-i", "-s", "-S", "-X", "OPTIONS",
                "-H", "Origin: https://evil.example",
                "--max-time", "15", "https://{target}",
            ],
            "stdin_mode": None,
        },
        "Robots.txt & Security.txt Recon (curl)": {
            "id": "l7_robots",
            "role": "Both",
            "root": False,
            "desc": "Fetches robots.txt (to uncover hidden admin/backup endpoints) and /.well-known/security.txt (to verify vulnerability disclosure hygiene).",
            "cmd": [
                "sh", "-c",
                'echo "=== robots.txt ==="; curl -s -S --max-time 10 "https://$1/robots.txt" | head -n 40; '
                'echo ""; echo "=== /.well-known/security.txt ==="; curl -s -S --max-time 10 "https://$1/.well-known/security.txt" | head -n 30',
                "_", "{target}",
            ],
            "stdin_mode": None,
        },
        "DNS Infrastructure Recon: A/AAAA/MX/NS (dig)": {
            "id": "l7_dns_recon",
            "role": "Offensive",
            "root": False,
            "desc": "Maps core DNS records via Cloudflare (1.1.1.1) to identify hosting IPs, mail providers, and authoritative nameservers.",
            "cmd": [
                "dig", "@1.1.1.1", "{target}", "A", "{target}", "AAAA",
                "{target}", "MX", "{target}", "NS", "+noall", "+answer",
            ],
            "stdin_mode": None,
        },
        "Email Spoofing Defense: SPF & DMARC (dig)": {
            "id": "l7_spf_dmarc",
            "role": "Both",
            "root": False,
            "desc": "Checks TXT records for SPF and DMARC enforcement policies to determine whether attackers can spoof emails from the target domain.",
            "cmd": [
                "dig", "@1.1.1.1", "{target}", "TXT", "_dmarc.{target}", "TXT",
                "+noall", "+answer",
            ],
            "stdin_mode": None,
        },
        "DNS Zone Transfer Test (dig AXFR)": {
            "id": "l7_axfr",
            "role": "Offensive",
            "root": False,
            "desc": "Attempts an unauthenticated DNS zone transfer (AXFR) to test if the nameserver leaks the entire internal/external DNS zone.",
            "cmd": ["dig", "AXFR", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 6: Presentation": {
        "TLS Handshake, Protocol & Cipher Audit (openssl)": {
            "id": "l6_tls",
            "role": "Both",
            "root": False,
            "desc": "Negotiates a TLS connection on port 443 to inspect protocol version (TLS 1.2/1.3 vs deprecated 1.0/1.1), cipher suite, and certificate chain validity.",
            "cmd": [
                "openssl", "s_client", "-connect", "{target}:443",
                "-servername", "{target}",
            ],
            "stdin_mode": "quit",
        },
        "X.509 Cert Expiry & SAN Subdomain Leak (openssl)": {
            "id": "l6_x509",
            "role": "Both",
            "root": False,
            "desc": "Extracts certificate Subject, Issuer, validity dates, and Subject Alternative Names (SANs) which often reveal additional domains or internal hostnames.",
            "cmd": [
                "sh", "-c",
                'printf "Q\\n" | openssl s_client -connect "$1:443" -servername "$1" 2>/dev/null | '
                'openssl x509 -noout -subject -issuer -dates -ext subjectAltName',
                "_", "{target}",
            ],
            "stdin_mode": None,
        },
        "Encoding & Representation Inspector (Base64/Hex)": {
            "id": "l6_encode",
            "role": "Both",
            "root": False,
            "desc": "Encodes the target string into Base64 and raw Hex bytes—useful for analyzing obfuscated payloads or testing WAF/IDS decoding behavior.",
            "cmd": [
                "sh", "-c",
                'echo "=== Base64 ==="; printf "%s" "$1" | base64; '
                'echo ""; echo "=== Hex Dump ==="; printf "%s" "$1" | od -An -tx1',
                "_", "{target}",
            ],
            "stdin_mode": None,
        },
    },
    "Layer 5: Session": {
        "Listening Sockets & Exposed Services (ss)": {
            "id": "l5_listen",
            "role": "Defensive",
            "root": False,
            "desc": "Lists all local TCP/UDP listening sockets to spot unintended services exposed on 0.0.0.0 / [::] instead of localhost.",
            "cmd": ["ss", "-tulnp"],
            "stdin_mode": None,
        },
        "Active Established Sessions / C2 Hunt (ss)": {
            "id": "l5_estab",
            "role": "Defensive",
            "root": False,
            "desc": "Shows live established TCP sessions on this device—essential for spotting unauthorized reverse shells, C2 beacons, or data exfiltration.",
            "cmd": ["ss", "-tanp", "state", "established"],
            "stdin_mode": None,
        },
        "Open Network File Descriptors (lsof)": {
            "id": "l5_lsof",
            "role": "Defensive",
            "root": False,
            "desc": "Maps active network sockets directly to running PIDs and binaries for local incident response.",
            "cmd": ["lsof", "-i", "-P", "-n"],
            "stdin_mode": None,
        },
        "HTTP Session Cookie Security Audit (curl)": {
            "id": "l5_cookies",
            "role": "Both",
            "root": False,
            "desc": "Inspects Set-Cookie headers for HttpOnly, Secure, and SameSite flags to evaluate resilience against session hijacking and CSRF.",
            "cmd": ["curl", "-I", "-L", "-s", "-S", "--max-time", "15", "https://{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 4: Transport": {
        "Rootless TCP Connect & Service Scan (nmap -sT)": {
            "id": "l4_nmap_st",
            "role": "Offensive",
            "root": False,
            "desc": "Performs a rootless full-connect TCP scan with light service/version detection across your specified ports.",
            "cmd": ["nmap", "-sT", "-Pn", "-sV", "--version-light", "-p", "{ports}", "{target}"],
            "stdin_mode": None,
        },
        "Fast Top-100 Attack Surface Scan (nmap -F)": {
            "id": "l4_nmap_fast",
            "role": "Offensive",
            "root": False,
            "desc": "Quickly identifies open TCP ports among the 100 most common services without requiring root privileges.",
            "cmd": ["nmap", "-sT", "-Pn", "-F", "--open", "{target}"],
            "stdin_mode": None,
        },
        "Single Port Reachability & Firewall Check (nc)": {
            "id": "l4_nc",
            "role": "Both",
            "root": False,
            "desc": "Tests whether the first specified port completes a TCP handshake—useful for verifying firewall rules or quick service checks.",
            "cmd": ["nc", "-zv", "-w", "3", "{target}", "{port_single}"],
            "stdin_mode": None,
        },
        "TCP SYN Stealth Probe [Root] (hping3)": {
            "id": "l4_hping",
            "role": "Offensive",
            "root": True,
            "desc": "Crafts raw TCP SYN packets to distinguish open (SYN-ACK), closed (RST-ACK), and firewalled/dropped ports.",
            "cmd": ["hping3", "-S", "-p", "{port_single}", "-c", "3", "{target}"],
            "stdin_mode": None,
        },
        "Top-15 UDP Services Probe [Root] (nmap -sU)": {
            "id": "l4_nmap_udp",
            "role": "Offensive",
            "root": True,
            "desc": "Probes common UDP services (DNS, SNMP, NTP, DHCP) often overlooked in TCP-only audits.",
            "cmd": ["nmap", "-sU", "-Pn", "--top-ports", "15", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 3: Network": {
        "Local Interfaces & IP Addressing (ip addr)": {
            "id": "l3_ip_addr",
            "role": "Defensive",
            "root": False,
            "desc": "Displays active network interfaces, IPv4/IPv6 assignments, and VPN tunnels (tun0/wg0) to verify network segmentation.",
            "cmd": ["ip", "-br", "addr"],
            "stdin_mode": None,
        },
        "Routing Table & Gateway Audit (ip route)": {
            "id": "l3_ip_route",
            "role": "Defensive",
            "root": False,
            "desc": "Reveals default gateways and static routes to detect VPN split-tunnel leaks or rogue route injections.",
            "cmd": ["ip", "route", "show"],
            "stdin_mode": None,
        },
        "ICMP Reachability & TTL OS Hint (ping)": {
            "id": "l3_ping",
            "role": "Both",
            "root": False,
            "desc": "Measures latency/packet loss and uses response TTL values (~64 Linux/Unix, ~128 Windows, ~255 Network Gear) for passive OS fingerprinting.",
            "cmd": ["ping", "-c", "4", "{target}"],
            "stdin_mode": None,
        },
        "Network Path & Hop Discovery (traceroute)": {
            "id": "l3_trace",
            "role": "Both",
            "root": True,
            "desc": "Maps Layer 3 hops to the target to expose NAT boundaries, ISP routing, and packet-filtering firewalls.",
            "cmd": ["traceroute", "-n", "-m", "15", "{target}"],
            "stdin_mode": None,
        },
        "Path Stability & Packet Loss [Root] (mtr)": {
            "id": "l3_mtr",
            "role": "Defensive",
            "root": True,
            "desc": "Combines ping and traceroute over 5 cycles to pinpoint hop-by-hop packet loss, jitter, or rate limiting.",
            "cmd": ["mtr", "-rw", "-c", "5", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 2: Data Link": {
        "ARP / Neighbor Cache & Spoofing Check (ip neigh)": {
            "id": "l2_neigh",
            "role": "Defensive",
            "root": False,
            "desc": "Inspects local IP-to-MAC mappings and automatically flags duplicate MAC addresses across different IPs (a classic ARP spoofing / MITM indicator).",
            "cmd": ["ip", "neigh", "show"],
            "stdin_mode": None,
        },
        "Classic ARP Table Snapshot (arp -a)": {
            "id": "l2_arp",
            "role": "Defensive",
            "root": False,
            "desc": "Lists local LAN neighbors and gateway hardware addresses using the traditional ARP utility.",
            "cmd": ["arp", "-a"],
            "stdin_mode": None,
        },
        "MAC, MTU & Promiscuous Mode Audit (ip link)": {
            "id": "l2_link",
            "role": "Both",
            "root": False,
            "desc": "Checks hardware MAC addresses, interface errors/drops, and whether PROMISC mode is enabled (indicating active packet sniffing).",
            "cmd": ["ip", "-s", "link", "show"],
            "stdin_mode": None,
        },
        "Layer 2 ARP Host Discovery [Root] (arping)": {
            "id": "l2_arping",
            "role": "Offensive",
            "root": True,
            "desc": "Sends direct Layer 2 ARP requests to discover local LAN hosts even when they block ICMP ping via firewall.",
            "cmd": ["arping", "-c", "3", "-I", "{iface}", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 1: Physical": {
        "Physical Link State & Radio Kill Audit (sysfs/rfkill)": {
            "id": "l1_sysfs",
            "role": "Defensive",
            "root": False,
            "desc": "Rootless Layer 1 check reading kernel sysfs carrier/operational states and rfkill soft/hard radio blocks.",
            "cmd": [
                "sh", "-c",
                'echo "=== RFKill Radios ==="; (rfkill list 2>/dev/null || echo "rfkill not installed"); '
                'echo ""; echo "=== Sysfs Interface Physical State ==="; '
                'for d in /sys/class/net/*; do n=$(basename "$d"); '
                's=$(cat "$d/operstate" 2>/dev/null || echo "?"); '
                'c=$(cat "$d/carrier" 2>/dev/null || echo "?"); '
                'm=$(cat "$d/address" 2>/dev/null || echo "?"); '
                'echo "$n | operstate=$s | carrier=$c | mac=$m"; done',
            ],
            "stdin_mode": None,
        },
        "Wi-Fi Signal, Frequency & BSSID (iw link)": {
            "id": "l1_iw_link",
            "role": "Both",
            "root": True,
            "desc": "Reads physical RF metrics (RSSI signal dBm, frequency, bitrate, connected BSSID) for rogue AP proximity checks and link diagnostics.",
            "cmd": ["iw", "dev", "{iface}", "link"],
            "stdin_mode": None,
        },
        "Wireless Adapters & Monitor Mode Check (iw dev)": {
            "id": "l1_iw_dev",
            "role": "Both",
            "root": False,
            "desc": "Enumerates wireless PHYs, active channels, and interface modes (managed vs monitor mode for Wi-Fi auditing).",
            "cmd": ["iw", "dev"],
            "stdin_mode": None,
        },
        "NIC Physical Carrier & Duplex [Root] (ethtool)": {
            "id": "l1_ethtool",
            "role": "Defensive",
            "root": True,
            "desc": "Queries wired/USB NIC driver telemetry including physical link detection, speed, and duplex negotiation.",
            "cmd": ["ethtool", "{iface}"],
            "stdin_mode": None,
        },
    },
}

PLAYBOOKS: dict[str, list[tuple[str, str]]] = {
    "Full 7-Layer Rootless Baseline Sweep (L7 -> L1)": [
        ("Layer 7: Application", "HTTP Security Headers Audit (curl)"),
        ("Layer 7: Application", "Email Spoofing Defense: SPF & DMARC (dig)"),
        ("Layer 6: Presentation", "TLS Handshake, Protocol & Cipher Audit (openssl)"),
        ("Layer 5: Session", "Listening Sockets & Exposed Services (ss)"),
        ("Layer 4: Transport", "Rootless TCP Connect & Service Scan (nmap -sT)"),
        ("Layer 3: Network", "Local Interfaces & IP Addressing (ip addr)"),
        ("Layer 2: Data Link", "ARP / Neighbor Cache & Spoofing Check (ip neigh)"),
        ("Layer 1: Physical", "Physical Link State & Radio Kill Audit (sysfs/rfkill)"),
    ],
    "Offensive External Recon (Rootless)": [
        ("Layer 7: Application", "HTTP Security Headers Audit (curl)"),
        ("Layer 7: Application", "HTTP Methods & CORS Misconfig Probe (curl)"),
        ("Layer 7: Application", "Robots.txt & Security.txt Recon (curl)"),
        ("Layer 7: Application", "DNS Infrastructure Recon: A/AAAA/MX/NS (dig)"),
        ("Layer 7: Application", "Email Spoofing Defense: SPF & DMARC (dig)"),
        ("Layer 6: Presentation", "X.509 Cert Expiry & SAN Subdomain Leak (openssl)"),
        ("Layer 4: Transport", "Rootless TCP Connect & Service Scan (nmap -sT)"),
    ],
    "Defensive Local Device & LAN Audit (Rootless)": [
        ("Layer 5: Session", "Listening Sockets & Exposed Services (ss)"),
        ("Layer 5: Session", "Active Established Sessions / C2 Hunt (ss)"),
        ("Layer 3: Network", "Local Interfaces & IP Addressing (ip addr)"),
        ("Layer 3: Network", "Routing Table & Gateway Audit (ip route)"),
        ("Layer 2: Data Link", "ARP / Neighbor Cache & Spoofing Check (ip neigh)"),
        ("Layer 2: Data Link", "MAC, MTU & Promiscuous Mode Audit (ip link)"),
        ("Layer 1: Physical", "Physical Link State & Radio Kill Audit (sysfs/rfkill)"),
    ],
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_COLORS = {
    "CRITICAL": (180, 20, 20),
    "HIGH": (210, 65, 30),
    "MEDIUM": (205, 130, 0),
    "LOW": (40, 120, 185),
    "INFO": (55, 135, 80),
}


# ==============================================================================
# AUTOMATED SECURITY OUTPUT INTERPRETER
# ==============================================================================
def _bump_sev(current: str, candidate: str) -> str:
    return candidate if SEVERITY_RANK[candidate] > SEVERITY_RANK[current] else current


def interpret_output(tool_id: str, output: str, returncode: int) -> dict[str, Any]:
    """Analyzes raw CLI output and returns structured security findings."""
    low = output.lower()
    severity = "INFO"
    findings: list[str] = []
    offensive: list[str] = []
    defensive: list[str] = []

    if output.startswith("Error: '") and "is not installed" in output:
        return {
            "severity": "INFO",
            "summary": "Required CLI binary is not installed in this NetHunter environment.",
            "findings": [output.splitlines()[0]],
            "offensive": ["Install missing tool to expand reconnaissance coverage."],
            "defensive": ["Run `apt update && apt install -y <package>` inside Kali NetHunter."],
        }

    if "operation not permitted" in low or ("socket" in low and returncode != 0 and "not permitted" in low):
        return {
            "severity": "INFO",
            "summary": "Blocked by non-rooted Android kernel restrictions (raw socket / CAP_NET_RAW denied).",
            "findings": ["Kernel refused raw socket or hardware-level ioctl access."],
            "offensive": ["Pivot to rootless-compatible alternatives such as `nmap -sT`, `nc`, `curl`, `dig`, or `openssl`."],
            "defensive": ["Non-rooted kernel isolation is actively preventing low-level packet crafting from user space."],
        }

    # --- LAYER 7 ---
    if tool_id == "l7_headers":
        required_headers = {
            "strict-transport-security": ("HSTS missing", "MEDIUM"),
            "content-security-policy": ("Content-Security-Policy (CSP) missing", "MEDIUM"),
            "x-frame-options": ("X-Frame-Options missing (Clickjacking risk unless CSP frame-ancestors is set)", "LOW"),
            "x-content-type-options": ("X-Content-Type-Options: nosniff missing", "LOW"),
            "referrer-policy": ("Referrer-Policy missing", "LOW"),
        }
        missing = []
        for hdr, (msg, sev) in required_headers.items():
            if hdr not in low:
                missing.append(msg)
                severity = _bump_sev(severity, sev)
        if missing:
            findings.extend(missing)
        else:
            findings.append("All major HTTP security headers (HSTS, CSP, XFO, XCTO, Referrer-Policy) are present.")

        server_match = re.findall(r"(?im)^(server|x-powered-by):\s*(.+)$", output)
        for k, v in server_match:
            findings.append(f"Technology banner exposed -> {k}: {v.strip()}")
            if re.search(r"\d+\.\d+", v):
                severity = _bump_sev(severity, "LOW")
                offensive.append(f"Fingerprint `{v.strip()}` against known CVE databases.")
        if not offensive:
            offensive.append("Use missing CSP/HSTS context when evaluating XSS impact or SSL-stripping paths.")
        defensive.append("Enforce HSTS, strict CSP, X-Content-Type-Options: nosniff, and strip verbose Server/X-Powered-By tokens.")

    elif tool_id == "l7_cors":
        if "access-control-allow-origin: https://evil.example" in low:
            severity = _bump_sev(severity, "HIGH")
            findings.append("Target reflected an untrusted arbitrary Origin (`https://evil.example`) in Access-Control-Allow-Origin.")
            if "access-control-allow-credentials: true" in low:
                severity = _bump_sev(severity, "CRITICAL")
                findings.append("CRITICAL: Arbitrary Origin reflection combined with `Access-Control-Allow-Credentials: true` enables cross-origin authenticated data theft.")
        elif "access-control-allow-origin: *" in low:
            severity = _bump_sev(severity, "LOW")
            findings.append("Wildcard CORS (`*`) detected. Acceptable for public APIs, risky if sensitive responses are served.")
        else:
            findings.append("No permissive CORS reflection detected for the test untrusted Origin.")

        allow_m = re.search(r"(?im)^allow:\s*(.+)$", output)
        if allow_m:
            methods = allow_m.group(1).strip()
            findings.append(f"Advertised HTTP methods: {methods}")
            for risky in ("PUT", "DELETE", "TRACE", "CONNECT"):
                if risky in methods.upper():
                    severity = _bump_sev(severity, "MEDIUM")
                    findings.append(f"Potentially dangerous HTTP method advertised: {risky}")
        offensive.append("Test authenticated endpoints with custom Origin headers and verify whether risky HTTP verbs are actually enforced.")
        defensive.append("Whitelist explicit trusted origins on the server; never dynamically echo the request Origin with credentials enabled.")

    elif tool_id == "l7_robots":
        disallowed = re.findall(r"(?im)^disallow:\s*(\S+)", output)
        interesting = [p for p in disallowed if any(k in p.lower() for k in ("admin", "login", "backup", "api", "config", "private", "dev", "staging", "db"))]
        if interesting:
            severity = _bump_sev(severity, "LOW")
            findings.append(f"robots.txt lists sensitive-looking paths: {', '.join(interesting[:8])}")
            offensive.append("Verify whether disallowed paths enforce authentication rather than relying on obscurity.")
        else:
            findings.append(f"Found {len(disallowed)} Disallow entries in robots.txt (no obvious sensitive keywords).")
        if "contact:" in low and "security.txt" in low:
            findings.append("security.txt appears to publish a security contact (good defensive hygiene).")
        else:
            findings.append("No valid /.well-known/security.txt contact detected.")
        defensive.append("Never rely on robots.txt to hide admin panels; enforce authentication and publish /.well-known/security.txt (RFC 9116).")

    elif tool_id == "l7_dns_recon":
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", output)
        mx = re.findall(r"(?im)\bMX\b\s+\d+\s+(\S+)", output)
        ns = re.findall(r"(?im)\bNS\b\s+(\S+)", output)
        findings.append(f"Resolved {len(set(ips))} IPv4 address(es), {len(set(mx))} MX record(s), and {len(set(ns))} NS record(s).")
        if ips:
            findings.append(f"IPv4 targets: {', '.join(sorted(set(ips))[:6])}")
        offensive.append("Check whether IPs belong to a CDN/WAF (Cloudflare, Akamai, Fastly) or directly expose origin infrastructure.")
        defensive.append("Restrict origin server firewalls to CDN IP ranges and monitor DNS records for unauthorized modifications.")

    elif tool_id == "l7_spf_dmarc":
        if "v=spf1" in low:
            if "+all" in low:
                severity = _bump_sev(severity, "HIGH")
                findings.append("SPF uses `+all`, allowing ANY IP on the internet to send spoofed mail as this domain.")
            elif "~all" in low:
                severity = _bump_sev(severity, "LOW")
                findings.append("SPF uses `~all` (SoftFail) — spoofed mail may still be delivered to spam/inbox.")
            elif "-all" in low:
                findings.append("SPF uses strict `-all` (HardFail) enforcement.")
            else:
                severity = _bump_sev(severity, "LOW")
                findings.append("SPF record found, but lacks a strict `-all` mechanism.")
        else:
            severity = _bump_sev(severity, "MEDIUM")
            findings.append("No SPF (`v=spf1`) TXT record found.")

        if "v=dmarc1" in low:
            if "p=none" in low:
                severity = _bump_sev(severity, "MEDIUM")
                findings.append("DMARC is in monitoring-only mode (`p=none`); spoofed emails are not rejected.")
            elif "p=quarantine" in low:
                findings.append("DMARC policy set to `p=quarantine` (solid baseline).")
            elif "p=reject" in low:
                findings.append("DMARC policy set to `p=reject` (strong anti-spoofing posture).")
        else:
            severity = _bump_sev(severity, "MEDIUM")
            findings.append("No DMARC (`v=DMARC1`) record found at `_dmarc.<domain>`.")
        offensive.append("Missing or weak SPF/DMARC makes the domain a prime target for phishing simulations.")
        defensive.append("Deploy SPF with `-all`, DKIM signing, and progress DMARC to `p=reject` with `rua=` reporting.")

    elif tool_id == "l7_axfr":
        if "transfer failed" in low or "refused" in low or "connection timed out" in low or "no servers could be reached" in low:
            findings.append("DNS Zone Transfer (AXFR) was refused or blocked (expected secure behavior).")
        elif "xfr size" in low or "soa" in low:
            severity = _bump_sev(severity, "HIGH")
            findings.append("DNS Zone Transfer (AXFR) returned zone data! Full internal/external DNS enumeration is possible.")
        else:
            findings.append("AXFR returned no transferable zone records.")
        offensive.append("If AXFR succeeds, extract all subdomains and internal hostnames for further Layer 4/7 testing.")
        defensive.append("Restrict `allow-transfer` on authoritative nameservers strictly to secondary DNS server IPs with TSIG keys.")

    # --- LAYER 6 ---
    elif tool_id == "l6_tls":
        proto_m = re.search(r"Protocol\s*:\s*(\S+)", output)
        cipher_m = re.search(r"Cipher\s*:\s*(\S+)", output)
        verify_m = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]+)\)", output)
        if proto_m:
            proto = proto_m.group(1)
            findings.append(f"Negotiated TLS Protocol: {proto}")
            if proto in ("SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"):
                severity = _bump_sev(severity, "HIGH")
                findings.append(f"Deprecated/vulnerable protocol negotiated ({proto}).")
        if cipher_m:
            cipher = cipher_m.group(1)
            findings.append(f"Negotiated Cipher: {cipher}")
            if any(w in cipher.upper() for w in ("RC4", "DES", "3DES", "NULL", "MD5", "EXPORT")):
                severity = _bump_sev(severity, "HIGH")
                findings.append(f"Weak cipher suite detected: {cipher}")
        if verify_m:
            code, reason = verify_m.group(1), verify_m.group(2)
            findings.append(f"Certificate verification: code {code} ({reason})")
            if code != "0":
                severity = _bump_sev(severity, "MEDIUM")
                findings.append("Certificate chain failed standard trust verification (self-signed, expired, or incomplete chain).")
        if not findings:
            findings.append("TLS handshake did not return standard protocol/cipher fields (port 443 may be closed or non-TLS).")
        offensive.append("Check for weak ciphers, expired certs, or TLS downgrade opportunities.")
        defensive.append("Enforce TLS 1.2+ (prefer TLS 1.3), disable CBC/RC4/3DES ciphers, and automate certificate renewal.")

    elif tool_id == "l6_x509":
        not_after = re.search(r"notAfter=(.+)", output)
        sans = re.findall(r"DNS:([^,\s]+)", output)
        if not_after:
            findings.append(f"Certificate expires: {not_after.group(1).strip()}")
        if sans:
            findings.append(f"Discovered {len(sans)} SAN hostname(s): {', '.join(sans[:10])}")
            if any(s.startswith("*.") for s in sans):
                findings.append("Wildcard certificate detected (`*.domain`). Compromise of one host key impacts all subdomains sharing it.")
        else:
            findings.append("No X.509 certificate details parsed (verify target supports HTTPS on port 443).")
        offensive.append("Enumerate newly discovered SAN subdomains for forgotten staging/dev applications.")
        defensive.append("Monitor certificate expiry alerts and avoid sharing wildcard private keys across different trust zones.")

    elif tool_id == "l6_encode":
        findings.append("Generated Base64 and raw Hex representations of the supplied input string.")
        offensive.append("Useful for inspecting encoded tokens (JWTs, Basic Auth) or testing input-validation/WAF decoding layers.")
        defensive.append("Remember: Base64/Hex is encoding (Layer 6 representation), NOT encryption—never store secrets in Base64.")

    # --- LAYER 5 ---
    elif tool_id == "l5_listen":
        exposed = re.findall(r"(?m)^(?:tcp|udp)\s+LISTEN\s+\S+\s+\S+\s+(?:0\.0\.0\.0|\*|\[::\]):(\d+)", output)
        risky_ports = {"21", "22", "23", "445", "1433", "3306", "3389", "5432", "6379", "8080", "27017"}
        if exposed:
            unique_ports = sorted(set(exposed), key=int)
            findings.append(f"Services bound to ALL interfaces (0.0.0.0/[::]): ports {', '.join(unique_ports)}")
            hit_risky = [p for p in unique_ports if p in risky_ports]
            if hit_risky:
                severity = _bump_sev(severity, "MEDIUM")
                findings.append(f"High-value or admin ports exposed externally: {', '.join(hit_risky)}")
        else:
            findings.append("No wildcard-exposed TCP/UDP listening sockets detected.")
        offensive.append("Review exposed local listeners for privilege escalation or lateral-movement entry points.")
        defensive.append("Bind development tools and databases strictly to 127.0.0.1 and enforce host firewall rules (ufw/nftables).")

    elif tool_id == "l5_estab":
        lines = [l for l in output.splitlines() if l.strip() and not l.startswith("Recv-Q") and not l.startswith("State")]
        findings.append(f"Detected {len(lines)} active established TCP session(s).")
        if any(p in output for p in (":4444", ":1337", ":6667", ":9001", ":5555")):
            severity = _bump_sev(severity, "HIGH")
            findings.append("Suspicious common reverse-shell / ADB / C2 port detected in established sessions!")
        offensive.append("Understand baseline outbound traffic patterns to spot noisy connections.")
        defensive.append("Investigate unexpected outbound sessions to unfamiliar IPs or non-standard high ports.")

    elif tool_id == "l5_lsof":
        lines = [l for l in output.splitlines() if "LISTEN" in l or "ESTABLISHED" in l]
        findings.append(f"Captured {len(lines)} active listening/established socket file descriptors.")
        offensive.append("Identify which binaries own open network ports.")
        defensive.append("Correlate unknown PIDs with `/proc/<pid>/exe` to detect masquerading processes.")

    elif tool_id == "l5_cookies":
        cookies = re.findall(r"(?im)^set-cookie:\s*(.+)$", output)
        if not cookies:
            findings.append("No `Set-Cookie` headers issued on this endpoint.")
        else:
            findings.append(f"Analyzed {len(cookies)} Set-Cookie header(s).")
            for c in cookies:
                name = c.split("=")[0].strip()
                cl = c.lower()
                issues = []
                if "httponly" not in cl:
                    issues.append("missing HttpOnly")
                    severity = _bump_sev(severity, "MEDIUM")
                if "secure" not in cl:
                    issues.append("missing Secure")
                    severity = _bump_sev(severity, "MEDIUM")
                if "samesite" not in cl:
                    issues.append("missing SameSite")
                    severity = _bump_sev(severity, "LOW")
                if issues:
                    findings.append(f"Cookie `{name}`: {', '.join(issues)}.")
                else:
                    findings.append(f"Cookie `{name}` enforces HttpOnly, Secure, and SameSite.")
        offensive.append("Cookies missing HttpOnly can be stolen via XSS; missing SameSite increases CSRF exposure.")
        defensive.append("Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on all session identifiers.")

    # --- LAYER 4 ---
    elif tool_id in ("l4_nmap_st", "l4_nmap_fast", "l4_nmap_udp"):
        open_ports = re.findall(r"(?m)^(\d+/(?:tcp|udp))\s+open\s+(\S+)(.*)$", output)
        if open_ports:
            findings.append(f"Discovered {len(open_ports)} open port(s): " + ", ".join(f"{p} ({s})" for p, s, _ in open_ports[:12]))
            high_risk = {"21/tcp", "23/tcp", "445/tcp", "3389/tcp", "6379/tcp", "27017/tcp", "161/udp"}
            med_risk = {"22/tcp", "3306/tcp", "5432/tcp", "8080/tcp"}
            for p, svc, extra in open_ports:
                if p in high_risk:
                    severity = _bump_sev(severity, "HIGH")
                    findings.append(f"High-risk service exposed: {p} ({svc} {extra.strip()})")
                elif p in med_risk:
                    severity = _bump_sev(severity, "MEDIUM")
                    findings.append(f"Sensitive admin/DB service exposed: {p} ({svc} {extra.strip()})")
        else:
            findings.append("No open ports detected in the scanned range (ports are closed or filtered).")
        offensive.append("Target identified open services for version-specific vulnerability research and credential/config audits.")
        defensive.append("Minimize exposed attack surface: close unused ports, place admin/DB services behind VPN, and enforce rate limiting.")

    elif tool_id == "l4_nc":
        if "succeeded" in low or "open" in low:
            findings.append("Target TCP port is OPEN and accepting connections.")
        else:
            findings.append("Target TCP port appears CLOSED or filtered (connection refused/timed out).")
        offensive.append("Confirm reachability before launching deeper Layer 7/application probes.")
        defensive.append("Verify that only intended ingress/egress ports succeed across firewall boundaries.")

    elif tool_id == "l4_hping":
        if "flags=sa" in low:
            findings.append("Received SYN-ACK (`flags=SA`) — target port is OPEN.")
        elif "flags=ra" in low:
            findings.append("Received RST-ACK (`flags=RA`) — target port is CLOSED (host is alive).")
        elif "100% packet loss" in low:
            findings.append("100% packet loss — target port is likely FILTERED by a stateful firewall or host is down.")
        else:
            findings.append("SYN probe completed; review raw flags and RTT values.")
        offensive.append("Compare SYN responses against firewall filtering behavior.")
        defensive.append("Configure IDS/IPS to alert on anomalous SYN probe bursts without completing TCP handshakes.")

    # --- LAYER 3 ---
    elif tool_id == "l3_ip_addr":
        ifaces = [l.split()[0] for l in output.splitlines() if l.strip()]
        findings.append(f"Active/configured interfaces ({len(ifaces)}): {', '.join(ifaces[:10])}")
        if any(x.startswith(("tun", "wg", "ppp")) for x in ifaces):
            findings.append("VPN tunnel interface detected (tun/wg/ppp).")
        offensive.append("Identify dual-homed interfaces or bridged subnets that may enable pivoting.")
        defensive.append("Verify only expected interfaces are UP and check for unintended IPv6 exposure.")

    elif tool_id == "l3_ip_route":
        gw = re.search(r"default via (\S+) dev (\S+)", output)
        if gw:
            findings.append(f"Default gateway: {gw.group(1)} via interface `{gw.group(2)}`.")
        else:
            findings.append("No standard IPv4 default gateway found in routing table.")
        offensive.append("Map local subnet ranges and gateway IPs for authorized internal network testing.")
        defensive.append("Ensure VPN traffic does not leak via the physical Wi-Fi default route.")

    elif tool_id == "l3_ping":
        ttl_m = re.search(r"ttl=(\d+)", low)
        loss_m = re.search(r"(\d+)% packet loss", low)
        if ttl_m:
            ttl = int(ttl_m.group(1))
            if ttl <= 64:
                os_hint = "Linux / Unix / Android / macOS (initial TTL ~64)"
            elif ttl <= 128:
                os_hint = "Windows (initial TTL ~128)"
            else:
                os_hint = "Network Appliance / Router / Solaris (initial TTL ~255)"
            findings.append(f"Observed TTL={ttl} -> Passive OS Hint: {os_hint}.")
        if loss_m:
            loss = int(loss_m.group(1))
            findings.append(f"ICMP Packet Loss: {loss}%.")
            if loss == 100:
                findings.append("Host did not respond to ICMP Echo (may be down or dropping ICMP at firewall).")
        offensive.append("Use TTL hints alongside TCP/banner data to corroborate target OS.")
        defensive.append("ICMP rate-limiting is recommended over blind blocking so Path MTU Discovery continues working.")

    elif tool_id in ("l3_trace", "l3_mtr"):
        hops = len([l for l in output.splitlines() if re.match(r"^\s*\d+[\.\s]", l)])
        stars = output.count("* * *")
        findings.append(f"Mapped approximately {hops} Layer 3 hop(s).")
        if stars > 0:
            findings.append(f"{stars} hop(s) did not return ICMP Time Exceeded (filtering or rate-limiting).")
        offensive.append("Identify upstream ISP/cloud ingress hops and firewall boundaries.")
        defensive.append("Check for unexpected route hijacks, asymmetric paths, or packet-loss bottlenecks.")

    # --- LAYER 2 ---
    elif tool_id in ("l2_neigh", "l2_arp"):
        mac_to_ips: dict[str, list[str]] = {}
        for line in output.splitlines():
            ip_m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
            mac_m = re.search(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", line)
            if ip_m and mac_m:
                mac = mac_m.group(0).lower()
                ip = ip_m.group(0)
                mac_to_ips.setdefault(mac, [])
                if ip not in mac_to_ips[mac]:
                    mac_to_ips[mac].append(ip)
        findings.append(f"Tracked {sum(len(v) for v in mac_to_ips.values())} IP-to-MAC neighbor entry(ies).")
        dups = {m: ips for m, ips in mac_to_ips.items() if len(ips) > 1 and m != "00:00:00:00:00:00"}
        if dups:
            severity = _bump_sev(severity, "HIGH")
            for m, ips in dups.items():
                findings.append(f"POTENTIAL ARP SPOOFING / MITM: MAC `{m}` claims multiple IPs: {', '.join(ips)}")
        else:
            findings.append("No duplicate MAC-to-IP collisions detected in the local ARP cache.")
        offensive.append("Identifies active Layer 2 peers and the local gateway MAC address.")
        defensive.append("Enable Dynamic ARP Inspection (DAI) on managed switches and investigate any duplicate MAC alerts immediately.")

    elif tool_id == "l2_link":
        if "PROMISC" in output:
            severity = _bump_sev(severity, "HIGH")
            findings.append("PROMISC flag detected on an interface! A local sniffer (tcpdump/Wireshark/Bettercap) may be capturing all frames.")
        else:
            findings.append("No interfaces report PROMISC (promiscuous) mode.")
        if "state UP" in output:
            findings.append("One or more Layer 2 links are UP and passing frames.")
        offensive.append("Check MAC address randomization status before connecting to monitored networks.")
        defensive.append("Audit any unexpected PROMISC interface or elevated RX/TX dropped frame counters.")

    elif tool_id == "l2_arping":
        if "unicast reply" in low or "bytes from" in low:
            findings.append("Target responded at Layer 2 (ARP), confirming host presence on the local broadcast domain.")
        else:
            findings.append("No Layer 2 ARP replies received (host offline, different subnet, or wrong interface).")
        offensive.append("Effective for discovering stealthy LAN hosts that drop Layer 3 ICMP pings.")
        defensive.append("Use VLAN segmentation and port security to limit Layer 2 broadcast discovery.")

    # --- LAYER 1 ---
    elif tool_id == "l1_sysfs":
        up_ifaces = re.findall(r"(?m)^(\S+)\s+\|\s+operstate=up", output)
        findings.append(f"Physical interfaces reporting UP state: {', '.join(up_ifaces) if up_ifaces else 'None detected'}.")
        if "soft blocked: yes" in low or "hard blocked: yes" in low:
            severity = _bump_sev(severity, "LOW")
            findings.append("One or more wireless radios are soft-blocked or hard-blocked via rfkill.")
        offensive.append("Confirm physical adapter carrier and radio state before launching wireless/LAN assessments.")
        defensive.append("Disable unused radios (Bluetooth/Wi-Fi) via rfkill to shrink the physical/RF attack surface.")

    elif tool_id == "l1_iw_link":
        sig_m = re.search(r"signal:\s*(-\d+)\s*dBm", output)
        freq_m = re.search(r"freq:\s*(\d+)", output)
        bssid_m = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", output)
        if bssid_m:
            findings.append(f"Associated AP BSSID: {bssid_m.group(1)}")
        if freq_m:
            freq = int(freq_m.group(1))
            band = "5 GHz" if freq >= 5000 else "2.4 GHz"
            findings.append(f"Operating Frequency: {freq} MHz ({band})")
        if sig_m:
            rssi = int(sig_m.group(1))
            quality = "Strong" if rssi >= -60 else ("Moderate" if rssi >= -75 else "Weak")
            findings.append(f"RF Signal Strength: {rssi} dBm ({quality})")
        if not findings:
            findings.append("Interface is not currently associated with a Wi-Fi AP (or requires root).")
        offensive.append("Stronger-than-normal RSSI from an unfamiliar BSSID can indicate an Evil Twin AP nearby.")
        defensive.append("Verify connected BSSID against known corporate/home AP MAC addresses and prefer WPA3.")

    elif tool_id == "l1_iw_dev":
        if "type monitor" in low:
            findings.append("Wireless adapter is currently in MONITOR mode (ready for passive 802.11 capture).")
        elif "type managed" in low:
            findings.append("Wireless adapter is in standard MANAGED client mode.")
        else:
            findings.append("Enumerated wireless devices; review raw output for PHY capabilities.")
        offensive.append("Confirm monitor mode / external USB OTG adapter detection before Wi-Fi audits.")
        defensive.append("Return adapters to managed mode when not actively conducting authorized wireless testing.")

    elif tool_id == "l1_ethtool":
        if "link detected: yes" in low:
            findings.append("Physical link carrier detected (cable/adapter active).")
        elif "link detected: no" in low:
            findings.append("No physical carrier detected on this interface.")
        else:
            findings.append("NIC telemetry collected; review speed/duplex fields.")
        offensive.append("Verify wired/USB Ethernet link speed before high-throughput scans.")
        defensive.append("Physical carrier loss or duplex mismatches can cause silent packet drops and IDS blind spots.")

    if not findings:
        findings.append("Command completed. Review the raw terminal output for manual verification.")

    summary = f"[{severity}] {findings[0]}"
    return {
        "severity": severity,
        "summary": summary,
        "findings": findings,
        "offensive": offensive or ["Use this data to inform authorized testing scope."],
        "defensive": defensive or ["Baseline this output and monitor for unexpected drift."],
    }


def format_interpretation_md(interp: dict[str, Any]) -> str:
    sev = interp["severity"]
    badge = {
        "CRITICAL": "🔴 CRITICAL",
        "HIGH": "🟠 HIGH",
        "MEDIUM": "🟡 MEDIUM",
        "LOW": "🔵 LOW",
        "INFO": "🟢 INFO",
    }.get(sev, sev)

    lines = [
        f"### Severity: {badge}",
        f"**Summary:** {interp['summary']}",
        "",
        "**Key Findings:**",
    ]
    for f in interp["findings"]:
        lines.append(f"- {f}")
    lines.append("")
    lines.append("**Offensive Security Application (Red Team):**")
    for o in interp["offensive"]:
        lines.append(f"- {o}")
    lines.append("")
    lines.append("**Defensive Security Application (Blue Team):**")
    for d in interp["defensive"]:
        lines.append(f"- {d}")
    return "\n".join(lines)


# ==============================================================================
# COMMAND EXECUTION ENGINE
# ==============================================================================
def execute_single(layer: str, tool_name: str, target: str, ports: str, iface: str) -> dict[str, Any]:
    target = (target or "example.com").strip()
    ports = (ports or "22,80,443,8080").strip()
    port_single = ports.split(",")[0].strip() if ports else "443"
    iface = (iface or "wlan0").strip()

    meta = TOOLS[layer][tool_name]
    cmd = [
        part.format(target=target, ports=ports, port_single=port_single, iface=iface)
        for part in meta["cmd"]
    ]
    cmd_preview = " ".join(shlex.quote(c) for c in cmd)

    stdin_data = None
    if meta["stdin_mode"] == "quit":
        stdin_data = "Q\n"
    elif meta["stdin_mode"] == "target":
        stdin_data = target

    returncode = 0
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=35,
        )
        returncode = proc.returncode
        output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        output = output.strip() or "(Command finished with no output)"

        if "Operation not permitted" in output or ("socket" in output.lower() and proc.returncode != 0):
            output += (
                "\n\n[NetHunter Note]: This tool requires raw socket or kernel access, "
                "which non-rooted Android kernels block. Use a rootless-friendly tool "
                "(marked without [Root]) such as nmap -sT, nc, curl, dig, openssl, ss, or ip."
            )
    except FileNotFoundError:
        returncode = 127
        output = f"Error: '{cmd[0]}' is not installed. Install it in Kali NetHunter via apt."
    except subprocess.TimeoutExpired:
        returncode = 124
        output = "Error: Command timed out after 35 seconds."
    except Exception as exc:
        returncode = 1
        output = f"Error: {exc}"

    interp = interpret_output(meta["id"], output, returncode)
    return {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "layer": layer,
        "tool": tool_name,
        "role": meta["role"],
        "target": target,
        "cmd": cmd_preview,
        "output": output,
        "interpretation": interp,
    }


# ==============================================================================
# PDF SECURITY REPORT GENERATOR (fpdf2)
# ==============================================================================
def pdf_safe(text: str) -> str:
    """Sanitizes text to Latin-1 safe characters so core PDF fonts never crash."""
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2192": "->",
        "\t": "    ",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    return text.encode("latin-1", "replace").decode("latin-1")


class SecurityReportPDF(FPDF):
    def header(self):
        self.set_fill_color(20, 30, 48)
        self.rect(0, 0, 210, 16, "F")
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(255, 255, 255)
        self.set_xy(10, 4)
        self.cell(0, 8, "KALI NETHUNTER | OSI 7-LAYER SECURITY ASSESSMENT REPORT", align="L")
        self.ln(14)

    def footer(self):
        self.set_y(-13)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(110, 110, 110)
        self.cell(
            0,
            8,
            f"Authorized Security Testing Only | Page {self.page_no()}/{{nb}}",
            align="C",
        )


def build_pdf_report(
    report_title: str,
    analyst_name: str,
    scope_notes: str,
    history: list[dict[str, Any]],
) -> tuple[str, str | None]:
    if not history:
        return "No scan results in session history yet. Run at least one tool or playbook first.", None

    report_dir = os.path.expanduser("~/osi_reports")
    os.makedirs(report_dir, exist_ok=True)
    ts_file = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(report_dir, f"osi_security_report_{ts_file}.pdf")

    pdf = SecurityReportPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    # Title Block
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(20, 30, 48)
    pdf.multi_cell(0, 9, pdf_safe(report_title or "OSI 7-Layer Network Security Report"))
    pdf.ln(2)

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(60, 60, 60)
    generated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    targets_tested = sorted({h["target"] for h in history})
    meta_lines = [
        f"Generated: {generated_at}",
        f"Analyst / Operator: {analyst_name or 'NetHunter Operator'}",
        f"Targets Covered: {', '.join(targets_tested)}",
        f"Total Checks Executed: {len(history)}",
    ]
    if scope_notes and scope_notes.strip():
        meta_lines.append(f"Scope / Notes: {scope_notes.strip()}")
    for line in meta_lines:
        pdf.multi_cell(0, 5.5, pdf_safe(line))
    pdf.ln(4)

    # Executive Severity Breakdown
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for item in history:
        sev = item["interpretation"]["severity"]
        counts[sev] = counts.get(sev, 0) + 1

    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 30, 48)
    pdf.cell(0, 7, "1. Executive Severity Summary", ln=True)
    pdf.ln(1)

    box_w = 36
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        r, g, b = SEVERITY_COLORS[sev]
        pdf.set_fill_color(r, g, b)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(box_w, 8, f"{sev}: {counts[sev]}", border=0, align="C", fill=True)
        pdf.cell(2, 8, "")
    pdf.ln(12)

    # Summary Table
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 30, 48)
    pdf.cell(0, 7, "2. Assessment Overview Table", ln=True)
    pdf.ln(1)

    pdf.set_fill_color(230, 236, 244)
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(20, 30, 48)
    pdf.cell(8, 7, "#", border=1, fill=True)
    pdf.cell(42, 7, "OSI Layer", border=1, fill=True)
    pdf.cell(72, 7, "Tool / Check", border=1, fill=True)
    pdf.cell(22, 7, "Role", border=1, fill=True)
    pdf.cell(24, 7, "Target", border=1, fill=True)
    pdf.cell(22, 7, "Severity", border=1, fill=True, ln=True)

    pdf.set_font("Helvetica", "", 8)
    for idx, item in enumerate(history, 1):
        sev = item["interpretation"]["severity"]
        pdf.set_text_color(30, 30, 30)
        pdf.cell(8, 6.5, str(idx), border=1)
        pdf.cell(42, 6.5, pdf_safe(item["layer"][:24]), border=1)
        pdf.cell(72, 6.5, pdf_safe(item["tool"][:40]), border=1)
        pdf.cell(22, 6.5, pdf_safe(item["role"]), border=1)
        pdf.cell(24, 6.5, pdf_safe(item["target"][:14]), border=1)
        r, g, b = SEVERITY_COLORS.get(sev, (50, 50, 50))
        pdf.set_text_color(r, g, b)
        pdf.set_font("Helvetica", "B", 8)
        pdf.cell(22, 6.5, sev, border=1, ln=True)
        pdf.set_font("Helvetica", "", 8)

    pdf.ln(6)

    # Detailed Findings per Check
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 30, 48)
    pdf.cell(0, 7, "3. Detailed Findings, Interpretations & Raw Evidence", ln=True)
    pdf.ln(2)

    for idx, item in enumerate(history, 1):
        interp = item["interpretation"]
        sev = interp["severity"]
        r, g, b = SEVERITY_COLORS.get(sev, (40, 40, 40))

        pdf.set_fill_color(r, g, b)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 10)
        banner = f"[{idx}] {sev} | {item['layer']} - {item['tool']}"
        pdf.multi_cell(0, 7, pdf_safe(banner), fill=True)

        pdf.set_text_color(40, 40, 40)
        pdf.set_font("Helvetica", "I", 8.5)
        pdf.cell(
            0,
            5.5,
            pdf_safe(f"Time: {item['timestamp']}  |  Target: {item['target']}  |  Role: {item['role']}"),
            ln=True,
        )

        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(0, 5, "Executed Command:", ln=True)
        pdf.set_fill_color(244, 246, 248)
        pdf.set_font("Courier", "", 8)
        pdf.multi_cell(0, 4.5, pdf_safe(item["cmd"]), border=1, fill=True)
        pdf.ln(1.5)

        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(0, 5, "Automated Security Interpretation:", ln=True)
        pdf.set_font("Helvetica", "", 8.5)
        for f_line in interp["findings"]:
            pdf.multi_cell(0, 4.5, pdf_safe(f"  * {f_line}"))

        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(0, 5, "Offensive Context (Red Team):", ln=True)
        pdf.set_font("Helvetica", "", 8.5)
        for o_line in interp["offensive"]:
            pdf.multi_cell(0, 4.5, pdf_safe(f"  - {o_line}"))

        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(0, 5, "Defensive Remediation (Blue Team):", ln=True)
        pdf.set_font("Helvetica", "", 8.5)
        for d_line in interp["defensive"]:
            pdf.multi_cell(0, 4.5, pdf_safe(f"  - {d_line}"))
        pdf.ln(1.5)

        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(0, 5, "Raw Terminal Output:", ln=True)
        raw = item["output"]
        if len(raw) > 3500:
            raw = raw[:3500] + "\n... [Output truncated for PDF readability] ..."
        pdf.set_fill_color(248, 248, 248)
        pdf.set_font("Courier", "", 7.2)
        pdf.multi_cell(0, 3.8, pdf_safe(raw), border=1, fill=True)
        pdf.ln(5)

    pdf.output(out_path)
    return f"PDF report generated successfully ({len(history)} checks): `{out_path}`", out_path


# ==============================================================================
# GRADIO UI HELPERS
# ==============================================================================
def filtered_tools(layer: str, role_filter: str) -> list[str]:
    layer_tools = TOOLS[layer]
    if role_filter == "All":
        return list(layer_tools.keys())
    return [
        name for name, meta in layer_tools.items()
        if meta["role"] == role_filter or meta["role"] == "Both"
    ]


def describe_tool(layer: str, tool_name: str) -> str:
    if not tool_name or tool_name not in TOOLS[layer]:
        return "Select a tool to view its offensive/defensive purpose."
    meta = TOOLS[layer][tool_name]
    priv = "Root / CAP_NET_RAW recommended" if meta["root"] else "Rootless-friendly (works on non-rooted NetHunter)"
    return (
        f"**Role:** `{meta['role']}`  |  **Privileges:** `{priv}`\n\n"
        f"**Purpose:** {meta['desc']}"
    )


def on_layer_or_filter_change(layer: str, role_filter: str):
    choices = filtered_tools(layer, role_filter)
    val = choices[0] if choices else None
    return gr.Dropdown(choices=choices, value=val), describe_tool(layer, val)


def on_tool_select(layer: str, tool_name: str):
    return describe_tool(layer, tool_name)


def history_to_table(history: list[dict[str, Any]]) -> list[list[Any]]:
    rows = []
    for idx, h in enumerate(history, 1):
        rows.append([
            idx,
            h["timestamp"].split(" ")[1],
            h["layer"],
            h["tool"],
            h["role"],
            h["target"],
            h["interpretation"]["severity"],
        ])
    return rows


def run_single_handler(
    layer: str,
    tool_name: str,
    target: str,
    ports: str,
    iface: str,
    history: list[dict[str, Any]],
):
    if not tool_name:
        return "", "Select a valid tool first.", "", history, history_to_table(history)
    record = execute_single(layer, tool_name, target, ports, iface)
    updated = list(history) + [record]
    interp_md = format_interpretation_md(record["interpretation"])
    return (
        record["cmd"],
        interp_md,
        record["output"],
        updated,
        history_to_table(updated),
    )


def run_playbook_handler(
    playbook_name: str,
    target: str,
    ports: str,
    iface: str,
    history: list[dict[str, Any]],
):
    steps = PLAYBOOKS[playbook_name]
    updated = list(history)
    report_blocks = [f"## Playbook Completed: {playbook_name}\n**Target:** `{target}`\n"]
    for layer, tool_name in steps:
        rec = execute_single(layer, tool_name, target, ports, iface)
        updated.append(rec)
        interp = rec["interpretation"]
        report_blocks.append(
            f"---\n### {layer} — {tool_name}\n"
            f"- **Severity:** `{interp['severity']}`\n"
            f"- **Command:** `{rec['cmd']}`\n"
            f"- **Summary:** {interp['summary']}\n"
        )
    report_blocks.append("\nAll outputs have been logged to **Session History & PDF Report**.")
    return "\n".join(report_blocks), updated, history_to_table(updated)


def clear_history_handler():
    return [], [], "Session history cleared.", None


# ==============================================================================
# GRADIO APPLICATION LAYOUT (MOBILE-FRIENDLY)
# ==============================================================================
DEFAULT_LAYER = "Layer 7: Application"
DEFAULT_TOOLS = list(TOOLS[DEFAULT_LAYER].keys())

with gr.Blocks(title="OSI 7-Layer Security Toolkit (Kali NetHunter)") as demo:
    history_state = gr.State([])

    gr.Markdown(
        "# OSI 7-Layer Offensive & Defensive Security Toolkit\n"
        "Mobile-friendly Kali NetHunter command center covering **Layers 1 through 7** with automated "
        "security output interpretation, one-click playbooks, and downloadable **PDF Security Reports**. "
        "_Only test systems you own or have explicit authorization to assess._"
    )

    with gr.Row():
        target_in = gr.Textbox(
            value="example.com",
            label="Target Domain / IP / String",
            placeholder="example.com or 192.168.1.1",
        )
        ports_in = gr.Textbox(
            value="22,80,443,8080",
            label="Port(s) (Layer 4)",
            placeholder="22,80,443,8080",
        )
        iface_in = gr.Textbox(
            value="wlan0",
            label="Interface (Layer 1–2)",
            placeholder="wlan0 / eth0",
        )

    with gr.Tabs():
        with gr.Tab("1. Single Tool (L1–L7)"):
            with gr.Row():
                layer_dd = gr.Dropdown(
                    choices=list(TOOLS.keys()),
                    value=DEFAULT_LAYER,
                    label="Select OSI Layer (1–7)",
                )
                role_radio = gr.Radio(
                    choices=["All", "Offensive", "Defensive"],
                    value="All",
                    label="Filter by Security Role",
                )

            tool_dd = gr.Dropdown(
                choices=DEFAULT_TOOLS,
                value=DEFAULT_TOOLS[0],
                label="Select Security Tool",
            )
            tool_info_md = gr.Markdown(describe_tool(DEFAULT_LAYER, DEFAULT_TOOLS[0]))
            run_btn = gr.Button("Run Security Check", variant="primary")

            cmd_out = gr.Textbox(label="Executed Command", interactive=False)
            interp_out = gr.Markdown(label="Automated Security Interpretation")
            raw_out = gr.Textbox(label="Raw Terminal Output", lines=16, interactive=False)

        with gr.Tab("2. Multi-Layer Playbooks"):
            gr.Markdown(
                "Run a curated chain of rootless-safe checks across multiple OSI layers in one tap. "
                "Every result is automatically interpreted and added to your PDF report."
            )
            playbook_dd = gr.Dropdown(
                choices=list(PLAYBOOKS.keys()),
                value=list(PLAYBOOKS.keys())[0],
                label="Choose Security Playbook",
            )
            run_pb_btn = gr.Button("Run Full Playbook", variant="primary")
            pb_summary_md = gr.Markdown("Playbook results will appear here.")

        with gr.Tab("3. History & PDF Security Report"):
            gr.Markdown(
                "Every tool and playbook you run is recorded below. Customize the report metadata "
                "and export a structured **PDF Security Report** containing severity ratings, "
                "Red/Blue interpretations, commands, and raw terminal evidence."
            )
            history_tbl = gr.Dataframe(
                headers=["#", "Time", "OSI Layer", "Tool", "Role", "Target", "Severity"],
                interactive=False,
                label="Recorded Checks in Current Session",
            )

            with gr.Row():
                rep_title_in = gr.Textbox(
                    value="OSI 7-Layer Security Assessment Report",
                    label="PDF Report Title",
                )
                analyst_in = gr.Textbox(
                    value="Kali NetHunter Operator",
                    label="Analyst / Operator Name",
                )
            scope_in = gr.Textbox(
                value="",
                label="Engagement Scope / Notes (Optional)",
                placeholder="e.g., Authorized baseline check of lab environment",
            )

            with gr.Row():
                export_btn = gr.Button("Generate PDF Security Report", variant="primary")
                clear_btn = gr.Button("Clear Session History", variant="stop")

            pdf_status_md = gr.Markdown("")
            pdf_file_out = gr.File(label="Download PDF Security Report", interactive=False)

    layer_dd.change(
        fn=on_layer_or_filter_change,
        inputs=[layer_dd, role_radio],
        outputs=[tool_dd, tool_info_md],
    )
    role_radio.change(
        fn=on_layer_or_filter_change,
        inputs=[layer_dd, role_radio],
        outputs=[tool_dd, tool_info_md],
    )
    tool_dd.change(
        fn=on_tool_select,
        inputs=[layer_dd, tool_dd],
        outputs=[tool_info_md],
    )
    run_btn.click(
        fn=run_single_handler,
        inputs=[layer_dd, tool_dd, target_in, ports_in, iface_in, history_state],
        outputs=[cmd_out, interp_out, raw_out, history_state, history_tbl],
    )
    run_pb_btn.click(
        fn=run_playbook_handler,
        inputs=[playbook_dd, target_in, ports_in, iface_in, history_state],
        outputs=[pb_summary_md, history_state, history_tbl],
    )
    export_btn.click(
        fn=build_pdf_report,
        inputs=[rep_title_in, analyst_in, scope_in, history_state],
        outputs=[pdf_status_md, pdf_file_out],
    )
    clear_btn.click(
        fn=clear_history_handler,
        inputs=[],
        outputs=[history_state, history_tbl, pdf_status_md, pdf_file_out],
    )

if __name__ == "__main__":
    demo.launch(server_name="127.0.0.1", server_port=7860, share=False)
