"""
OSI 7-Layer & OWASP Defensive Security Audit Suite (Kali NetHunter / Gradio)
===========================================================================
A clean, well-commented, mobile-friendly Gradio web application designed for
defensive security engineers and authorized assessors running Kali NetHunter
in Termux (or any Linux environment).

Core Capabilities:
  1. OSI 7-Layer Diagnostic & Defensive Toolkit (Layers 1 through 7)
     - Rootless-friendly checks alongside optional root diagnostics.
     - Automated output interpreter providing severity ratings and Blue/Red context.
  2. Complete 13-Domain OWASP Web Application Security Testing Checklist
     - Covers Information Gathering through HTML5 with built-in defensive guidance.
     - Interactive status tracking (Not Tested, Pass, Fail, Needs Review, N/A),
       severity tagging, analyst evidence notes, and JSON save/resume.
  3. Curated Defensive & Baseline Playbooks
     - One-tap rootless sweeps across multiple OSI layers.
  4. Unified Executive PDF Security Report Generator (fpdf2)
     - Exports OSI technical evidence + OWASP checklist compliance results into
       a single, structured PDF report saved to ~/osi_reports/.

Usage:
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip gradio fpdf2
  .venv/bin/python osi_net_app-v2.py
  # Open http://127.0.0.1:7860 in your browser.

Disclaimer:
  Only assess systems, networks, and applications you own or have explicit
  written authorization to test.
"""

import datetime
import json
import os
import re
import shlex
import subprocess
from typing import Any

import gradio as gr
from fpdf import FPDF

# ==============================================================================
# 1. CONSTANTS & SEVERITY STYLING
# ==============================================================================
SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_COLORS: dict[str, tuple[int, int, int]] = {
    "CRITICAL": (180, 20, 20),
    "HIGH": (210, 65, 30),
    "MEDIUM": (205, 130, 0),
    "LOW": (40, 120, 185),
    "INFO": (55, 135, 80),
}

CHECKLIST_STATUSES: list[str] = [
    "Not Tested",
    "Pass",
    "Fail",
    "Needs Review",
    "N/A",
]

REPORT_DIR = os.path.expanduser("~/osi_reports")
STATE_DIR = os.path.expanduser("~/osi_audit_states")


# ==============================================================================
# 2. OSI 7-LAYER DIAGNOSTIC & DEFENSIVE TOOL CATALOG
# ==============================================================================
# Each tool uses parameterized argument lists (never shell=True with raw user
# input) to prevent command injection. Where sh -c is required for pipelines,
# the target is passed strictly as positional parameter "$1".
TOOLS: dict[str, dict[str, dict[str, Any]]] = {
    "Layer 7: Application": {
        "HTTP Security Headers Audit (curl)": {
            "id": "l7_headers",
            "role": "Defensive",
            "root": False,
            "desc": "Inspects HTTP response headers for missing browser protections (HSTS, CSP, X-Frame-Options, XCTO, Referrer-Policy) and verbose Server/X-Powered-By leakage.",
            "cmd": ["curl", "-I", "-L", "-s", "-S", "--max-time", "15", "https://{target}"],
            "stdin_mode": None,
        },
        "CORS & Allowed HTTP Methods Check (curl)": {
            "id": "l7_cors",
            "role": "Both",
            "root": False,
            "desc": "Sends an OPTIONS preflight with an external Origin header to verify strict CORS allowlisting and check advertised HTTP verbs.",
            "cmd": [
                "curl", "-i", "-s", "-S", "-X", "OPTIONS",
                "-H", "Origin: https://untrusted.example",
                "--max-time", "15", "https://{target}",
            ],
            "stdin_mode": None,
        },
        "Public Metadata Hygiene: robots.txt & security.txt (curl)": {
            "id": "l7_robots",
            "role": "Defensive",
            "root": False,
            "desc": "Reviews robots.txt for inadvertently disclosed admin/staging paths and verifies /.well-known/security.txt (RFC 9116) disclosure contact.",
            "cmd": [
                "sh", "-c",
                'echo "=== robots.txt ==="; curl -s -S --max-time 10 "https://$1/robots.txt" | head -n 40; '
                'echo ""; echo "=== /.well-known/security.txt ==="; curl -s -S --max-time 10 "https://$1/.well-known/security.txt" | head -n 30',
                "_", "{target}",
            ],
            "stdin_mode": None,
        },
        "User-Agent Response Comparison (Desktop vs Mobile)": {
            "id": "l7_ua_diff",
            "role": "Defensive",
            "root": False,
            "desc": "Compares HTTP status and headers served to a Desktop browser vs a Mobile User-Agent to verify consistent security headers across channels.",
            "cmd": [
                "sh", "-c",
                'echo "=== Desktop UA ==="; curl -I -s -S --max-time 10 -A "Mozilla/5.0 (X11; Linux x86_64)" "https://$1" | head -n 20; '
                'echo ""; echo "=== Mobile UA ==="; curl -I -s -S --max-time 10 -A "Mozilla/5.0 (Linux; Android 14; Mobile)" "https://$1" | head -n 20',
                "_", "{target}",
            ],
            "stdin_mode": None,
        },
        "DNS Posture: A/AAAA/MX/NS Records (dig)": {
            "id": "l7_dns_recon",
            "role": "Both",
            "root": False,
            "desc": "Queries core DNS records via 1.1.1.1 to inventory hosting IPs, mail exchangers, and authoritative nameservers.",
            "cmd": [
                "dig", "@1.1.1.1", "{target}", "A", "{target}", "AAAA",
                "{target}", "MX", "{target}", "NS", "+noall", "+answer",
            ],
            "stdin_mode": None,
        },
        "Email Anti-Spoofing: SPF & DMARC Audit (dig)": {
            "id": "l7_spf_dmarc",
            "role": "Defensive",
            "root": False,
            "desc": "Validates SPF (-all) and DMARC (p=quarantine/reject) TXT records to defend against domain spoofing and phishing.",
            "cmd": [
                "dig", "@1.1.1.1", "{target}", "TXT", "_dmarc.{target}", "TXT",
                "+noall", "+answer",
            ],
            "stdin_mode": None,
        },
        "DNS Zone Transfer Hardening Check (dig AXFR)": {
            "id": "l7_axfr",
            "role": "Defensive",
            "root": False,
            "desc": "Verifies that authoritative nameservers properly refuse unauthenticated AXFR zone transfer requests.",
            "cmd": ["dig", "AXFR", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 6: Presentation": {
        "TLS Handshake, Protocol & Cipher Audit (openssl)": {
            "id": "l6_tls",
            "role": "Defensive",
            "root": False,
            "desc": "Inspects negotiated TLS version (TLS 1.2/1.3 vs deprecated 1.0/1.1), cipher strength, and certificate chain trust on port 443.",
            "cmd": [
                "openssl", "s_client", "-connect", "{target}:443",
                "-servername", "{target}",
            ],
            "stdin_mode": "quit",
        },
        "X.509 Certificate Expiry & SAN Inventory (openssl)": {
            "id": "l6_x509",
            "role": "Defensive",
            "root": False,
            "desc": "Extracts certificate Subject, Issuer, expiration date, and Subject Alternative Names (SANs) for asset inventory and renewal tracking.",
            "cmd": [
                "sh", "-c",
                'printf "Q\\n" | openssl s_client -connect "$1:443" -servername "$1" 2>/dev/null | '
                'openssl x509 -noout -subject -issuer -dates -ext subjectAltName',
                "_", "{target}",
            ],
            "stdin_mode": None,
        },
        "Encoding Inspector: Base64 & Hex (base64/od)": {
            "id": "l6_encode",
            "role": "Both",
            "root": False,
            "desc": "Displays Base64 and raw Hex representations of the target string to aid in analyzing encoded tokens or WAF normalization.",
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
        "Local Listening Sockets Audit (ss -tulnp)": {
            "id": "l5_listen",
            "role": "Defensive",
            "root": False,
            "desc": "Lists local TCP/UDP listeners to identify unintended services bound to 0.0.0.0 / [::] instead of 127.0.0.1.",
            "cmd": ["ss", "-tulnp"],
            "stdin_mode": None,
        },
        "Active Established Sessions Review (ss)": {
            "id": "l5_estab",
            "role": "Defensive",
            "root": False,
            "desc": "Audits live established TCP connections on this host to spot anomalous outbound sessions or unauthorized listeners.",
            "cmd": ["ss", "-tanp", "state", "established"],
            "stdin_mode": None,
        },
        "Open Network Socket Ownership (lsof)": {
            "id": "l5_lsof",
            "role": "Defensive",
            "root": False,
            "desc": "Maps active network sockets to process IDs (PIDs) and binaries for local incident triage.",
            "cmd": ["lsof", "-i", "-P", "-n"],
            "stdin_mode": None,
        },
        "HTTP Session Cookie Flags Audit (curl)": {
            "id": "l5_cookies",
            "role": "Defensive",
            "root": False,
            "desc": "Checks Set-Cookie headers for HttpOnly, Secure, and SameSite attributes to mitigate XSS cookie theft and CSRF.",
            "cmd": ["curl", "-I", "-L", "-s", "-S", "--max-time", "15", "https://{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 4: Transport": {
        "Rootless TCP Port & Service Inventory (nmap -sT)": {
            "id": "l4_nmap_st",
            "role": "Both",
            "root": False,
            "desc": "Performs a rootless TCP connect scan with light service detection across specified ports to verify firewall exposure.",
            "cmd": ["nmap", "-sT", "-Pn", "-sV", "--version-light", "-p", "{ports}", "{target}"],
            "stdin_mode": None,
        },
        "Fast Top-100 Exposed Ports Check (nmap -F)": {
            "id": "l4_nmap_fast",
            "role": "Both",
            "root": False,
            "desc": "Checks the 100 most common TCP ports without root privileges to validate attack surface minimization.",
            "cmd": ["nmap", "-sT", "-Pn", "-F", "--open", "{target}"],
            "stdin_mode": None,
        },
        "Single Port Firewall Reachability (nc)": {
            "id": "l4_nc",
            "role": "Defensive",
            "root": False,
            "desc": "Verifies whether the first specified TCP port is reachable across network/host firewalls.",
            "cmd": ["nc", "-zv", "-w", "3", "{target}", "{port_single}"],
            "stdin_mode": None,
        },
        "TCP SYN State Verification [Root] (hping3)": {
            "id": "l4_hping",
            "role": "Both",
            "root": True,
            "desc": "Sends 3 TCP SYN probes to distinguish open (SYN-ACK), closed (RST-ACK), and stateful-firewall dropped ports.",
            "cmd": ["hping3", "-S", "-p", "{port_single}", "-c", "3", "{target}"],
            "stdin_mode": None,
        },
        "Top-15 UDP Exposure Check [Root] (nmap -sU)": {
            "id": "l4_nmap_udp",
            "role": "Both",
            "root": True,
            "desc": "Checks common UDP services (DNS, SNMP, NTP, DHCP) to verify they are not inadvertently exposed.",
            "cmd": ["nmap", "-sU", "-Pn", "--top-ports", "15", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 3: Network": {
        "Local Interfaces & IP Configuration (ip addr)": {
            "id": "l3_ip_addr",
            "role": "Defensive",
            "root": False,
            "desc": "Displays active interfaces, IPv4/IPv6 addresses, and VPN tunnels (tun0/wg0) for segmentation verification.",
            "cmd": ["ip", "-br", "addr"],
            "stdin_mode": None,
        },
        "Routing Table & Gateway Audit (ip route)": {
            "id": "l3_ip_route",
            "role": "Defensive",
            "root": False,
            "desc": "Inspects default gateways and static routes to detect VPN split-tunnel leaks or unexpected routes.",
            "cmd": ["ip", "route", "show"],
            "stdin_mode": None,
        },
        "ICMP Reachability & TTL Analysis (ping)": {
            "id": "l3_ping",
            "role": "Defensive",
            "root": False,
            "desc": "Checks latency, packet loss, and response TTL values (~64 Linux/Unix, ~128 Windows, ~255 Network Appliances).",
            "cmd": ["ping", "-c", "4", "{target}"],
            "stdin_mode": None,
        },
        "Network Path & Hop Trace [Root] (traceroute)": {
            "id": "l3_trace",
            "role": "Defensive",
            "root": True,
            "desc": "Traces Layer 3 hops to the target to inspect routing boundaries and upstream filtering.",
            "cmd": ["traceroute", "-n", "-m", "15", "{target}"],
            "stdin_mode": None,
        },
        "Hop-by-Hop Loss & Jitter [Root] (mtr)": {
            "id": "l3_mtr",
            "role": "Defensive",
            "root": True,
            "desc": "Runs a 5-cycle MTR report to pinpoint packet loss or latency spikes along the network path.",
            "cmd": ["mtr", "-rw", "-c", "5", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 2: Data Link": {
        "ARP Neighbor Cache & Spoofing Detector (ip neigh)": {
            "id": "l2_neigh",
            "role": "Defensive",
            "root": False,
            "desc": "Inspects IP-to-MAC mappings and automatically flags duplicate MAC addresses claiming multiple IPs (ARP spoofing/MITM indicator).",
            "cmd": ["ip", "neigh", "show"],
            "stdin_mode": None,
        },
        "Classic ARP Table Snapshot (arp -a)": {
            "id": "l2_arp",
            "role": "Defensive",
            "root": False,
            "desc": "Displays local LAN neighbors and gateway hardware addresses.",
            "cmd": ["arp", "-a"],
            "stdin_mode": None,
        },
        "MAC, MTU & Promiscuous Mode Check (ip link)": {
            "id": "l2_link",
            "role": "Defensive",
            "root": False,
            "desc": "Audits interface MAC addresses, frame error counters, and alerts if PROMISC mode (active packet capture) is enabled.",
            "cmd": ["ip", "-s", "link", "show"],
            "stdin_mode": None,
        },
        "Layer 2 ARP Reachability [Root] (arping)": {
            "id": "l2_arping",
            "role": "Both",
            "root": True,
            "desc": "Sends Layer 2 ARP requests on the local LAN to verify host presence even when ICMP is filtered.",
            "cmd": ["arping", "-c", "3", "-I", "{iface}", "{target}"],
            "stdin_mode": None,
        },
    },
    "Layer 1: Physical": {
        "Physical Link State & Radio Kill Audit (sysfs/rfkill)": {
            "id": "l1_sysfs",
            "role": "Defensive",
            "root": False,
            "desc": "Rootless Layer 1 check inspecting kernel sysfs carrier/operstate values and rfkill wireless radio block states.",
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
        "Wi-Fi RF Signal, Band & BSSID [Root] (iw link)": {
            "id": "l1_iw_link",
            "role": "Defensive",
            "root": True,
            "desc": "Reads physical RF signal (RSSI dBm), frequency band, and connected AP BSSID to verify authorized access points.",
            "cmd": ["iw", "dev", "{iface}", "link"],
            "stdin_mode": None,
        },
        "Wireless Adapters & Mode Inventory (iw dev)": {
            "id": "l1_iw_dev",
            "role": "Defensive",
            "root": False,
            "desc": "Lists wireless PHYs, channels, and interface modes (managed vs monitor).",
            "cmd": ["iw", "dev"],
            "stdin_mode": None,
        },
        "NIC Carrier, Speed & Duplex [Root] (ethtool)": {
            "id": "l1_ethtool",
            "role": "Defensive",
            "root": True,
            "desc": "Queries physical wired/USB NIC driver telemetry for link detection, negotiated speed, and duplex.",
            "cmd": ["ethtool", "{iface}"],
            "stdin_mode": None,
        },
    },
}

PLAYBOOKS: dict[str, list[tuple[str, str]]] = {
    "Full 7-Layer Rootless Defensive Baseline (L7 -> L1)": [
        ("Layer 7: Application", "HTTP Security Headers Audit (curl)"),
        ("Layer 7: Application", "Public Metadata Hygiene: robots.txt & security.txt (curl)"),
        ("Layer 7: Application", "Email Anti-Spoofing: SPF & DMARC Audit (dig)"),
        ("Layer 6: Presentation", "TLS Handshake, Protocol & Cipher Audit (openssl)"),
        ("Layer 5: Session", "Local Listening Sockets Audit (ss -tulnp)"),
        ("Layer 4: Transport", "Rootless TCP Port & Service Inventory (nmap -sT)"),
        ("Layer 3: Network", "Local Interfaces & IP Configuration (ip addr)"),
        ("Layer 2: Data Link", "ARP Neighbor Cache & Spoofing Detector (ip neigh)"),
        ("Layer 1: Physical", "Physical Link State & Radio Kill Audit (sysfs/rfkill)"),
    ],
    "Web Application Defensive Perimeter Audit (Rootless)": [
        ("Layer 7: Application", "HTTP Security Headers Audit (curl)"),
        ("Layer 7: Application", "CORS & Allowed HTTP Methods Check (curl)"),
        ("Layer 7: Application", "Public Metadata Hygiene: robots.txt & security.txt (curl)"),
        ("Layer 7: Application", "User-Agent Response Comparison (Desktop vs Mobile)"),
        ("Layer 7: Application", "DNS Posture: A/AAAA/MX/NS Records (dig)"),
        ("Layer 7: Application", "Email Anti-Spoofing: SPF & DMARC Audit (dig)"),
        ("Layer 6: Presentation", "TLS Handshake, Protocol & Cipher Audit (openssl)"),
        ("Layer 6: Presentation", "X.509 Certificate Expiry & SAN Inventory (openssl)"),
        ("Layer 5: Session", "HTTP Session Cookie Flags Audit (curl)"),
    ],
    "Local Device & LAN Integrity Audit (Rootless)": [
        ("Layer 5: Session", "Local Listening Sockets Audit (ss -tulnp)"),
        ("Layer 5: Session", "Active Established Sessions Review (ss)"),
        ("Layer 3: Network", "Local Interfaces & IP Configuration (ip addr)"),
        ("Layer 3: Network", "Routing Table & Gateway Audit (ip route)"),
        ("Layer 2: Data Link", "ARP Neighbor Cache & Spoofing Detector (ip neigh)"),
        ("Layer 2: Data Link", "MAC, MTU & Promiscuous Mode Check (ip link)"),
        ("Layer 1: Physical", "Physical Link State & Radio Kill Audit (sysfs/rfkill)"),
    ],
}


# ==============================================================================
# 3. OWASP WEB APPLICATION SECURITY TESTING CHECKLIST (ALL 13 DOMAINS)
# ==============================================================================
# Structured defensive audit catalog covering every domain requested by the
# OWASP Web Application Security Testing Checklist.
OWASP_CHECKLIST: dict[str, list[dict[str, str]]] = {
    "1. Information Gathering": [
        {
            "id": "IG-01",
            "title": "Manually explore the site",
            "guidance": "Walk all visible user journeys, forms, and API routes to map legitimate functionality before assessing controls.",
            "remediation": "Maintain an up-to-date application asset and endpoint inventory (OpenAPI/Swagger specs).",
        },
        {
            "id": "IG-02",
            "title": "Spider/crawl for missed or hidden content",
            "guidance": "Review site maps and authorized staging/production routes for orphaned pages, debug views, or legacy endpoints.",
            "remediation": "Decommission unused routes, disable debug endpoints in production, and enforce default-deny routing.",
        },
        {
            "id": "IG-03",
            "title": "Check for files that expose content (robots.txt, sitemap.xml, .DS_Store)",
            "guidance": "Verify that robots.txt does not list sensitive admin URLs and that dotfiles (.git, .env, .DS_Store) return 404/403.",
            "remediation": "Block dotfile access at the web server/WAF layer and never rely on robots.txt for access control.",
        },
        {
            "id": "IG-04",
            "title": "Check caches of major search engines for publicly accessible sites",
            "guidance": "Verify search engines have not indexed sensitive documents, staging portals, or PII via passive cache review.",
            "remediation": "Use X-Robots-Tag: noindex on sensitive/non-public routes and protect staging behind VPN/SSO.",
        },
        {
            "id": "IG-05",
            "title": "Check for differences in content based on User Agent (Mobile, Crawler)",
            "guidance": "Confirm security headers, authentication gates, and CSP policies remain consistent across Desktop, Mobile, and Bot UAs.",
            "remediation": "Apply security middleware globally before user-agent branching or responsive routing.",
        },
        {
            "id": "IG-06",
            "title": "Perform Web Application Fingerprinting",
            "guidance": "Check Server, X-Powered-By, error pages, and default favicons for unnecessary framework/version disclosure.",
            "remediation": "Strip version banners, use generic custom error pages, and suppress framework signature headers.",
        },
        {
            "id": "IG-07",
            "title": "Identify technologies used",
            "guidance": "Inventory backend runtimes, JS libraries, reverse proxies, and CDNs to cross-reference against known CVEs/SBOMs.",
            "remediation": "Maintain an automated SBOM and dependency patching pipeline (Dependabot/Renovate/Trivy).",
        },
        {
            "id": "IG-08",
            "title": "Identify user roles",
            "guidance": "Document all privilege tiers (Anonymous, Standard User, Moderator, Admin, Service Account) and their boundaries.",
            "remediation": "Define an explicit RBAC/ABAC matrix and enforce least privilege across all roles.",
        },
        {
            "id": "IG-09",
            "title": "Identify application entry points",
            "guidance": "Catalog all inputs: query parameters, POST bodies, JSON/GraphQL payloads, HTTP headers, cookies, and file uploads.",
            "remediation": "Route all entry points through centralized schema validation and API gateway policies.",
        },
        {
            "id": "IG-10",
            "title": "Identify client-side code",
            "guidance": "Review shipped JS bundles and source maps to ensure no API secrets, internal URLs, or hidden admin logic are exposed.",
            "remediation": "Disable production source maps (.map) publicly and never embed secrets in client-side bundles.",
        },
        {
            "id": "IG-11",
            "title": "Identify multiple versions/channels (web, mobile web, mobile app, APIs)",
            "guidance": "Verify older API versions (/v1/) and mobile backends enforce the same security controls as the primary web app.",
            "remediation": "Deprecate legacy API versions on a strict schedule and share unified auth/validation middleware.",
        },
        {
            "id": "IG-12",
            "title": "Identify co-hosted and related applications",
            "guidance": "Confirm sibling apps on shared hosts/IPs cannot pivot into production data or share session cookies.",
            "remediation": "Isolate applications via containers/separate origins and scope cookies strictly by host/path.",
        },
        {
            "id": "IG-13",
            "title": "Identify all hostnames and ports",
            "guidance": "Cross-check DNS records, TLS SANs, and open TCP/UDP ports against the approved external exposure matrix.",
            "remediation": "Close non-essential ports, restrict admin/DB services to private networks, and remove dangling DNS records.",
        },
        {
            "id": "IG-14",
            "title": "Identify third-party hosted content",
            "guidance": "Audit external scripts, fonts, CDNs, and analytics widgets for supply-chain risk.",
            "remediation": "Enforce Subresource Integrity (SRI) hashes and strict Content-Security-Policy (CSP) script-src allowlists.",
        },
    ],
    "2. Configuration Management": [
        {
            "id": "CM-01",
            "title": "Verify HTTP security headers (HSTS, CSP, XFO, XCTO, Referrer-Policy)",
            "guidance": "Confirm all core browser defense headers are set cleanly on both HTML and API responses.",
            "remediation": "Configure security headers at the reverse proxy/CDN and verify with automated CI checks.",
        },
        {
            "id": "CM-02",
            "title": "Audit allowed HTTP methods and CORS policy",
            "guidance": "Ensure dangerous verbs (TRACE, PUT, DELETE) are disabled where unneeded and CORS never reflects arbitrary origins with credentials.",
            "remediation": "Use an explicit server-side origin allowlist and disable unused HTTP methods.",
        },
        {
            "id": "CM-03",
            "title": "Check for default credentials, backup files, and admin interfaces",
            "guidance": "Confirm default vendor accounts are removed, backup archives (.bak/.zip/.sql) are absent, and admin panels require VPN/MFA.",
            "remediation": "Harden deployment pipelines to exclude backups and isolate administrative interfaces.",
        },
        {
            "id": "CM-04",
            "title": "Review error handling and stack trace exposure",
            "guidance": "Trigger benign 404/400/500 responses to confirm no stack traces, SQL errors, or internal paths leak to users.",
            "remediation": "Log detailed errors server-side with correlation IDs and return generic messages to clients.",
        },
    ],
    "3. Secure Transmission": [
        {
            "id": "ST-01",
            "title": "Enforce HTTPS everywhere with HSTS preloading",
            "guidance": "Verify HTTP (port 80) permanently redirects (301) to HTTPS and Strict-Transport-Security includes max-age and includeSubDomains.",
            "remediation": "Enable automatic HTTPS redirects and set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        },
        {
            "id": "ST-02",
            "title": "Audit TLS versions, cipher suites, and certificate validity",
            "guidance": "Confirm SSLv3/TLS 1.0/1.1 and weak ciphers (RC4/3DES/CBC) are disabled and the X.509 chain is valid and unexpired.",
            "remediation": "Enforce TLS 1.2+ (prefer TLS 1.3) with AEAD ciphers (GCM/ChaCha20) and automated ACME renewal.",
        },
        {
            "id": "ST-03",
            "title": "Check for mixed content and sensitive data in URLs",
            "guidance": "Verify no scripts/assets load over plain HTTP and no tokens/passwords/PII appear in query strings (which leak in logs/Referer).",
            "remediation": "Use CSP upgrade-insecure-requests and pass all tokens/secrets in POST bodies or Authorization headers.",
        },
    ],
    "4. Authentication": [
        {
            "id": "AU-01",
            "title": "Evaluate password policy, MFA, and credential transport",
            "guidance": "Verify strong password standards (NIST SP 800-63B), MFA availability for privileged/all accounts, and HTTPS-only login submission.",
            "remediation": "Enforce minimum length (>=12 chars), breach-list checking, Argon2id/bcrypt hashing, and TOTP/WebAuthn MFA.",
        },
        {
            "id": "AU-02",
            "title": "Check account lockout, rate limiting, and user enumeration",
            "guidance": "Confirm login, registration, and password reset return generic messages and throttle repeated failed attempts.",
            "remediation": "Use uniform error responses, per-IP/per-account exponential backoff, and MFA/CAPTCHA on anomalies.",
        },
        {
            "id": "AU-03",
            "title": "Review password reset and recovery workflows",
            "guidance": "Verify reset tokens are high-entropy, single-use, short-lived, and invalidated upon password change.",
            "remediation": "Generate cryptographically random reset tokens stored hashed in DB with <=15-minute expiry.",
        },
    ],
    "5. Session Management": [
        {
            "id": "SM-01",
            "title": "Audit session cookie attributes (HttpOnly, Secure, SameSite)",
            "guidance": "Verify all session cookies enforce HttpOnly, Secure, SameSite=Lax/Strict, and narrow Domain/Path scope.",
            "remediation": "Configure framework session middleware with strict cookie flags and __Host- prefix where feasible.",
        },
        {
            "id": "SM-02",
            "title": "Verify session rotation on login and true server-side logout",
            "guidance": "Confirm session IDs regenerate upon authentication (preventing fixation) and are revoked server-side on logout.",
            "remediation": "Rotate session tokens on privilege transitions and maintain server-side revocation/blocklists.",
        },
        {
            "id": "SM-03",
            "title": "Validate idle/absolute timeouts and CSRF protections",
            "guidance": "Confirm sessions expire after inactivity and state-changing requests require anti-CSRF tokens or strict SameSite+Origin checks.",
            "remediation": "Implement idle + absolute session TTLs and framework-native synchronizer CSRF tokens.",
        },
    ],
    "6. Authorization": [
        {
            "id": "AZ-01",
            "title": "Test vertical access controls (Privilege Escalation defense)",
            "guidance": "Verify standard users cannot access administrative endpoints or invoke privileged API actions.",
            "remediation": "Enforce server-side role/permission checks via centralized authorization middleware on every route.",
        },
        {
            "id": "AZ-02",
            "title": "Test horizontal access controls (IDOR / BOLA defense)",
            "guidance": "Confirm User A cannot view, modify, or delete User B's resources by changing object IDs.",
            "remediation": "Verify resource ownership server-side against the authenticated session principal and use non-sequential UUIDs.",
        },
        {
            "id": "AZ-03",
            "title": "Check path traversal and direct file access controls",
            "guidance": "Verify file-download endpoints validate canonical paths and enforce per-user authorization.",
            "remediation": "Map downloads via opaque database IDs rather than raw filenames or filesystem paths.",
        },
    ],
    "7. Data Validation": [
        {
            "id": "DV-01",
            "title": "Verify server-side input validation and output encoding (XSS defense)",
            "guidance": "Confirm user-supplied data is strictly validated server-side and contextually encoded before rendering in HTML/JS.",
            "remediation": "Use auto-escaping templates, strict schema validation (Zod/Pydantic), and a nonce-based CSP.",
        },
        {
            "id": "DV-02",
            "title": "Verify parameterized queries (SQLi / NoSQLi / Command Injection defense)",
            "guidance": "Review code/architecture to confirm zero string concatenation in database queries, ORM raw calls, or OS commands.",
            "remediation": "Enforce prepared statements/parameterized queries and avoid shell invocation (use execve argument arrays).",
        },
        {
            "id": "DV-03",
            "title": "Check XXE, SSRF, and open redirect mitigations",
            "guidance": "Confirm XML parsers disable external entities (DTDs), outbound URL fetchers use allowlists, and redirects validate domains.",
            "remediation": "Disable XML DTDs, block private/metadata IP ranges (169.254.169.254) on egress, and allowlist redirect hosts.",
        },
    ],
    "8. Denial of Service": [
        {
            "id": "DS-01",
            "title": "Verify API rate limiting and anti-automation controls",
            "guidance": "Confirm expensive endpoints (login, search, PDF export, OTP) enforce per-user and per-IP rate limits.",
            "remediation": "Deploy token-bucket rate limiting at the API gateway/WAF and return HTTP 429 with Retry-After.",
        },
        {
            "id": "DS-02",
            "title": "Check request size limits, pagination, and timeout caps",
            "guidance": "Verify strict limits on JSON body size, file upload size, GraphQL query depth, and backend execution timeouts.",
            "remediation": "Configure reverse-proxy body limits (client_max_body_size), bounded pagination, and regex timeouts.",
        },
    ],
    "9. Business Logic": [
        {
            "id": "BL-01",
            "title": "Verify multi-step workflow integrity and state transitions",
            "guidance": "Confirm users cannot skip required steps (e.g., jumping straight to confirmation without completing verification/payment).",
            "remediation": "Enforce server-side state machines that validate prerequisite transitions before committing actions.",
        },
        {
            "id": "BL-02",
            "title": "Check numeric boundaries, negative values, and race conditions",
            "guidance": "Confirm quantities, prices, discounts, and balances reject negative/overflow values and resist concurrent double-spend requests.",
            "remediation": "Validate bounds server-side, compute totals exclusively on the server, and use DB transactions/idempotency keys.",
        },
    ],
    "10. Cryptography": [
        {
            "id": "CR-01",
            "title": "Audit encryption at rest and key management",
            "guidance": "Confirm sensitive PII/secrets are encrypted at rest using vetted algorithms (AES-256-GCM) with keys stored in a KMS/vault.",
            "remediation": "Use managed KMS/HSM key rotation and never hardcode cryptographic keys in source code.",
        },
        {
            "id": "CR-02",
            "title": "Verify password hashing and randomness quality",
            "guidance": "Confirm passwords use Argon2id/scrypt/bcrypt (never MD5/SHA1/unsalted SHA256) and tokens use CSPRNG.",
            "remediation": "Use standard crypto libraries (secrets/crypto.randomBytes) and modern memory-hard password hashers.",
        },
    ],
    "11. Risky Functionality - File Uploads": [
        {
            "id": "FU-01",
            "title": "Validate file type, magic bytes, extension allowlist, and size",
            "guidance": "Confirm uploads validate both extension allowlist and actual file content (magic bytes), rejecting executable/SVG/HTML scripts.",
            "remediation": "Re-encode images server-side, enforce strict allowlists, and cap maximum file sizes.",
        },
        {
            "id": "FU-02",
            "title": "Verify isolated storage, renamed filenames, and malware scanning",
            "guidance": "Confirm uploaded files are stored outside the webroot (e.g., isolated object storage/bucket) with randomized names and served with Content-Disposition: attachment.",
            "remediation": "Serve user uploads from a separate sandboxed domain with X-Content-Type-Options: nosniff and AV scanning.",
        },
    ],
    "12. Risky Functionality - Card Payment": [
        {
            "id": "CP-01",
            "title": "Verify PCI-DSS scope minimization and tokenization",
            "guidance": "Confirm raw PAN/CVV card data never touches application servers, logs, or databases—delegating to hosted fields/tokenization (e.g., Stripe/Paystack).",
            "remediation": "Use PCI-compliant hosted payment fields/iframes and store only provider-issued payment tokens.",
        },
        {
            "id": "CP-02",
            "title": "Audit server-side webhook signatures and amount verification",
            "guidance": "Confirm payment webhooks verify HMAC cryptographic signatures and cross-check paid amount/currency against server order totals.",
            "remediation": "Verify webhook HMAC signatures with constant-time comparison and enforce idempotent order fulfillment.",
        },
    ],
    "13. HTML 5": [
        {
            "id": "H5-01",
            "title": "Audit localStorage / sessionStorage for sensitive data",
            "guidance": "Confirm session tokens, JWTs, and sensitive PII are not stored in browser Web Storage (accessible to any XSS script).",
            "remediation": "Store session tokens in HttpOnly Secure cookies instead of localStorage/sessionStorage.",
        },
        {
            "id": "H5-02",
            "title": "Review postMessage handlers, WebSockets, and CORS/iframe sandboxing",
            "guidance": "Verify window.postMessage listeners strictly validate event.origin, WebSockets use wss:// with Origin validation, and untrusted iframes use sandbox attributes.",
            "remediation": "Always verify event.origin against an exact allowlist and authenticate WebSocket handshakes server-side.",
        },
    ],
}


def create_initial_owasp_state() -> dict[str, dict[str, str]]:
    """Initializes a clean tracking dictionary for all OWASP checklist items."""
    state: dict[str, dict[str, str]] = {}
    for category, items in OWASP_CHECKLIST.items():
        for item in items:
            state[item["id"]] = {
                "category": category,
                "title": item["title"],
                "status": "Not Tested",
                "severity": "INFO",
                "notes": "",
                "remediation": item["remediation"],
                "updated_at": "",
            }
    return state


# ==============================================================================
# 4. AUTOMATED SECURITY OUTPUT INTERPRETER (OSI LAYERS)
# ==============================================================================
def _bump_sev(current: str, candidate: str) -> str:
    return candidate if SEVERITY_RANK[candidate] > SEVERITY_RANK[current] else current


def interpret_output(tool_id: str, output: str, returncode: int) -> dict[str, Any]:
    """Parses raw CLI output into structured severity, findings, and Blue/Red guidance."""
    low = output.lower()
    severity = "INFO"
    findings: list[str] = []
    defensive: list[str] = []
    context_notes: list[str] = []

    if output.startswith("Error: '") and "is not installed" in output:
        return {
            "severity": "INFO",
            "summary": "Required CLI binary is not installed in this NetHunter environment.",
            "findings": [output.splitlines()[0]],
            "defensive": ["Install missing package via `apt update && apt install -y <package>` inside Kali NetHunter."],
            "context_notes": ["Verify tool availability before re-running this check."],
        }

    if "operation not permitted" in low or ("socket" in low and returncode != 0 and "not permitted" in low):
        return {
            "severity": "INFO",
            "summary": "Blocked by non-rooted Android kernel restrictions (raw socket / CAP_NET_RAW denied).",
            "findings": ["Kernel refused raw socket or hardware-level ioctl access."],
            "defensive": ["Android kernel isolation is actively blocking unprivileged raw packet crafting."],
            "context_notes": ["Use rootless-friendly checks (`nmap -sT`, `nc`, `curl`, `dig`, `openssl`, `ss`, `ip`)."],
        }

    # --- LAYER 7 ---
    if tool_id == "l7_headers":
        required_headers = {
            "strict-transport-security": ("HSTS header missing", "MEDIUM"),
            "content-security-policy": ("Content-Security-Policy (CSP) header missing", "MEDIUM"),
            "x-frame-options": ("X-Frame-Options missing (clickjacking risk unless CSP frame-ancestors is set)", "LOW"),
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

        for k, v in re.findall(r"(?im)^(server|x-powered-by):\s*(.+)$", output):
            findings.append(f"Technology banner exposed -> {k}: {v.strip()}")
            if re.search(r"\d+\.\d+", v):
                severity = _bump_sev(severity, "LOW")
        defensive.append("Enforce HSTS, strict CSP, X-Content-Type-Options: nosniff, and suppress verbose Server/X-Powered-By versions.")
        context_notes.append("Maps to OWASP CM-01 (Configuration Management) and IG-06 (Fingerprinting).")

    elif tool_id == "l7_cors":
        if "access-control-allow-origin: https://untrusted.example" in low:
            severity = _bump_sev(severity, "HIGH")
            findings.append("Target reflected an untrusted arbitrary Origin (`https://untrusted.example`) in Access-Control-Allow-Origin.")
            if "access-control-allow-credentials: true" in low:
                severity = _bump_sev(severity, "CRITICAL")
                findings.append("CRITICAL: Arbitrary Origin reflection combined with `Access-Control-Allow-Credentials: true`.")
        elif "access-control-allow-origin: *" in low:
            severity = _bump_sev(severity, "LOW")
            findings.append("Wildcard CORS (`*`) detected; safe only for public, non-authenticated resources.")
        else:
            findings.append("No permissive CORS reflection detected for untrusted Origin.")

        allow_m = re.search(r"(?im)^allow:\s*(.+)$", output)
        if allow_m:
            methods = allow_m.group(1).strip()
            findings.append(f"Advertised HTTP methods: {methods}")
            for risky in ("PUT", "DELETE", "TRACE", "CONNECT"):
                if risky in methods.upper():
                    severity = _bump_sev(severity, "MEDIUM")
                    findings.append(f"Potentially risky HTTP method advertised: {risky}")
        defensive.append("Enforce an explicit server-side origin allowlist and disable unused HTTP methods.")
        context_notes.append("Maps to OWASP CM-02 (Allowed HTTP Methods & CORS).")

    elif tool_id == "l7_robots":
        disallowed = re.findall(r"(?im)^disallow:\s*(\S+)", output)
        sensitive_kw = ("admin", "login", "backup", "api", "config", "private", "dev", "staging", "db")
        interesting = [p for p in disallowed if any(k in p.lower() for k in sensitive_kw)]
        if interesting:
            severity = _bump_sev(severity, "LOW")
            findings.append(f"robots.txt lists potentially sensitive paths: {', '.join(interesting[:8])}")
        else:
            findings.append(f"Found {len(disallowed)} Disallow entries in robots.txt (no obvious sensitive keywords).")
        if "contact:" in low and "security.txt" in low:
            findings.append("Valid /.well-known/security.txt contact detected.")
        else:
            findings.append("No /.well-known/security.txt contact detected.")
        defensive.append("Protect administrative paths with strong auth (never obscurity) and publish /.well-known/security.txt (RFC 9116).")
        context_notes.append("Maps to OWASP IG-03 (Files that expose content).")

    elif tool_id == "l7_ua_diff":
        statuses = re.findall(r"(?im)^HTTP/\S+\s+(\d{3})", output)
        findings.append(f"Observed HTTP status codes across Desktop/Mobile UAs: {', '.join(statuses) if statuses else 'None parsed'}.")
        if len(set(statuses)) > 1:
            severity = _bump_sev(severity, "LOW")
            findings.append("Desktop and Mobile User-Agents received different HTTP status codes or redirect behavior.")
        defensive.append("Ensure identical authentication, CSP, and HSTS headers are enforced on both mobile and desktop channels.")
        context_notes.append("Maps to OWASP IG-05 (User-Agent content differences).")

    elif tool_id == "l7_dns_recon":
        ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", output)))
        mx = set(re.findall(r"(?im)\bMX\b\s+\d+\s+(\S+)", output))
        ns = set(re.findall(r"(?im)\bNS\b\s+(\S+)", output))
        findings.append(f"Resolved {len(ips)} IPv4 address(es), {len(mx)} MX record(s), and {len(ns)} NS record(s).")
        if ips:
            findings.append(f"IPv4 addresses: {', '.join(ips[:6])}")
        defensive.append("Restrict origin server firewalls strictly to CDN/WAF IP ranges and monitor DNS for unauthorized changes.")
        context_notes.append("Maps to OWASP IG-13 (Hostnames & Infrastructure Inventory).")

    elif tool_id == "l7_spf_dmarc":
        if "v=spf1" in low:
            if "+all" in low:
                severity = _bump_sev(severity, "HIGH")
                findings.append("SPF uses `+all`, permitting any host to spoof mail for this domain.")
            elif "~all" in low:
                severity = _bump_sev(severity, "LOW")
                findings.append("SPF uses `~all` (SoftFail) rather than strict `-all`.")
            elif "-all" in low:
                findings.append("SPF enforces strict `-all` (HardFail).")
            else:
                severity = _bump_sev(severity, "LOW")
                findings.append("SPF record found without a strict `-all` terminator.")
        else:
            severity = _bump_sev(severity, "MEDIUM")
            findings.append("No SPF (`v=spf1`) TXT record found.")

        if "v=dmarc1" in low:
            if "p=none" in low:
                severity = _bump_sev(severity, "MEDIUM")
                findings.append("DMARC policy is `p=none` (monitoring only; spoofed mail is not blocked).")
            elif "p=quarantine" in low:
                findings.append("DMARC policy is `p=quarantine` (solid baseline).")
            elif "p=reject" in low:
                findings.append("DMARC policy is `p=reject` (strong anti-spoofing posture).")
        else:
            severity = _bump_sev(severity, "MEDIUM")
            findings.append("No DMARC (`v=DMARC1`) record found at `_dmarc.<domain>`.")
        defensive.append("Enforce SPF `-all`, DKIM signing, and DMARC `p=reject` with `rua=` telemetry.")
        context_notes.append("Core Layer 7 domain spoofing defense.")

    elif tool_id == "l7_axfr":
        if any(k in low for k in ("transfer failed", "refused", "connection timed out", "no servers could be reached")):
            findings.append("DNS Zone Transfer (AXFR) was properly refused or blocked.")
        elif "xfr size" in low or "soa" in low:
            severity = _bump_sev(severity, "HIGH")
            findings.append("DNS Zone Transfer (AXFR) succeeded — full DNS zone is exposed!")
        else:
            findings.append("AXFR returned no transferable zone records.")
        defensive.append("Restrict `allow-transfer` strictly to authorized secondary nameservers with TSIG keys.")
        context_notes.append("Maps to OWASP IG-13 (Hostnames & DNS Hardening).")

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
                findings.append(f"Deprecated TLS protocol negotiated ({proto}).")
        if cipher_m:
            cipher = cipher_m.group(1)
            findings.append(f"Negotiated Cipher: {cipher}")
            if any(w in cipher.upper() for w in ("RC4", "DES", "3DES", "NULL", "MD5", "EXPORT")):
                severity = _bump_sev(severity, "HIGH")
                findings.append(f"Weak cipher suite negotiated: {cipher}")
        if verify_m:
            code, reason = verify_m.group(1), verify_m.group(2)
            findings.append(f"Certificate chain verification: code {code} ({reason})")
            if code != "0":
                severity = _bump_sev(severity, "MEDIUM")
                findings.append("Certificate chain failed trust verification (self-signed, expired, or missing intermediate).")
        if not findings:
            findings.append("No TLS handshake metadata parsed (verify port 443 serves TLS).")
        defensive.append("Enforce TLS 1.2+ (prefer TLS 1.3), disable weak ciphers, and automate certificate renewal.")
        context_notes.append("Maps to OWASP ST-02 (Secure Transmission) & CR-01 (Cryptography).")

    elif tool_id == "l6_x509":
        not_after = re.search(r"notAfter=(.+)", output)
        sans = re.findall(r"DNS:([^,\s]+)", output)
        if not_after:
            findings.append(f"Certificate expiration: {not_after.group(1).strip()}")
        if sans:
            findings.append(f"Subject Alternative Names ({len(sans)}): {', '.join(sans[:10])}")
            if any(s.startswith("*.") for s in sans):
                findings.append("Wildcard certificate detected (`*.domain`). Isolate private keys across trust zones.")
        else:
            findings.append("No X.509 details parsed (ensure target serves HTTPS on port 443).")
        defensive.append("Monitor certificate expiry alerts and audit SAN hostnames against approved asset inventory.")
        context_notes.append("Maps to OWASP ST-02 and IG-13 (Hostname Inventory).")

    elif tool_id == "l6_encode":
        findings.append("Generated Base64 and raw Hex representations of the supplied input string.")
        defensive.append("Base64/Hex is encoding (Layer 6 representation), NOT encryption — never store secrets in Base64.")
        context_notes.append("Useful for inspecting JWT segments, cookies, or encoded headers.")

    # --- LAYER 5 ---
    elif tool_id == "l5_listen":
        exposed = re.findall(r"(?m)^(?:tcp|udp)\s+LISTEN\s+\S+\s+\S+\s+(?:0\.0\.0\.0|\*|\[::\]):(\d+)", output)
        risky_ports = {"21", "22", "23", "445", "1433", "3306", "3389", "5432", "6379", "8080", "27017"}
        if exposed:
            unique_ports = sorted(set(exposed), key=int)
            findings.append(f"Services bound to wildcard interfaces (0.0.0.0/[::]): ports {', '.join(unique_ports)}")
            hit_risky = [p for p in unique_ports if p in risky_ports]
            if hit_risky:
                severity = _bump_sev(severity, "MEDIUM")
                findings.append(f"Sensitive admin/DB ports exposed on all interfaces: {', '.join(hit_risky)}")
        else:
            findings.append("No wildcard-exposed TCP/UDP listening sockets detected.")
        defensive.append("Bind dev servers and databases strictly to 127.0.0.1 and enforce host firewall rules.")
        context_notes.append("Local host attack-surface check.")

    elif tool_id == "l5_estab":
        lines = [l for l in output.splitlines() if l.strip() and not l.startswith(("Recv-Q", "State"))]
        findings.append(f"Active established TCP sessions detected: {len(lines)}.")
        if any(p in output for p in (":4444", ":1337", ":6667", ":9001", ":5555")):
            severity = _bump_sev(severity, "HIGH")
            findings.append("Suspicious non-standard/common C2 or ADB port detected in established sessions!")
        defensive.append("Investigate unrecognized outbound connections or unexpected high-port peers.")
        context_notes.append("Local session monitoring & anomaly triage.")

    elif tool_id == "l5_lsof":
        lines = [l for l in output.splitlines() if "LISTEN" in l or "ESTABLISHED" in l]
        findings.append(f"Captured {len(lines)} listening/established socket file descriptors.")
        defensive.append("Verify every listening PID maps to an expected, signed binary.")
        context_notes.append("Correlates sockets directly to processes.")

    elif tool_id == "l5_cookies":
        cookies = re.findall(r"(?im)^set-cookie:\s*(.+)$", output)
        if not cookies:
            findings.append("No `Set-Cookie` headers returned on this endpoint.")
        else:
            findings.append(f"Audited {len(cookies)} Set-Cookie header(s).")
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
                    findings.append(f"Cookie `{name}` properly sets HttpOnly, Secure, and SameSite.")
        defensive.append("Enforce `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on all session cookies.")
        context_notes.append("Maps directly to OWASP SM-01 (Session Management).")

    # --- LAYER 4 ---
    elif tool_id in ("l4_nmap_st", "l4_nmap_fast", "l4_nmap_udp"):
        open_ports = re.findall(r"(?m)^(\d+/(?:tcp|udp))\s+open\s+(\S+)(.*)$", output)
        if open_ports:
            findings.append(
                f"Detected {len(open_ports)} open port(s): "
                + ", ".join(f"{p} ({s})" for p, s, _ in open_ports[:12])
            )
            high_risk = {"21/tcp", "23/tcp", "445/tcp", "3389/tcp", "6379/tcp", "27017/tcp", "161/udp"}
            med_risk = {"22/tcp", "3306/tcp", "5432/tcp", "8080/tcp"}
            for p, svc, extra in open_ports:
                if p in high_risk:
                    severity = _bump_sev(severity, "HIGH")
                    findings.append(f"High-risk service exposed externally: {p} ({svc} {extra.strip()})")
                elif p in med_risk:
                    severity = _bump_sev(severity, "MEDIUM")
                    findings.append(f"Admin/DB service exposed: {p} ({svc} {extra.strip()})")
        else:
            findings.append("No open ports detected in scanned range (closed or firewalled).")
        defensive.append("Close unused ports, place admin/DB services behind VPN, and apply host firewall allowlists.")
        context_notes.append("Maps to OWASP IG-13 (Hostnames & Ports Inventory).")

    elif tool_id == "l4_nc":
        if "succeeded" in low or "open" in low:
            findings.append("Target TCP port is OPEN and accepting connections.")
        else:
            findings.append("Target TCP port is CLOSED or filtered.")
        defensive.append("Confirm only intended ports accept connections across firewall boundaries.")
        context_notes.append("Quick Layer 4 firewall verification.")

    elif tool_id == "l4_hping":
        if "flags=sa" in low:
            findings.append("Received SYN-ACK (`flags=SA`) — port is OPEN.")
        elif "flags=ra" in low:
            findings.append("Received RST-ACK (`flags=RA`) — port is CLOSED.")
        elif "100% packet loss" in low:
            findings.append("100% packet loss — port appears FILTERED by a firewall or host is unreachable.")
        else:
            findings.append("SYN probe completed; inspect raw flags.")
        defensive.append("Ensure stateful firewalls drop unauthorized SYN probes and IDS alerts on scan bursts.")
        context_notes.append("Layer 4 TCP flag inspection.")

    # --- LAYER 3 ---
    elif tool_id == "l3_ip_addr":
        ifaces = [l.split()[0] for l in output.splitlines() if l.strip()]
        findings.append(f"Interfaces ({len(ifaces)}): {', '.join(ifaces[:10])}")
        if any(x.startswith(("tun", "wg", "ppp")) for x in ifaces):
            findings.append("VPN tunnel interface detected (tun/wg/ppp).")
        defensive.append("Confirm only expected interfaces are UP and verify IPv6 segmentation.")
        context_notes.append("Layer 3 local addressing check.")

    elif tool_id == "l3_ip_route":
        gw = re.search(r"default via (\S+) dev (\S+)", output)
        if gw:
            findings.append(f"Default gateway: {gw.group(1)} via `{gw.group(2)}`.")
        else:
            findings.append("No IPv4 default gateway found.")
        defensive.append("Verify VPN routes prevent split-tunnel traffic leaks.")
        context_notes.append("Layer 3 routing integrity check.")

    elif tool_id == "l3_ping":
        ttl_m = re.search(r"ttl=(\d+)", low)
        loss_m = re.search(r"(\d+)% packet loss", low)
        if ttl_m:
            ttl = int(ttl_m.group(1))
            os_hint = "Linux/Unix/Android (~64)" if ttl <= 64 else ("Windows (~128)" if ttl <= 128 else "Network Appliance (~255)")
            findings.append(f"Observed TTL={ttl} -> Estimated OS family: {os_hint}.")
        if loss_m:
            findings.append(f"ICMP Packet Loss: {loss_m.group(1)}%.")
        defensive.append("Prefer ICMP rate-limiting over blanket blocking so Path MTU Discovery remains intact.")
        context_notes.append("Layer 3 reachability & passive TTL observation.")

    elif tool_id in ("l3_trace", "l3_mtr"):
        hops = len([l for l in output.splitlines() if re.match(r"^\s*\d+[\.\s]", l)])
        stars = output.count("* * *")
        findings.append(f"Mapped ~{hops} Layer 3 hop(s); {stars} non-responding hop(s).")
        defensive.append("Monitor for unexpected routing shifts or packet-loss bottlenecks.")
        context_notes.append("Layer 3 path diagnostics.")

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
            findings.append("No duplicate MAC-to-IP collisions detected in local ARP cache.")
        defensive.append("Enable Dynamic ARP Inspection (DAI) on switches and investigate duplicate MAC alerts immediately.")
        context_notes.append("Layer 2 LAN spoofing defense.")

    elif tool_id == "l2_link":
        if "PROMISC" in output:
            severity = _bump_sev(severity, "HIGH")
            findings.append("PROMISC mode detected on an interface — local packet capture may be active.")
        else:
            findings.append("No interfaces report PROMISC mode.")
        defensive.append("Audit unexpected PROMISC interfaces and elevated RX/TX dropped frame counts.")
        context_notes.append("Layer 2 NIC integrity audit.")

    elif tool_id == "l2_arping":
        if "unicast reply" in low or "bytes from" in low:
            findings.append("Target responded to Layer 2 ARP on the local broadcast domain.")
        else:
            findings.append("No Layer 2 ARP reply received.")
        defensive.append("Use VLAN segmentation and port security to limit broadcast domain exposure.")
        context_notes.append("Layer 2 local host verification.")

    # --- LAYER 1 ---
    elif tool_id == "l1_sysfs":
        up_ifaces = re.findall(r"(?m)^(\S+)\s+\|\s+operstate=up", output)
        findings.append(f"Physical interfaces UP: {', '.join(up_ifaces) if up_ifaces else 'None detected'}.")
        if "soft blocked: yes" in low or "hard blocked: yes" in low:
            severity = _bump_sev(severity, "LOW")
            findings.append("One or more wireless radios are soft/hard blocked via rfkill.")
        defensive.append("Disable unused radios (Bluetooth/Wi-Fi) via rfkill to minimize physical RF attack surface.")
        context_notes.append("Rootless Layer 1 kernel telemetry.")

    elif tool_id == "l1_iw_link":
        sig_m = re.search(r"signal:\s*(-\d+)\s*dBm", output)
        freq_m = re.search(r"freq:\s*(\d+)", output)
        bssid_m = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", output)
        if bssid_m:
            findings.append(f"Connected AP BSSID: {bssid_m.group(1)}")
        if freq_m:
            freq = int(freq_m.group(1))
            findings.append(f"Frequency: {freq} MHz ({'5 GHz' if freq >= 5000 else '2.4 GHz'})")
        if sig_m:
            rssi = int(sig_m.group(1))
            quality = "Strong" if rssi >= -60 else ("Moderate" if rssi >= -75 else "Weak")
            findings.append(f"RF Signal: {rssi} dBm ({quality})")
        if not findings:
            findings.append("Interface not associated with an AP (or root required).")
        defensive.append("Verify connected BSSID against known authorized AP MACs and enforce WPA3.")
        context_notes.append("Layer 1 RF link verification.")

    elif tool_id == "l1_iw_dev":
        if "type monitor" in low:
            findings.append("Wireless adapter is in MONITOR mode.")
        elif "type managed" in low:
            findings.append("Wireless adapter is in MANAGED client mode.")
        else:
            findings.append("Wireless PHYs enumerated.")
        defensive.append("Keep adapters in managed mode during normal operations.")
        context_notes.append("Layer 1 wireless adapter inventory.")

    elif tool_id == "l1_ethtool":
        if "link detected: yes" in low:
            findings.append("Physical carrier detected (link active).")
        elif "link detected: no" in low:
            findings.append("No physical carrier detected.")
        else:
            findings.append("NIC telemetry collected.")
        defensive.append("Check duplex/speed mismatches that can cause silent packet drops.")
        context_notes.append("Layer 1 wired/USB NIC health.")

    if not findings:
        findings.append("Command completed. Review raw terminal output for details.")

    return {
        "severity": severity,
        "summary": f"[{severity}] {findings[0]}",
        "findings": findings,
        "defensive": defensive or ["Baseline this output and monitor for unexpected drift."],
        "context_notes": context_notes or ["Log this result as evidence in your audit report."],
    }


def format_interpretation_md(interp: dict[str, Any]) -> str:
    badge = {
        "CRITICAL": "🔴 CRITICAL",
        "HIGH": "🟠 HIGH",
        "MEDIUM": "🟡 MEDIUM",
        "LOW": "🔵 LOW",
        "INFO": "🟢 INFO",
    }.get(interp["severity"], interp["severity"])

    lines = [
        f"### Severity: {badge}",
        f"**Summary:** {interp['summary']}",
        "",
        "**Key Findings:**",
    ]
    for f in interp["findings"]:
        lines.append(f"- {f}")
    lines.append("")
    lines.append("**Defensive Remediation:**")
    for d in interp["defensive"]:
        lines.append(f"- {d}")
    lines.append("")
    lines.append("**Audit Context:**")
    for c in interp["context_notes"]:
        lines.append(f"- {c}")
    return "\n".join(lines)


# ==============================================================================
# 5. COMMAND EXECUTION ENGINE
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

    stdin_data = "Q\n" if meta["stdin_mode"] == "quit" else (target if meta["stdin_mode"] == "target" else None)

    returncode = 0
    try:
        proc = subprocess.run(cmd, input=stdin_data, capture_output=True, text=True, timeout=35)
        returncode = proc.returncode
        output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        output = output.strip() or "(Command finished with no output)"

        if "Operation not permitted" in output or ("socket" in output.lower() and proc.returncode != 0):
            output += (
                "\n\n[NetHunter Note]: This check requires raw socket/kernel access blocked on "
                "non-rooted Android kernels. Use rootless-friendly checks instead."
            )
    except FileNotFoundError:
        returncode = 127
        output = f"Error: '{cmd[0]}' is not installed. Install it via apt in Kali NetHunter."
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
# 6. UNIFIED EXECUTIVE PDF REPORT GENERATOR (OSI + OWASP CHECKLIST)
# ==============================================================================
def pdf_safe(text: str) -> str:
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


class SecurityAuditPDF(FPDF):
    def header(self):
        self.set_fill_color(20, 30, 48)
        self.rect(0, 0, 210, 16, "F")
        self.set_font("Helvetica", "B", 9.5)
        self.set_text_color(255, 255, 255)
        self.set_xy(10, 4)
        self.cell(0, 8, "DEFENSIVE SECURITY AUDIT REPORT | OSI 7-LAYER & OWASP CHECKLIST", align="L")
        self.ln(14)

    def footer(self):
        self.set_y(-13)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(110, 110, 110)
        self.cell(0, 8, f"Authorized Defensive Assessment Only | Page {self.page_no()}/{{nb}}", align="C")


def build_unified_pdf_report(
    report_title: str,
    analyst_name: str,
    scope_notes: str,
    include_untested_owasp: bool,
    osi_history: list[dict[str, Any]],
    owasp_state: dict[str, dict[str, str]],
) -> tuple[str, str | None]:
    owasp_recorded = [
        (cid, rec) for cid, rec in owasp_state.items()
        if rec["status"] != "Not Tested" or rec["notes"].strip()
    ]
    if not osi_history and not owasp_recorded and not include_untested_owasp:
        return "No OSI checks or OWASP checklist items recorded yet. Run a check or update an OWASP item first.", None

    os.makedirs(REPORT_DIR, exist_ok=True)
    ts_file = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(REPORT_DIR, f"defensive_security_audit_{ts_file}.pdf")

    pdf = SecurityAuditPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    # Title & Metadata
    pdf.set_font("Helvetica", "B", 17)
    pdf.set_text_color(20, 30, 48)
    pdf.multi_cell(0, 9, pdf_safe(report_title or "OSI & OWASP Defensive Security Audit Report"))
    pdf.ln(2)

    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(60, 60, 60)
    targets = sorted({h["target"] for h in osi_history}) if osi_history else ["Manual OWASP Audit"]
    meta_lines = [
        f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Security Engineer / Analyst: {analyst_name or 'Defensive Security Engineer'}",
        f"Targets Assessed: {', '.join(targets)}",
        f"OSI Automated Checks Logged: {len(osi_history)}  |  OWASP Controls Evaluated: {len(owasp_recorded)}/{len(owasp_state)}",
    ]
    if scope_notes and scope_notes.strip():
        meta_lines.append(f"Scope / Engagement Notes: {scope_notes.strip()}")
    for line in meta_lines:
        pdf.multi_cell(0, 5.2, pdf_safe(line))
    pdf.ln(4)

    # Combined Executive Severity Summary
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for item in osi_history:
        sev = item["interpretation"]["severity"]
        counts[sev] = counts.get(sev, 0) + 1
    for _, rec in owasp_recorded:
        if rec["status"] in ("Fail", "Needs Review"):
            sev = rec["severity"]
            counts[sev] = counts.get(sev, 0) + 1

    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 30, 48)
    pdf.cell(0, 7, "1. Executive Risk Summary (OSI + Failed/Review OWASP Controls)", ln=True)
    pdf.ln(1)

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        r, g, b = SEVERITY_COLORS[sev]
        pdf.set_fill_color(r, g, b)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(36, 8, f"{sev}: {counts[sev]}", border=0, align="C", fill=True)
        pdf.cell(2, 8, "")
    pdf.ln(12)

    # OWASP Compliance Summary Section
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 30, 48)
    pdf.cell(0, 7, "2. OWASP Web Application Security Testing Checklist Summary", ln=True)
    pdf.ln(1)

    owasp_items_to_print = list(owasp_state.items()) if include_untested_owasp else owasp_recorded
    if owasp_items_to_print:
        pdf.set_fill_color(230, 236, 244)
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(20, 30, 48)
        pdf.cell(16, 6.5, "ID", border=1, fill=True)
        pdf.cell(44, 6.5, "OWASP Domain", border=1, fill=True)
        pdf.cell(82, 6.5, "Control / Check", border=1, fill=True)
        pdf.cell(26, 6.5, "Status", border=1, fill=True)
        pdf.cell(22, 6.5, "Severity", border=1, fill=True, ln=True)

        pdf.set_font("Helvetica", "", 7.5)
        for cid, rec in owasp_items_to_print:
            pdf.set_text_color(30, 30, 30)
            pdf.cell(16, 6, pdf_safe(cid), border=1)
            pdf.cell(44, 6, pdf_safe(rec["category"][:26]), border=1)
            pdf.cell(82, 6, pdf_safe(rec["title"][:48]), border=1)
            pdf.cell(26, 6, pdf_safe(rec["status"]), border=1)
            sev = rec["severity"]
            r, g, b = SEVERITY_COLORS.get(sev, (50, 50, 50))
            pdf.set_text_color(r, g, b)
            pdf.set_font("Helvetica", "B", 7.5)
            pdf.cell(22, 6, sev, border=1, ln=True)
            pdf.set_font("Helvetica", "", 7.5)

        # Detailed notes for Failed / Needs Review / Noted OWASP items
        detailed_owasp = [
            (cid, rec) for cid, rec in owasp_recorded
            if rec["status"] in ("Fail", "Needs Review") or rec["notes"].strip()
        ]
        if detailed_owasp:
            pdf.ln(4)
            pdf.set_font("Helvetica", "B", 10.5)
            pdf.set_text_color(20, 30, 48)
            pdf.cell(0, 6.5, "OWASP Detailed Observations & Remediation Guidance", ln=True)
            for cid, rec in detailed_owasp:
                pdf.set_font("Helvetica", "B", 8.5)
                pdf.set_text_color(20, 30, 48)
                pdf.multi_cell(0, 5, pdf_safe(f"[{cid}] {rec['title']} ({rec['status']} | {rec['severity']})"))
                pdf.set_font("Helvetica", "", 8)
                pdf.set_text_color(45, 45, 45)
                if rec["notes"].strip():
                    pdf.multi_cell(0, 4.5, pdf_safe(f"  Analyst Notes: {rec['notes'].strip()}"))
                pdf.multi_cell(0, 4.5, pdf_safe(f"  Recommended Remediation: {rec['remediation']}"))
                pdf.ln(1.5)
    else:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(90, 90, 90)
        pdf.cell(0, 6, "No OWASP checklist controls were evaluated in this session.", ln=True)

    pdf.ln(5)

    # OSI 7-Layer Evidence Section
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 30, 48)
    pdf.cell(0, 7, "3. OSI 7-Layer Diagnostic Results & Raw Evidence", ln=True)
    pdf.ln(2)

    if not osi_history:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(90, 90, 90)
        pdf.cell(0, 6, "No OSI CLI checks were executed in this session.", ln=True)
    else:
        for idx, item in enumerate(osi_history, 1):
            interp = item["interpretation"]
            sev = interp["severity"]
            r, g, b = SEVERITY_COLORS.get(sev, (40, 40, 40))

            pdf.set_fill_color(r, g, b)
            pdf.set_text_color(255, 255, 255)
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.multi_cell(0, 6.5, pdf_safe(f"[{idx}] {sev} | {item['layer']} - {item['tool']}"), fill=True)

            pdf.set_text_color(40, 40, 40)
            pdf.set_font("Helvetica", "I", 8)
            pdf.cell(0, 5, pdf_safe(f"Time: {item['timestamp']}  |  Target: {item['target']}  |  Role: {item['role']}"), ln=True)

            pdf.set_font("Helvetica", "B", 8)
            pdf.cell(0, 4.5, "Executed Command:", ln=True)
            pdf.set_fill_color(244, 246, 248)
            pdf.set_font("Courier", "", 7.8)
            pdf.multi_cell(0, 4.2, pdf_safe(item["cmd"]), border=1, fill=True)
            pdf.ln(1)

            pdf.set_font("Helvetica", "B", 8)
            pdf.cell(0, 4.5, "Automated Findings:", ln=True)
            pdf.set_font("Helvetica", "", 8)
            for f_line in interp["findings"]:
                pdf.multi_cell(0, 4.2, pdf_safe(f"  * {f_line}"))

            pdf.set_font("Helvetica", "B", 8)
            pdf.cell(0, 4.5, "Defensive Remediation:", ln=True)
            pdf.set_font("Helvetica", "", 8)
            for d_line in interp["defensive"]:
                pdf.multi_cell(0, 4.2, pdf_safe(f"  - {d_line}"))
            pdf.ln(1)

            pdf.set_font("Helvetica", "B", 8)
            pdf.cell(0, 4.5, "Raw Terminal Output:", ln=True)
            raw = item["output"]
            if len(raw) > 3000:
                raw = raw[:3000] + "\n... [Output truncated for PDF readability] ..."
            pdf.set_fill_color(248, 248, 248)
            pdf.set_font("Courier", "", 7)
            pdf.multi_cell(0, 3.6, pdf_safe(raw), border=1, fill=True)
            pdf.ln(4)

    pdf.output(out_path)
    return f"Unified PDF Security Report generated: `{out_path}`", out_path


# ==============================================================================
# 7. GRADIO UI CALLBACKS (OSI + OWASP CHECKLIST)
# ==============================================================================
def filtered_tools(layer: str, role_filter: str) -> list[str]:
    if role_filter == "All":
        return list(TOOLS[layer].keys())
    return [name for name, m in TOOLS[layer].items() if m["role"] in (role_filter, "Both")]


def describe_tool(layer: str, tool_name: str) -> str:
    if not tool_name or tool_name not in TOOLS[layer]:
        return "Select a tool to view its defensive purpose."
    meta = TOOLS[layer][tool_name]
    priv = "Root / CAP_NET_RAW recommended" if meta["root"] else "Rootless-friendly (Termux NetHunter safe)"
    return f"**Role:** `{meta['role']}`  |  **Privileges:** `{priv}`\n\n**Purpose:** {meta['desc']}"


def on_layer_or_filter_change(layer: str, role_filter: str):
    choices = filtered_tools(layer, role_filter)
    val = choices[0] if choices else None
    return gr.Dropdown(choices=choices, value=val), describe_tool(layer, val)


def history_to_table(history: list[dict[str, Any]]) -> list[list[Any]]:
    return [
        [idx, h["timestamp"].split(" ")[1], h["layer"], h["tool"], h["role"], h["target"], h["interpretation"]["severity"]]
        for idx, h in enumerate(history, 1)
    ]


def run_single_handler(layer, tool_name, target, ports, iface, history):
    if not tool_name:
        return "", "Select a valid tool first.", "", history, history_to_table(history)
    record = execute_single(layer, tool_name, target, ports, iface)
    updated = list(history) + [record]
    return record["cmd"], format_interpretation_md(record["interpretation"]), record["output"], updated, history_to_table(updated)


def run_playbook_handler(playbook_name, target, ports, iface, history):
    updated = list(history)
    blocks = [f"## Playbook Completed: {playbook_name}\n**Target:** `{target}`\n"]
    for layer, tool_name in PLAYBOOKS[playbook_name]:
        rec = execute_single(layer, tool_name, target, ports, iface)
        updated.append(rec)
        interp = rec["interpretation"]
        blocks.append(
            f"---\n### {layer} — {tool_name}\n"
            f"- **Severity:** `{interp['severity']}`\n"
            f"- **Command:** `{rec['cmd']}`\n"
            f"- **Summary:** {interp['summary']}\n"
        )
    blocks.append("\nAll outputs have been logged to **Tab 4: Report & Export**.")
    return "\n".join(blocks), updated, history_to_table(updated)


# --- OWASP Checklist Handlers ---
def owasp_item_choices(category: str) -> list[str]:
    return [f"{item['id']} — {item['title']}" for item in OWASP_CHECKLIST[category]]


def _extract_owasp_id(choice_label: str) -> str:
    return choice_label.split(" — ")[0].strip() if choice_label else ""


def _find_owasp_meta(cid: str) -> dict[str, str]:
    for items in OWASP_CHECKLIST.values():
        for item in items:
            if item["id"] == cid:
                return item
    return {"id": cid, "title": "", "guidance": "", "remediation": ""}


def owasp_summary_md(owasp_state: dict[str, dict[str, str]]) -> str:
    total = len(owasp_state)
    by_status = {s: 0 for s in CHECKLIST_STATUSES}
    for rec in owasp_state.values():
        by_status[rec["status"]] = by_status.get(rec["status"], 0) + 1
    completed = total - by_status["Not Tested"]
    pct = int((completed / total) * 100) if total else 0
    return (
        f"**Audit Progress:** `{completed}/{total}` controls evaluated (`{pct}%`)  |  "
        f"**Pass:** `{by_status['Pass']}`  |  **Fail:** `{by_status['Fail']}`  |  "
        f"**Needs Review:** `{by_status['Needs Review']}`  |  **N/A:** `{by_status['N/A']}`"
    )


def owasp_state_to_table(owasp_state: dict[str, dict[str, str]], category_filter: str = "All") -> list[list[str]]:
    rows = []
    for cid, rec in owasp_state.items():
        if category_filter != "All" and rec["category"] != category_filter:
            continue
        rows.append([
            cid,
            rec["category"],
            rec["title"],
            rec["status"],
            rec["severity"],
            rec["notes"][:80],
        ])
    return rows


def on_owasp_category_change(category: str, owasp_state: dict[str, dict[str, str]]):
    choices = owasp_item_choices(category)
    first = choices[0]
    cid = _extract_owasp_id(first)
    meta = _find_owasp_meta(cid)
    saved = owasp_state[cid]
    guidance_md = (
        f"**Control `{cid}`:** {meta['title']}\n\n"
        f"**Verification Guidance:** {meta['guidance']}\n\n"
        f"**Defensive Remediation:** {meta['remediation']}"
    )
    return (
        gr.Dropdown(choices=choices, value=first),
        guidance_md,
        saved["status"],
        saved["severity"],
        saved["notes"],
        owasp_state_to_table(owasp_state, category),
    )


def on_owasp_item_change(choice_label: str, owasp_state: dict[str, dict[str, str]]):
    cid = _extract_owasp_id(choice_label)
    meta = _find_owasp_meta(cid)
    saved = owasp_state[cid]
    guidance_md = (
        f"**Control `{cid}`:** {meta['title']}\n\n"
        f"**Verification Guidance:** {meta['guidance']}\n\n"
        f"**Defensive Remediation:** {meta['remediation']}"
    )
    return guidance_md, saved["status"], saved["severity"], saved["notes"]


def save_owasp_item(category: str, choice_label: str, status: str, severity: str, notes: str, owasp_state: dict[str, dict[str, str]]):
    cid = _extract_owasp_id(choice_label)
    updated = {k: dict(v) for k, v in owasp_state.items()}
    updated[cid]["status"] = status
    updated[cid]["severity"] = severity
    updated[cid]["notes"] = notes.strip()
    updated[cid]["updated_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return (
        updated,
        owasp_summary_md(updated),
        owasp_state_to_table(updated, category),
        f"Saved `{cid}` as **{status}** ({severity}).",
    )


def export_owasp_json(owasp_state: dict[str, dict[str, str]]):
    os.makedirs(STATE_DIR, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(STATE_DIR, f"owasp_checklist_{ts}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(owasp_state, f, indent=2)
    return f"Saved OWASP checklist JSON to `{path}`", path


def import_owasp_json(file_obj, category: str, owasp_state: dict[str, dict[str, str]]):
    if file_obj is None:
        return owasp_state, owasp_summary_md(owasp_state), owasp_state_to_table(owasp_state, category), "Upload a valid JSON file first."
    try:
        path = file_obj.name if hasattr(file_obj, "name") else str(file_obj)
        with open(path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        merged = create_initial_owasp_state()
        for cid, rec in loaded.items():
            if cid in merged and isinstance(rec, dict):
                merged[cid]["status"] = rec.get("status", "Not Tested")
                merged[cid]["severity"] = rec.get("severity", "INFO")
                merged[cid]["notes"] = rec.get("notes", "")
                merged[cid]["updated_at"] = rec.get("updated_at", "")
        return merged, owasp_summary_md(merged), owasp_state_to_table(merged, category), f"Loaded checklist state from `{os.path.basename(path)}`."
    except Exception as exc:
        return owasp_state, owasp_summary_md(owasp_state), owasp_state_to_table(owasp_state, category), f"Import failed: {exc}"


def clear_all_session_data():
    fresh_owasp = create_initial_owasp_state()
    default_cat = list(OWASP_CHECKLIST.keys())[0]
    return (
        [],
        [],
        fresh_owasp,
        owasp_summary_md(fresh_owasp),
        owasp_state_to_table(fresh_owasp, default_cat),
        "Cleared all OSI logs and reset OWASP checklist.",
        None,
    )


# ==============================================================================
# 8. GRADIO APPLICATION LAYOUT (MOBILE-FRIENDLY)
# ==============================================================================
DEFAULT_LAYER = "Layer 7: Application"
DEFAULT_TOOLS = list(TOOLS[DEFAULT_LAYER].keys())
DEFAULT_OWASP_CAT = list(OWASP_CHECKLIST.keys())[0]
DEFAULT_OWASP_ITEMS = owasp_item_choices(DEFAULT_OWASP_CAT)
INITIAL_OWASP_STATE = create_initial_owasp_state()
FIRST_OWASP_META = OWASP_CHECKLIST[DEFAULT_OWASP_CAT][0]
FIRST_OWASP_GUIDANCE = (
    f"**Control `{FIRST_OWASP_META['id']}`:** {FIRST_OWASP_META['title']}\n\n"
    f"**Verification Guidance:** {FIRST_OWASP_META['guidance']}\n\n"
    f"**Defensive Remediation:** {FIRST_OWASP_META['remediation']}"
)

with gr.Blocks(title="OSI & OWASP Defensive Security Audit Suite") as demo:
    osi_history_state = gr.State([])
    owasp_audit_state = gr.State(INITIAL_OWASP_STATE)

    gr.Markdown(
        "# OSI 7-Layer & OWASP Defensive Security Audit Suite\n"
        "Mobile-friendly Kali NetHunter defensive command center combining **OSI Layers 1–7 diagnostics** "
        "with the complete **13-Domain OWASP Web Application Security Testing Checklist** and unified **PDF Reporting**. "
        "_Only assess systems you own or have explicit written authorization to audit._"
    )

    with gr.Row():
        target_in = gr.Textbox(value="example.com", label="Target Domain / IP / String", placeholder="example.com")
        ports_in = gr.Textbox(value="22,80,443,8080", label="Port(s) (Layer 4)", placeholder="22,80,443,8080")
        iface_in = gr.Textbox(value="wlan0", label="Interface (Layer 1–2)", placeholder="wlan0 / eth0")

    with gr.Tabs():
        # --- TAB 1: OSI 7-LAYER SINGLE TOOL ---
        with gr.Tab("1. OSI Diagnostics (L1–L7)"):
            with gr.Row():
                layer_dd = gr.Dropdown(choices=list(TOOLS.keys()), value=DEFAULT_LAYER, label="Select OSI Layer (1–7)")
                role_radio = gr.Radio(choices=["All", "Defensive", "Both"], value="All", label="Filter by Role")

            tool_dd = gr.Dropdown(choices=DEFAULT_TOOLS, value=DEFAULT_TOOLS[0], label="Select Diagnostic Tool")
            tool_info_md = gr.Markdown(describe_tool(DEFAULT_LAYER, DEFAULT_TOOLS[0]))
            run_btn = gr.Button("Run Diagnostic Check", variant="primary")

            cmd_out = gr.Textbox(label="Executed Command", interactive=False)
            interp_out = gr.Markdown(label="Automated Security Interpretation")
            raw_out = gr.Textbox(label="Raw Terminal Output", lines=15, interactive=False)

        # --- TAB 2: OWASP 13-DOMAIN CHECKLIST TRACKER ---
        with gr.Tab("2. OWASP Checklist (13 Domains)"):
            owasp_progress_md = gr.Markdown(owasp_summary_md(INITIAL_OWASP_STATE))

            with gr.Row():
                owasp_cat_dd = gr.Dropdown(
                    choices=list(OWASP_CHECKLIST.keys()),
                    value=DEFAULT_OWASP_CAT,
                    label="Select OWASP Security Domain (1–13)",
                )
                owasp_item_dd = gr.Dropdown(
                    choices=DEFAULT_OWASP_ITEMS,
                    value=DEFAULT_OWASP_ITEMS[0],
                    label="Select Checklist Control",
                )

            owasp_guidance_md = gr.Markdown(FIRST_OWASP_GUIDANCE)

            with gr.Row():
                owasp_status_dd = gr.Dropdown(choices=CHECKLIST_STATUSES, value="Not Tested", label="Audit Status")
                owasp_sev_dd = gr.Dropdown(choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"], value="INFO", label="Finding Severity")

            owasp_notes_in = gr.Textbox(
                label="Analyst Evidence & Observations",
                lines=3,
                placeholder="Document URLs checked, header values observed, or compensating controls verified...",
            )
            save_owasp_btn = gr.Button("Save Control Result", variant="primary")
            owasp_save_status_md = gr.Markdown("")

            owasp_tbl = gr.Dataframe(
                headers=["ID", "Domain", "Control", "Status", "Severity", "Notes"],
                value=owasp_state_to_table(INITIAL_OWASP_STATE, DEFAULT_OWASP_CAT),
                interactive=False,
                label="Current Domain Checklist Status",
            )

            with gr.Row():
                export_json_btn = gr.Button("Export Checklist JSON (Backup/Resume)")
                import_json_in = gr.File(label="Import Saved Checklist JSON", file_types=[".json"])
            json_status_md = gr.Markdown("")
            json_file_out = gr.File(label="Download Checklist JSON", interactive=False)

        # --- TAB 3: DEFENSIVE PLAYBOOKS ---
        with gr.Tab("3. Defensive Playbooks"):
            gr.Markdown("Run a curated chain of rootless-safe defensive checks in one tap. Every result is logged to your PDF report.")
            playbook_dd = gr.Dropdown(
                choices=list(PLAYBOOKS.keys()),
                value=list(PLAYBOOKS.keys())[0],
                label="Select Defensive Playbook",
            )
            run_pb_btn = gr.Button("Run Playbook", variant="primary")
            pb_summary_md = gr.Markdown("Playbook results will appear here.")

        # --- TAB 4: UNIFIED REPORT & PDF EXPORT ---
        with gr.Tab("4. History & Unified PDF Report"):
            gr.Markdown(
                "Generate a single executive **PDF Security Audit Report** combining your OSI 7-Layer "
                "diagnostic evidence and your OWASP Web Application Security Testing Checklist results."
            )
            history_tbl = gr.Dataframe(
                headers=["#", "Time", "OSI Layer", "Tool", "Role", "Target", "Severity"],
                interactive=False,
                label="Recorded OSI Checks in Current Session",
            )

            with gr.Row():
                rep_title_in = gr.Textbox(value="OSI & OWASP Defensive Security Audit Report", label="PDF Report Title")
                analyst_in = gr.Textbox(value="Defensive Security Engineer", label="Analyst / Engineer Name")
            scope_in = gr.Textbox(
                value="",
                label="Scope / Authorization Notes (Optional)",
                placeholder="e.g., Authorized defensive posture assessment for lab/staging environment",
            )
            include_untested_cb = gr.Checkbox(
                value=False,
                label="Include 'Not Tested' OWASP checklist controls in PDF overview table",
            )

            with gr.Row():
                export_pdf_btn = gr.Button("Generate Unified PDF Report", variant="primary")
                clear_all_btn = gr.Button("Reset Session (Clear OSI + OWASP)", variant="stop")

            pdf_status_md = gr.Markdown("")
            pdf_file_out = gr.File(label="Download PDF Security Report", interactive=False)

    # --- Event Wiring ---
    layer_dd.change(fn=on_layer_or_filter_change, inputs=[layer_dd, role_radio], outputs=[tool_dd, tool_info_md])
    role_radio.change(fn=on_layer_or_filter_change, inputs=[layer_dd, role_radio], outputs=[tool_dd, tool_info_md])
    tool_dd.change(fn=describe_tool, inputs=[layer_dd, tool_dd], outputs=[tool_info_md])
    run_btn.click(
        fn=run_single_handler,
        inputs=[layer_dd, tool_dd, target_in, ports_in, iface_in, osi_history_state],
        outputs=[cmd_out, interp_out, raw_out, osi_history_state, history_tbl],
    )
    run_pb_btn.click(
        fn=run_playbook_handler,
        inputs=[playbook_dd, target_in, ports_in, iface_in, osi_history_state],
        outputs=[pb_summary_md, osi_history_state, history_tbl],
    )

    owasp_cat_dd.change(
        fn=on_owasp_category_change,
        inputs=[owasp_cat_dd, owasp_audit_state],
        outputs=[owasp_item_dd, owasp_guidance_md, owasp_status_dd, owasp_sev_dd, owasp_notes_in, owasp_tbl],
    )
    owasp_item_dd.change(
        fn=on_owasp_item_change,
        inputs=[owasp_item_dd, owasp_audit_state],
        outputs=[owasp_guidance_md, owasp_status_dd, owasp_sev_dd, owasp_notes_in],
    )
    save_owasp_btn.click(
        fn=save_owasp_item,
        inputs=[owasp_cat_dd, owasp_item_dd, owasp_status_dd, owasp_sev_dd, owasp_notes_in, owasp_audit_state],
        outputs=[owasp_audit_state, owasp_progress_md, owasp_tbl, owasp_save_status_md],
    )
    export_json_btn.click(fn=export_owasp_json, inputs=[owasp_audit_state], outputs=[json_status_md, json_file_out])
    import_json_in.change(
        fn=import_owasp_json,
        inputs=[import_json_in, owasp_cat_dd, owasp_audit_state],
        outputs=[owasp_audit_state, owasp_progress_md, owasp_tbl, json_status_md],
    )

    export_pdf_btn.click(
        fn=build_unified_pdf_report,
        inputs=[rep_title_in, analyst_in, scope_in, include_untested_cb, osi_history_state, owasp_audit_state],
        outputs=[pdf_status_md, pdf_file_out],
    )
    clear_all_btn.click(
        fn=clear_all_session_data,
        inputs=[],
        outputs=[osi_history_state, history_tbl, owasp_audit_state, owasp_progress_md, owasp_tbl, pdf_status_md, pdf_file_out],
    )

if __name__ == "__main__":
    demo.launch(server_name="127.0.0.1", server_port=7860, share=False)
