# Network Diagnostic & Reconnaissance Toolkit

A lightweight, dependency-free Python toolkit designed for safe network diagnostics, port scanning, and server block/WAF detection.

## Overview

This repository contains two standalone command-line utilities built using Python's standard library:

1. **`check_im_block_or_no.py` (Server Block Checker):** Diagnoses connectivity issues and determines whether a target server, firewall, or Web Application Firewall (WAF) is blocking or rate-limiting your IP address.
2. **`nmap_py.py` (Safe Port Scanner):** A multi-threaded TCP port scanner engineered with anti-ban rate-limiting, double-check verification to eliminate false positives, and automatic abort mechanisms if IP blocking is detected.

---

## Prerequisites

* **Python 3.6+**
* No external third-party packages are required (uses built-in modules: `socket`, `ssl`, `urllib`, `threading`, `argparse`, `json`).

---

## Tool 1: Server Block Checker (`check_im_block_or_no.py`)

### Features
* **DNS Resolution Check:** Verifies if the domain resolves properly or is being sinkholed/blocked at the DNS level.
* **TCP Connectivity Test:** Checks raw port reachability and measures latency, distinguishing between `Connection Refused` and `Timeout` (a common indicator of silent packet drops by firewalls).
* **TLS/SSL Handshake Inspection:** Validates SSL/TLS protocol versions and cipher suites for HTTPS targets.
* **HTTP Response & WAF Analysis:** Inspects HTTP status codes (`403`, `429`, `503`), WAF/CDN headers (Cloudflare, Sucuri, Akamai, Imperva, Azure Front Door), `Retry-After` directives, and HTML body keywords (CAPTCHAs, access denied messages).
* **IP Reputation Lookup:** Queries `ip-api.com` to check if the resolved IP belongs to a known proxy, VPN, or datacenter/hosting provider.

### Usage

```bash
python3 check_im_block_or_no.py <target> [options]
```

#### Arguments & Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `target` | Target domain, IP address, or full URL (Required). | — |
| `--port` | Specify a custom destination port. | `443` (HTTPS) / `80` (HTTP) |
| `--timeout` | Connection timeout in seconds. | `10.0` |
| `--ua`, `--user-agent` | Custom `User-Agent` string for the HTTP request. | Chrome 120 (Windows) |

#### Examples

* **Basic domain check:**
  ```bash
  python3 check_im_block_or_no.py example.com
  ```
* **Check a specific URL path with a custom timeout:**
  ```bash
  python3 check_im_block_or_no.py https://example.com/api/v1 --timeout 15
  ```
* **Check a non-standard port with a custom User-Agent:**
  ```bash
  python3 check_im_block_or_no.py example.com --port 8080 --ua "Mozilla/5.0 (Compatible; DiagnosticBot/1.0)"
  ```

---

## Tool 2: Safe Port Scanner (`nmap_py.py`)

### Features
* **Double-Check Verification:** Re-verifies every open port after a brief pause to eliminate false positives caused by network jitter or firewall anomalies.
* **Banner Grabbing:** Attempts to retrieve service banners from confirmed open ports.
* **Rate-Limiting & Jitter:** Introduces randomized delays between connection attempts to avoid triggering Intrusion Prevention Systems (IPS) and rate limiters.
* **Auto-Abort Protection:** Monitors timeout ratios in real time. If over 95% of the first 2,000 probes time out, the scanner automatically halts to prevent prolonged IP bans.

### Usage

```bash
python3 nmap_py.py <target> [options]
```

#### Arguments & Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `target` | Target IP address or domain name (Required). | — |
| `-p`, `--ports` | Port range (e.g., `1-1000`) or comma-separated list (e.g., `22,80,443`). | `1-1024` |
| `--top` | Scan only the 32 most common service ports. | `False` |
| `--full` | Scan all 65,535 TCP ports. | `False` |
| `-t`, `--threads` | Number of concurrent worker threads. | `50` |
| `--timeout` | Socket timeout per port in seconds. | `1.0` |
| `--delay` | Maximum random delay (in seconds) between probes per thread. | `0.02` |

#### Examples

* **Scan default ports (`1-1024`):**
  ```bash
  python3 nmap_py.py 192.168.1.1
  ```
* **Scan only the top common ports:**
  ```bash
  python3 nmap_py.py example.com --top
  ```
* **Scan specific ports:**
  ```bash
  python3 nmap_py.py example.com -p 22,80,443,3306,8080
  ```
* **Stealthier/slower scan across a custom range:**
  ```bash
  python3 nmap_py.py example.com -p 1-5000 -t 20 --delay 0.1 --timeout 2.0
  ```
* **Full port scan (`1-65535`):**
  ```bash
  python3 nmap_py.py 192.168.1.1 --full -t 100
  ```

---

## Legal Disclaimer

These tools are intended strictly for authorized network troubleshooting, system administration, and educational purposes. Always ensure you have explicit permission before scanning or probing networks and servers you do not own.
