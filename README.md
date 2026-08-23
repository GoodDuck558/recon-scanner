# recon-scanner

A modular Python network reconnaissance scanner built around practical network-discovery and TCP-scanning techniques.

The scanner currently supports IPv4 ARP discovery, TCP connect scanning, TCP SYN scanning, conservative banner probing, basic enumeration hints, structured JSON output, and strict input validation.

More capabilities will be added over time.

## Features

### ARP Scan — Local IPv4 Networks

* Discovers live hosts on a local IPv4 subnet using ARP
* Retrieves IP ↔ MAC address mappings
* Designed for LAN environments
* Requires root / administrator privileges
* Cannot cross routed networks

### TCP Connect Scan

* Performs standard TCP connection-based port scanning
* Does not require raw sockets or elevated privileges
* Works against local and remotely reachable IPv4 targets
* Supports configurable port ranges, timeouts, and concurrency

### SYN Scan

* Sends TCP SYN probes using Scapy
* Identifies ports responding with SYN/ACK
* Sends a TCP RST after an open-port response
* Supports concurrent scanning
* Requires root / administrator privileges

> SYN scanning is commonly described as a "half-open" scan. It is not inherently stealthy; network security devices can detect and log SYN-scan behavior.

### Banner Probing

* Attempts to obtain service banners from open TCP ports
* Performs passive banner reads first
* Uses an HTTP-specific probe for common HTTP ports
* Limits and sanitizes untrusted banner data before displaying it
* Banner data is treated as untrusted input

### Basic Enumeration Hints

Provides follow-up reconnaissance hints based on commonly associated ports, including:

* FTP
* SSH
* HTTP
* SMB
* MySQL
* PostgreSQL
* RDP

These are investigation hints, not proof of the service actually running on a port.

### Port Name Lookup

The scanner can display the local system's registered TCP service name for a port.

For example:

```text
22/tcp (ssh)
```

This is a local `/etc/services` / OS service-table lookup. It does **not** independently identify the remote service.

### Input Validation

* Validates IPv4 addresses
* Validates IPv4 networks for ARP scanning
* Validates TCP port ranges
* Rejects invalid worker counts and timeouts
* Restricts ARP scanning to IPv4
* Prevents incompatible scan modes from being selected together

### Structured JSON Output

Use `--json` to produce machine-readable output suitable for scripting or later integration.

Example:

```bash
python3 scanner.py --ports --ip 192.168.1.10 --json
```

### Banner-Free Scanning

Use `--no-banner` when only port-state information is required.

```bash
python3 scanner.py --ports --ip 192.168.1.10 --no-banner
```

This avoids additional protocol probing after the port scan.

## How It Works

Typical reconnaissance workflow:

```text
ARP Discovery
     ↓
Identify live hosts
     ↓
TCP Connect / SYN Scan
     ↓
Identify open TCP ports
     ↓
Banner Probing
     ↓
Collect available service information
     ↓
Enumeration Hints
     ↓
Manual investigation of exposed attack surface
```

The scanner separates port-state discovery from higher-level service probing. An open port does not automatically prove which service is running behind it.

## Usage

### ARP Scan

Discover hosts on a local IPv4 subnet:

```bash
sudo python3 scanner.py --arp --subnet 192.168.1.0/24
```

### TCP Connect Scan

Scan ports 1–1024:

```bash
python3 scanner.py \
    --ports \
    --ip 192.168.1.10 \
    --start 1 \
    --end 1024
```

### SYN Scan

Requires root / administrator privileges:

```bash
sudo python3 scanner.py \
    --ports \
    --syn \
    --ip 192.168.1.10 \
    --start 1 \
    --end 1024
```

### Configure Concurrency

Increase the number of concurrent workers:

```bash
python3 scanner.py \
    --ports \
    --ip 192.168.1.10 \
    --start 1 \
    --end 10000 \
    --workers 200
```

### Configure Timeout

```bash
python3 scanner.py \
    --ports \
    --ip 192.168.1.10 \
    --timeout 1.5
```

### Disable Banner Probing

```bash
python3 scanner.py \
    --ports \
    --ip 192.168.1.10 \
    --no-banner
```

### JSON Output

```bash
python3 scanner.py \
    --ports \
    --ip 192.168.1.10 \
    --start 1 \
    --end 1024 \
    --json
```

## Scan Scope

| Technique        | Scope                          | Privileges           | Notes                                            |
| ---------------- | ------------------------------ | -------------------- | ------------------------------------------------ |
| ARP Scan         | Local IPv4 LAN                 | Root / Administrator | Layer-2 discovery; cannot cross routers          |
| TCP Connect Scan | Any reachable IPv4 target      | Normal user          | Uses normal TCP connections                      |
| SYN Scan         | Any reachable IPv4 target      | Root / Administrator | Raw packet scanning; may be detected or filtered |
| Banner Probing   | Any reachable open TCP service | Normal user          | Sends protocol traffic and may be logged         |

## Requirements

* Python 3
* Scapy

Install dependencies:

```bash
pip install scapy
```

## Building

Install PyInstaller:

```bash
pip install pyinstaller
```

Build a standalone executable:

```bash
pyinstaller --onefile scanner.py
```

The resulting executable will be placed in:

```text
dist/
```

## Security Considerations

This tool actively interacts with network services.

When scanning systems you do not own or administer, traffic may trigger:

* IDS / IPS alerts
* firewall logging
* authentication or connection logging
* rate limiting
* automated defensive responses

Banner data originates from remote systems and must be treated as untrusted input.

The scanner is intended for authorized security testing, network administration, and controlled lab environments.

## Project Status

Current capabilities:

* IPv4 ARP discovery
* TCP connect scanning
* TCP SYN scanning
* Concurrent port scanning
* Conservative banner probing
* Basic enumeration hints
* Input validation
* Safe banner display
* JSON output

Planned improvements include stronger protocol identification, richer service-specific probing, expanded result formats, improved error reporting, and additional reconnaissance modules.
