# recon-scanner
A modular Python network scanner that demonstrates real reconnaissance techniques including ARP discovery, SYN scanning, banner grabbing, and service enumeration. More to be added.

## Features:

-ARP Scan (Local Network):

Discover live hosts on a local subnet using ARP

Retrieves IP ↔ MAC mappings

Fast and reliable for LAN environments

-TCP Connect Scan:

Standard TCP port scan using full connections

Works locally and globally

No raw sockets required

-SYN Scan (Stealth Scan):

Half‑open TCP SYN scan using raw packets

Faster and stealthier than TCP connect scans

Requires root / administrator privileges

-Banner Grabbing:

Identifies services by reading service banners

Supports common protocols (HTTP, FTP, SSH, etc.)

-Basic Service Enumeration:

Provides hints on what to enumerate next based on open ports

Helps guide further manual testing

Input Validation

Validates IP addresses and subnets safely

Prevents invalid or accidental scans


## How It Works (Recon Logic)

Typical workflow:

ARP Scan → Discover hosts on a local network

Port Scan (TCP / SYN) → Identify open ports on a target

Banner Grabbing → Detect running services and versions

Enumeration Hints → Decide next attack surface to explore


## Usage:

ARP Scan (Local Network Only)
sudo python scanner.py --arp --subnet 192.168.1.0/24

TCP Connect Port Scan
python scanner.py --ports --ip 192.168.1.10 --start 1 --end 1024

SYN Scan (Requires Admin / Root)
sudo python scanner.py --ports --syn --ip 192.168.1.10 --start 1 --end 1024

## Privileges:

ARP scanning and SYN scanning require administrator/root privileges

TCP connect scans do not require elevated privileges

Local vs Global Scanning
Technique	      Scope	                Notes
ARP Scan:	Local network only	Cannot cross routers
TCP Connect Scan:	Local & Global	No raw sockets
SYN Scan:	Local & Global	May be filtered by firewalls

More features to be added

## Building

pip install pyinstaller scapy
pyinstaller --onefile scanner.py


