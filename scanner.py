import socket
import ipaddress
import concurrent.futures
import scapy.all as scapy
import os
import threading
import sys
import argparse
from scapy.layers.inet import IP, TCP

# ------------------ PRIVILEGE CHECK ------------------

def is_admin():
    try:
        if os.name == "nt":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except Exception:
        return False

# ------------------ INPUT VALIDATION ------------------

def validate_ip(ip):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        print("Invalid IP address.")
        sys.exit(1)

def validate_subnet(subnet):
    try:
        ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        print("Invalid subnet.")
        sys.exit(1)

# ------------------ SERVICE DETECTION ------------------

def get_service(port):
    try:
        return socket.getservbyport(port)
    except:
        return "unknown"

# ------------------ BANNER GRABBER ------------------

def grab_banner(ip, port, timeout=3):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))

        try:
            banner = s.recv(1024)
            if banner:
                s.close()
                return banner.decode(errors="ignore").strip()
        except socket.timeout:
            pass

        http_probe = b"HEAD / HTTP/1.1\r\nHost: %b\r\n\r\n" % ip.encode()
        s.sendall(http_probe)
        banner = s.recv(1024)
        s.close()
        return banner.decode(errors="ignore").strip()

    except Exception:
        return None

# ------------------ ENUMERATION ------------------

def enumerate_service(port, banner):
    findings = []

    if port == 21:
        findings.append("FTP → try anonymous login")
    elif port == 22:
        findings.append("SSH → check version & weak algorithms")
    elif port in (80, 443):
        findings.append("HTTP → enumerate paths, headers, methods")
    elif port in (139, 445):
        findings.append("SMB → enum shares, users")
    elif port == 3306:
        findings.append("MySQL → check auth & version")

    if banner:
        findings.append("Banner info available")

    return findings

# ------------------ ARP SCAN ------------------

def arp_scan(ip_range):
    arp = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp

    answered, _ = scapy.srp(packet, timeout=3, verbose=False)

    devices = []
    for _, received in answered:
        devices.append({
            "IP": received.psrc,
            "MAC": received.hwsrc
        })

    return devices

def display_devices(devices):
    if not devices:
        print("No devices found.")
        return

    print("\nIP Address\t\tMAC Address")
    print("-----------------------------------------")
    for d in devices:
        print(f"{d['IP']}\t\t{d['MAC']}")

# ------------------ SYN SCAN ------------------

def syn_scan(ip, start_port, end_port):
    open_ports = []

    for port in range(start_port, end_port + 1):
        pkt = IP(dst=ip) / TCP(dport=port, flags="S")
        resp = scapy.sr1(pkt, timeout=0.5, verbose=False)

        if resp and resp.haslayer(TCP) and resp[TCP].flags == 0x12:
            open_ports.append(port)

            rst = IP(dst=ip) / TCP(
                dport=port,
                sport=resp[TCP].dport,
                flags="R"
            )
            scapy.send(rst, verbose=False)

    return open_ports

# ------------------ TCP CONNECT SCAN ------------------

def scan_ports(ip, start_port, end_port):
    open_ports = []
    lock = threading.Lock()

    def check_port(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            if sock.connect_ex((ip, port)) == 0:
                with lock:
                    open_ports.append(port)
            sock.close()
        except:
            pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        executor.map(check_port, range(start_port, end_port + 1))

    return sorted(open_ports)

# ------------------ MAIN ------------------

def main():
    parser = argparse.ArgumentParser(description="Network reconnaissance tool")

    parser.add_argument("--arp", action="store_true", help="Perform ARP scan")
    parser.add_argument("--subnet", help="Target subnet")

    parser.add_argument("--ports", action="store_true", help="Scan ports")
    parser.add_argument("--ip", help="Target IP address")
    parser.add_argument("--start", type=int, default=1)
    parser.add_argument("--end", type=int, default=1024)
    parser.add_argument("--syn", action="store_true", help="Use SYN scan")

    args = parser.parse_args()

    if (args.arp or args.syn) and not is_admin():
        print("Run as root / administrator.")
        sys.exit(1)

    # ARP SCAN
    if args.arp:
        if not args.subnet:
            print("--arp requires --subnet")
            sys.exit(1)

        validate_subnet(args.subnet)
        devices = arp_scan(args.subnet)
        display_devices(devices)
        return

    # PORT SCAN
    if args.ports:
        if not args.ip:
            print("--ports requires --ip")
            sys.exit(1)

        validate_ip(args.ip)

        if args.syn:
            open_ports = syn_scan(args.ip, args.start, args.end)
        else:
            open_ports = scan_ports(args.ip, args.start, args.end)

        if not open_ports:
            print("No open ports found.")
            return

        print(f"Open ports on {args.ip}:")

        for port in open_ports:
            service = get_service(port)
            banner = grab_banner(args.ip, port)
            enum_results = enumerate_service(port, banner)

            print(f"[+] {args.ip}:{port}/tcp ({service})")
            if banner:
                print(f"    Banner: {banner}")
            for item in enum_results:
                print(f"    - {item}")

        return

    parser.print_help()

if __name__ == "__main__":
    main()
