
import argparse
import concurrent.futures
import ipaddress
import os
import socket
import sys
import threading
from dataclasses import asdict, dataclass
from typing import Optional

import scapy.all as scapy
from scapy.layers.inet import IP, TCP




DEFAULT_TIMEOUT = 0.75
DEFAULT_BANNER_TIMEOUT = 2.0
DEFAULT_WORKERS = 100
DEFAULT_BANNER_LIMIT = 1024
MAX_PORTS_PER_SCAN = 65535




@dataclass
class ScanError:
    target: str
    error: str


@dataclass
class PortResult:
    port: int
    state: str
    service: str
    banner: Optional[str]
    findings: list[str]


@dataclass
class HostResult:
    ip: str
    ports: list[PortResult]
    errors: list[ScanError]




def is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False




def parse_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid IP address: {value}"
        ) from exc

    if address.version != 4:
        raise argparse.ArgumentTypeError(
            "only IPv4 addresses are supported"
        )

    return str(address)


def parse_ipv4_network(value: str) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid subnet: {value}"
        ) from exc

    if network.version != 4:
        raise argparse.ArgumentTypeError(
            "ARP scanning only supports IPv4 networks"
        )

    return network


def parse_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid port: {value}"
        ) from exc

    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            "port must be between 1 and 65535"
        )

    return port


def validate_port_range(start: int, end: int) -> None:
    if start > end:
        raise ValueError("--start cannot be greater than --end")

    count = end - start + 1

    if count > MAX_PORTS_PER_SCAN:
        raise ValueError(
            f"scan range cannot exceed {MAX_PORTS_PER_SCAN} ports"
        )




def sanitize_banner(data: bytes, limit: int = DEFAULT_BANNER_LIMIT) -> str:
    """
    Convert untrusted network data into safe terminal-friendly text.
    """
    data = data[:limit]

    text = data.decode("utf-8", errors="replace")

    # Remove terminal control characters while retaining
    # ordinary printable text and tabs/spaces.
    sanitized = "".join(
        char
        for char in text
        if char == "\t" or char == "\n" or char == "\r"
        or char.isprintable()
    )

    return sanitized.strip()




def get_registered_service(port: int) -> str:
    """
    Local port-name lookup only.

    This does NOT identify the actual remote service.
    """
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"




def probe_http(sock: socket.socket, host: str) -> Optional[str]:
    request = (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode()

    try:
        sock.sendall(request)
        data = sock.recv(DEFAULT_BANNER_LIMIT)
        if not data:
            return None
        return sanitize_banner(data)
    except (socket.timeout, ConnectionError, OSError):
        return None


def grab_banner(
    ip: str,
    port: int,
    timeout: float = DEFAULT_BANNER_TIMEOUT,
) -> Optional[str]:
    """
    Conservative banner probing.

    Only sends an active protocol probe to ports commonly associated
    with HTTP. Other ports are treated as passive banner checks.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        sock.connect((ip, port))

        # Passive first: some services immediately return a banner.
        try:
            data = sock.recv(DEFAULT_BANNER_LIMIT)
            if data:
                return sanitize_banner(data)
        except socket.timeout:
            pass

        # HTTP-specific probe.
        if port in (80, 443, 8080, 8000, 8008, 8888):
            return probe_http(sock, ip)

        return None

    except (socket.timeout, ConnectionError, OSError):
        return None

    finally:
        try:
            sock.close()
        except OSError:
            pass




def enumerate_service(
    port: int,
    banner: Optional[str],
) -> list[str]:
    findings: list[str] = []

    if port == 21:
        findings.append("FTP: review authentication and anonymous-access policy")

    elif port == 22:
        findings.append("SSH: review version, authentication, and algorithms")

    elif port in (80, 443, 8080, 8000, 8008, 8888):
        findings.append("HTTP: review headers, methods, and exposed paths")

    elif port in (139, 445):
        findings.append("SMB: review shares, authentication, and protocol version")

    elif port == 3306:
        findings.append("MySQL: review authentication exposure and server version")

    elif port == 5432:
        findings.append("PostgreSQL: review authentication and network exposure")

    elif port == 3389:
        findings.append("RDP: review authentication and network exposure")

    if banner:
        findings.append("Remote banner disclosed")

    return findings




def tcp_connect_scan(
    ip: str,
    start_port: int,
    end_port: int,
    workers: int,
    timeout: float,
) -> tuple[list[int], list[ScanError]]:
    validate_port_range(start_port, end_port)

    open_ports: list[int] = []
    errors: list[ScanError] = []

    lock = threading.Lock()

    def check_port(port: int) -> Optional[int]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)

        try:
            result = sock.connect_ex((ip, port))

            if result == 0:
                return port

            return None

        except OSError as exc:
            with lock:
                errors.append(
                    ScanError(
                        target=f"{ip}:{port}",
                        error=str(exc),
                    )
                )
            return None

        finally:
            try:
                sock.close()
            except OSError:
                pass

    worker_count = max(1, min(workers, end_port - start_port + 1))

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=worker_count
    ) as executor:
        futures = [
            executor.submit(check_port, port)
            for port in range(start_port, end_port + 1)
        ]

        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
                if result is not None:
                    open_ports.append(result)
            except Exception as exc:
                errors.append(
                    ScanError(
                        target=ip,
                        error=f"worker failure: {exc}",
                    )
                )

    return sorted(open_ports), errors




def syn_scan_port(
    ip: str,
    port: int,
    timeout: float,
) -> tuple[bool, Optional[str]]:
    """
    Send one SYN and classify the response.

    Returns:
        (is_open, error)
    """
    source_port = scapy.RandShort()

    packet = IP(dst=ip) / TCP(
        sport=source_port,
        dport=port,
        flags="S",
    )

    try:
        response = scapy.sr1(
            packet,
            timeout=timeout,
            verbose=False,
        )

        if response is None:
            return False, None

        if not response.haslayer(TCP):
            return False, None

        tcp = response[TCP]
        flags = int(tcp.flags)

        # SYN + ACK = open
        if flags & 0x12 == 0x12:
            # Correct TCP reset:
            # same 4-tuple, ACK the received SYN+ACK.
            rst = IP(dst=ip) / TCP(
                sport=source_port,
                dport=port,
                flags="R",
                seq=tcp.ack,
                ack=tcp.seq + 1,
            )

            scapy.send(
                rst,
                verbose=False,
            )

            return True, None

        # RST or RST+ACK = closed
        if flags & 0x04:
            return False, None

        return False, None

    except PermissionError as exc:
        return False, str(exc)

    except OSError as exc:
        return False, str(exc)

    except Exception as exc:
        return False, str(exc)


def syn_scan(
    ip: str,
    start_port: int,
    end_port: int,
    workers: int,
    timeout: float,
) -> tuple[list[int], list[ScanError]]:
    validate_port_range(start_port, end_port)

    open_ports: list[int] = []
    errors: list[ScanError] = []

    worker_count = max(1, min(workers, end_port - start_port + 1))

    def scan_one(port: int) -> tuple[int, bool, Optional[str]]:
        is_open, error = syn_scan_port(
            ip=ip,
            port=port,
            timeout=timeout,
        )
        return port, is_open, error

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=worker_count
    ) as executor:

        futures = [
            executor.submit(scan_one, port)
            for port in range(start_port, end_port + 1)
        ]

        for future in concurrent.futures.as_completed(futures):
            try:
                port, is_open, error = future.result()

                if error:
                    errors.append(
                        ScanError(
                            target=f"{ip}:{port}",
                            error=error,
                        )
                    )

                elif is_open:
                    open_ports.append(port)

            except Exception as exc:
                errors.append(
                    ScanError(
                        target=ip,
                        error=f"worker failure: {exc}",
                    )
                )

    return sorted(open_ports), errors




def arp_scan(
    network: ipaddress.IPv4Network,
    timeout: float = 3.0,
) -> list[dict[str, str]]:

    arp = scapy.ARP(
        pdst=str(network)
    )

    broadcast = scapy.Ether(
        dst="ff:ff:ff:ff:ff:ff"
    )

    packet = broadcast / arp

    answered, _ = scapy.srp(
        packet,
        timeout=timeout,
        verbose=False,
    )

    devices: list[dict[str, str]] = []

    for _, received in answered:
        devices.append(
            {
                "IP": str(received.psrc),
                "MAC": str(received.hwsrc),
            }
        )

    devices.sort(
        key=lambda device: ipaddress.ip_address(device["IP"])
    )

    return devices




def scan_host(
    ip: str,
    start_port: int,
    end_port: int,
    syn: bool,
    workers: int,
    timeout: float,
    banner: bool,
) -> HostResult:

    if syn:
        open_ports, errors = syn_scan(
            ip=ip,
            start_port=start_port,
            end_port=end_port,
            workers=workers,
            timeout=timeout,
        )
    else:
        open_ports, errors = tcp_connect_scan(
            ip=ip,
            start_port=start_port,
            end_port=end_port,
            workers=workers,
            timeout=timeout,
        )

    results: list[PortResult] = []

    for port in open_ports:
        service = get_registered_service(port)

        remote_banner = None

        if banner:
            remote_banner = grab_banner(
                ip=ip,
                port=port,
                timeout=DEFAULT_BANNER_TIMEOUT,
            )

        findings = enumerate_service(
            port=port,
            banner=remote_banner,
        )

        results.append(
            PortResult(
                port=port,
                state="open",
                service=service,
                banner=remote_banner,
                findings=findings,
            )
        )

    return HostResult(
        ip=ip,
        ports=results,
        errors=errors,
    )




def display_arp_results(devices: list[dict[str, str]]) -> None:
    if not devices:
        print("No devices found.")
        return

    print()
    print(f"{'IP Address':<18} MAC Address")
    print("-" * 40)

    for device in devices:
        print(
            f"{device['IP']:<18} "
            f"{device['MAC']}"
        )


def display_host_result(result: HostResult) -> None:
    if not result.ports:
        print(f"No open ports found on {result.ip}.")
    else:
        print(f"\nOpen ports on {result.ip}:")

        for port_result in result.ports:
            print(
                f"[+] {result.ip}:{port_result.port}/tcp "
                f"({port_result.service})"
            )

            if port_result.banner:
                print(
                    f"    Banner: {port_result.banner}"
                )

            for finding in port_result.findings:
                print(
                    f"    - {finding}"
                )

    if result.errors:
        print("\nErrors:")
        for error in result.errors:
            print(
                f"    ! {error.target}: {error.error}"
            )




def print_json(data) -> None:
    import json

    print(
        json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
        )
    )




def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="IPv4 network reconnaissance scanner"
    )

    modes = parser.add_mutually_exclusive_group(required=True)

    modes.add_argument(
        "--arp",
        action="store_true",
        help="Perform an IPv4 ARP scan",
    )

    modes.add_argument(
        "--ports",
        action="store_true",
        help="Perform a TCP port scan",
    )

    parser.add_argument(
        "--subnet",
        type=parse_ipv4_network,
        help="IPv4 subnet for ARP scanning",
    )

    parser.add_argument(
        "--ip",
        type=parse_ip,
        help="IPv4 address for port scanning",
    )

    parser.add_argument(
        "--start",
        type=parse_port,
        default=1,
        help="Starting TCP port (default: 1)",
    )

    parser.add_argument(
        "--end",
        type=parse_port,
        default=1024,
        help="Ending TCP port (default: 1024)",
    )

    parser.add_argument(
        "--syn",
        action="store_true",
        help="Use SYN scanning instead of TCP connect scanning",
    )

    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Concurrent scan workers (default: {DEFAULT_WORKERS})",
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Socket/packet timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )

    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Disable banner probing",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON",
    )

    return parser




def main() -> int:
    parser = build_parser()
    args = parser.parse_args()


    try:
        validate_port_range(
            args.start,
            args.end,
        )
    except ValueError as exc:
        parser.error(str(exc))

    if args.workers < 1 or args.workers > 1000:
        parser.error("--workers must be between 1 and 1000")

    if args.timeout <= 0 or args.timeout > 60:
        parser.error("--timeout must be > 0 and <= 60 seconds")

  

    if args.arp:
        if args.subnet is None:
            parser.error(
                "--arp requires --subnet"
            )

        if not is_admin():
            parser.error(
                "ARP scanning requires root/administrator privileges"
            )

        devices = arp_scan(
            network=args.subnet
        )

        if args.json:
            print_json(devices)
        else:
            display_arp_results(devices)

        return 0

    

    if args.ports:
        if args.ip is None:
            parser.error(
                "--ports requires --ip"
            )

        if args.syn and not is_admin():
            parser.error(
                "SYN scanning requires root/administrator privileges"
            )

        result = scan_host(
            ip=args.ip,
            start_port=args.start,
            end_port=args.end,
            syn=args.syn,
            workers=args.workers,
            timeout=args.timeout,
            banner=not args.no_banner,
        )

        if args.json:
            print_json(asdict(result))
        else:
            display_host_result(result)

        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
