#!/usr/bin/env python3
"""
Port Scanner - A fast TCP port scanner for network reconnaissance.

Author: Soufiane Taoufik
Website: https://entrytocyber.com

DISCLAIMER: Only scan networks you own or have permission to test.
"""

import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime


# Common ports and their services
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP", 143: "IMAP",
    161: "SNMP", 194: "IRC", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    587: "SMTP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB"
}

TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443, 20, 69, 79, 88, 113, 119, 123,
    137, 138, 161, 162, 177, 179, 199, 389, 427, 443, 444, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 1080, 1433, 1434,
    1521, 1720, 1723, 2049, 2121, 2717, 3000, 3128, 3268, 3389, 3986,
    4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666,
    5800, 5900, 6000, 6001, 6646, 7002, 7070, 8000, 8008, 8009, 8080,
    8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154
]


def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple:
    """Scan a single port and return result."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()

        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            return port, True, service
        return port, False, None
    except socket.error:
        return port, False, None


def scan_ports(host: str, ports: list, threads: int = 100, timeout: float = 1.0, verbose: bool = False) -> list:
    """Scan multiple ports concurrently."""
    open_ports = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, host, port, timeout): port for port in ports}

        for future in as_completed(futures):
            port, is_open, service = future.result()
            if is_open:
                open_ports.append((port, service))
                if verbose:
                    print(f"  [+] Port {port}/tcp open - {service}")

    return sorted(open_ports)


def resolve_host(host: str) -> str:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def parse_ports(port_arg: str) -> list:
    """Parse port argument (e.g., '80', '1-1000', '22,80,443')."""
    ports = []

    for part in port_arg.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))

    return sorted(set(ports))


def main():
    parser = argparse.ArgumentParser(
        description="Port Scanner - Fast TCP port scanning",
        epilog="More tools at: https://entrytocyber.com | Only scan authorized targets!"
    )

    parser.add_argument("host", help="Target hostname or IP address")
    parser.add_argument("-p", "--ports", default="top100",
                        help="Ports to scan: '80', '1-1000', '22,80,443', 'top100', 'all' (default: top100)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show ports as they're discovered")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Output open ports only")

    args = parser.parse_args()

    # Resolve host
    ip = resolve_host(args.host)
    if not ip:
        print(f"Error: Cannot resolve host: {args.host}", file=sys.stderr)
        sys.exit(1)

    # Parse ports
    if args.ports == "top100":
        ports = TOP_100_PORTS
    elif args.ports == "all":
        ports = list(range(1, 65536))
    else:
        try:
            ports = parse_ports(args.ports)
        except ValueError:
            print("Error: Invalid port format", file=sys.stderr)
            sys.exit(1)

    if not args.quiet:
        print("\n" + "=" * 55)
        print("             PORT SCANNER")
        print("=" * 55)
        print(f"\n  Target:    {args.host} ({ip})")
        print(f"  Ports:     {len(ports)} ports")
        print(f"  Threads:   {args.threads}")
        print(f"  Started:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("\n" + "-" * 55)
        print("  Scanning...\n")

    # Scan
    start_time = datetime.now()
    open_ports = scan_ports(ip, ports, args.threads, args.timeout, args.verbose)
    scan_time = (datetime.now() - start_time).total_seconds()

    # Results
    if args.quiet:
        for port, service in open_ports:
            print(f"{port}/tcp open {service}")
    else:
        if not args.verbose:
            print("  OPEN PORTS:")
            print("-" * 55)
            if open_ports:
                for port, service in open_ports:
                    print(f"  {port}/tcp".ljust(15) + f"open".ljust(10) + service)
            else:
                print("  No open ports found")

        print("\n" + "-" * 55)
        print(f"  Scan completed in {scan_time:.2f} seconds")
        print(f"  {len(open_ports)} open port(s) found")
        print("\n" + "-" * 55)
        print("  More tools: https://entrytocyber.com")
        print("=" * 55 + "\n")


if __name__ == "__main__":
    main()
