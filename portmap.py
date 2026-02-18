#!/usr/bin/env python3
"""
portmap — LAN service discovery scanner.

Scans a subnet (or list of hosts) for open ports on common self-hosted
service ports and outputs a friendly table of discovered services.
Uses concurrent socket connects — no nmap required.
"""

import argparse
import ipaddress
import json
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Optional

try:
    from tabulate import tabulate
    HAS_TABULATE = True
except ImportError:
    HAS_TABULATE = False

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


DEFAULT_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP/submission",
    993: "IMAPS",
    995: "POP3S",
    1194: "OpenVPN",
    1883: "MQTT",
    2049: "NFS",
    2375: "Docker",
    2376: "Docker TLS",
    3000: "Grafana/Dev",
    3001: "Dev",
    3306: "MySQL",
    3389: "RDP",
    4789: "VXLAN",
    5000: "Registry/Dev",
    5001: "Dev",
    5432: "PostgreSQL",
    5900: "VNC",
    6443: "Kubernetes API",
    6379: "Redis",
    7474: "Neo4j",
    8080: "HTTP-alt",
    8081: "PowerDNS API / HTTP-alt",
    8082: "HTTP-alt",
    8086: "InfluxDB",
    8096: "Jellyfin",
    8123: "Home Assistant",
    8443: "HTTPS-alt",
    8888: "Jupyter",
    8920: "Jellyfin HTTPS",
    9000: "Portainer/step-ca",
    9001: "Portainer agent",
    9090: "Prometheus",
    9091: "Transmission",
    9100: "Prometheus node-exporter",
    9200: "Elasticsearch",
    9443: "Portainer HTTPS",
    32400: "Plex",
    51820: "WireGuard",
}

PROFILES = {
    "homelab": sorted([80, 443, 22, 8080, 8443, 3000, 9000, 9090, 32400, 8096, 8123, 9443, 2375, 5000]),
    "web": sorted([80, 443, 8080, 8443, 3000, 5000, 8000, 8888]),
    "database": sorted([3306, 5432, 6379, 9200, 7474, 27017]),
    "minimal": sorted([22, 80, 443, 8080]),
    "all": sorted(DEFAULT_SERVICES.keys()),
}


def check_port(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def scan_host(host: str, ports: list[int], timeout: float, service_map: dict) -> Optional[dict]:
    open_ports = []
    for port in ports:
        if check_port(host, port, timeout):
            open_ports.append(port)

    if not open_ports:
        return None

    try:
        hostname = socket.gethostbyaddr(host)[0]
    except (socket.herror, socket.gaierror):
        hostname = None

    services = []
    for port in sorted(open_ports):
        name = service_map.get(port, "unknown")
        services.append({"port": port, "service": name})

    return {
        "host": host,
        "hostname": hostname,
        "open_ports": sorted(open_ports),
        "services": services,
    }


def expand_targets(targets: list[str]) -> list[str]:
    hosts = []
    for target in targets:
        try:
            net = ipaddress.ip_network(target, strict=False)
            if net.num_addresses <= 2:
                hosts.append(str(net.network_address))
            else:
                hosts.extend(str(ip) for ip in net.hosts())
            continue
        except ValueError:
            pass

        if "-" in target:
            parts = target.rsplit("-", 1)
            try:
                start_ip = ipaddress.ip_address(parts[0])
                try:
                    end_ip = ipaddress.ip_address(parts[1])
                except ValueError:
                    base = ".".join(str(start_ip).split(".")[:-1])
                    end_ip = ipaddress.ip_address(f"{base}.{parts[1]}")
                start_int = int(start_ip)
                end_int = int(end_ip)
                hosts.extend(str(ipaddress.ip_address(i)) for i in range(start_int, end_int + 1))
                continue
            except ValueError:
                pass

        hosts.append(target)

    return hosts


def parse_ports(port_spec: str, service_map: dict) -> list[int]:
    ports = []
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def color(text: str, code: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def print_results(results: list[dict], elapsed: float):
    if not results:
        print(color("No open ports found.", "33"))
        return

    print()
    for r in results:
        host_str = r["host"]
        if r["hostname"] and r["hostname"] != r["host"]:
            host_str += f"  ({r['hostname']})"
        print(color(f"  {host_str}", "1;32"))

        rows = [[str(s["port"]), s["service"]] for s in r["services"]]
        if HAS_TABULATE:
            print(tabulate(rows, headers=["Port", "Service"], tablefmt="simple",
                          colalign=("right", "left")))
        else:
            print(f"    {'Port':<8} Service")
            print(f"    {'----':<8} -------")
            for row in rows:
                print(f"    {row[0]:<8} {row[1]}")
        print()

    print(color(f"  {len(results)} host(s) with open ports — {elapsed:.1f}s", "90"))


def main():
    parser = argparse.ArgumentParser(
        description="LAN service discovery scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Profiles:
  homelab   Common self-hosted services (default)
  web       Web servers and dev ports
  database  Database ports
  minimal   SSH + HTTP/HTTPS only
  all       All known service ports

Examples:
  portmap 192.168.1.0/24
  portmap 192.168.1.1-20
  portmap 192.168.1.1 192.168.1.2
  portmap 192.168.1.0/24 --profile web
  portmap 192.168.1.0/24 --ports 80,443,8080-8090
  portmap 192.168.1.0/24 --json
        """,
    )
    parser.add_argument("targets", nargs="+", help="Hosts, subnets (CIDR), or ranges to scan")
    parser.add_argument("--ports", "-p", help="Port spec: 80,443,8080-8090")
    parser.add_argument(
        "--profile", choices=list(PROFILES.keys()), default="homelab",
        help="Port profile to use (default: homelab)",
    )
    parser.add_argument("--services-file", help="YAML file mapping port to service name")
    parser.add_argument("--timeout", "-t", type=float, default=0.5, help="Connection timeout per port (default: 0.5s)")
    parser.add_argument("--workers", "-w", type=int, default=100, help="Concurrent workers (default: 100)")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Output as JSON")
    parser.add_argument("--open-only", action="store_true", default=True, help="Only show hosts with open ports (default)")
    args = parser.parse_args()

    service_map = dict(DEFAULT_SERVICES)
    if args.services_file:
        if HAS_YAML:
            with open(args.services_file) as f:
                custom = yaml.safe_load(f)
            if isinstance(custom, dict):
                service_map.update({int(k): v for k, v in custom.items()})
        else:
            print("Warning: pyyaml not installed, skipping services file", file=sys.stderr)

    if args.ports:
        ports = parse_ports(args.ports, service_map)
    else:
        ports = PROFILES[args.profile]

    hosts = expand_targets(args.targets)

    if not args.json_output:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color(ts, '90')} -- Scanning {len(hosts)} host(s), {len(ports)} port(s) per host")
        print(f"Ports: {', '.join(str(p) for p in ports[:20])}{'...' if len(ports) > 20 else ''}")

    start = time.time()
    results = []
    results_lock = threading.Lock()

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(scan_host, host, ports, args.timeout, service_map): host for host in hosts}
        done = 0
        for future in as_completed(futures):
            done += 1
            result = future.result()
            if result:
                with results_lock:
                    results.append(result)
            if not args.json_output and sys.stdout.isatty():
                pct = done / len(hosts) * 100
                print(f"\r  Progress: {done}/{len(hosts)} ({pct:.0f}%)", end="", flush=True)

    if not args.json_output:
        print("\r" + " " * 40 + "\r", end="")

    elapsed = time.time() - start
    results.sort(key=lambda r: ipaddress.ip_address(r["host"]))

    if args.json_output:
        output = {
            "timestamp": datetime.now().isoformat(),
            "targets": args.targets,
            "ports_scanned": ports,
            "hosts_scanned": len(hosts),
            "elapsed_seconds": round(elapsed, 2),
            "results": results,
        }
        print(json.dumps(output, indent=2))
    else:
        print_results(results, elapsed)


if __name__ == "__main__":
    main()
