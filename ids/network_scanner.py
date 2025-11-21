"""
Simple TCP port scanner for a subnet.
"""
import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor
import time


def scan_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.close()
        return True
    except Exception:
        return False


def scan_host(ip: str, ports=(22, 80, 443, 3389, 8080)) -> dict:
    """Scan a single host and return a summary dict."""
    open_ports = []
    start = time.time()
    with ThreadPoolExecutor(max_workers=50) as ex:
        futures = {ex.submit(scan_port, ip, p): p for p in ports}
        for fut in futures:
            if fut.result():
                open_ports.append(futures[fut])
    duration = time.time() - start
    return {
        "ip": ip,
        "open_ports": open_ports,
        "open_count": len(open_ports),
        "scan_time": duration,
        "timestamp": time.time(),
    }


def scan_subnet(cidr: str, ports=(22, 80, 443, 3389, 8080), max_workers=100) -> list:
    """Scan all hosts in a CIDR (skips network and broadcast).
    Returns list of host summary dicts.
    """
    net = ipaddress.ip_network(cidr, strict=False)
    ips = [str(ip) for ip in net.hosts()]
    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(scan_host, ip, ports): ip for ip in ips}
        for fut in futures:
            try:
                results.append(fut.result())
            except Exception:
                pass
    return results


if __name__ == "__main__":
    # quick manual test
    import sys
    cidr = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.0/28"
    print(f"Scanning subnet {cidr} ...")
    out = scan_subnet(cidr)
    for h in out:
        print(h)
