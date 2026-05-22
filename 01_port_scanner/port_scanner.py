"""
Port Scanner with Banner Grabbing
==================================
Tutor: Remigiusz Ungeheuer
Topic: Network Reconnaissance & Enumeration

Learning Objectives:
  1. Understand TCP three-way handshake
  2. Learn how port scanning reveals attack surface
  3. Practice socket programming in Python

ETHICAL NOTE: Only scan systems you own or have explicit permission to test.
"""

import socket
import concurrent.futures
import sys
from datetime import datetime


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab a service banner from an open port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # Send a generic HTTP-like probe; many services respond
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(1024).decode(errors="ignore").strip()
            return banner[:120] if banner else "(no banner)"
    except Exception:
        return "(no banner)"


def scan_port(ip: str, port: int, timeout: float = 1.0) -> dict:
    """
    Attempt a TCP connect to ip:port.
    Returns a dict with port status and optional banner.
    """
    result = {"port": port, "state": "closed", "banner": ""}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            code = s.connect_ex((ip, port))   # 0 = success (port open)
            if code == 0:
                result["state"] = "open"
                result["banner"] = grab_banner(ip, port)
    except socket.gaierror:
        print(f"[!] Cannot resolve hostname: {ip}")
        sys.exit(1)
    return result


def run_scan(target: str, start_port: int = 1, end_port: int = 1024, threads: int = 100):
    """
    Threaded port scan over a range.
    ThreadPoolExecutor keeps I/O-bound scanning fast without GIL issues.
    """
    print(f"\n{'='*55}")
    print(f" Scanning target : {target}")
    print(f" Port range      : {start_port} – {end_port}")
    print(f" Started at      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")

    open_ports = []
    ports = range(start_port, end_port + 1)

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, target, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res["state"] == "open":
                open_ports.append(res)
                print(f"  [OPEN]  Port {res['port']:>5}  |  {res['banner']}")

    print(f"\n[+] Scan complete. {len(open_ports)} open port(s) found.")
    return open_ports


if __name__ == "__main__":
    # Demo: scan localhost. Change target to a permitted host.
    TARGET = "127.0.0.1"
    run_scan(TARGET, start_port=1, end_port=1024)
