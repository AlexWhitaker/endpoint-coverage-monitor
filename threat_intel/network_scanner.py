#!/usr/bin/env python3
"""Threaded ICMP ping scanner for discovering active hosts in a CIDR range."""

import ipaddress
import platform
import subprocess
import sys
import threading
import time
from datetime import datetime


def ping(ip: str) -> bool:
    param = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        result = subprocess.run(
            ["ping", param, "1", "-W", "1", str(ip)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def scan_network(network: str, max_threads: int = 50) -> list[str]:
    """Ping-scan a CIDR range and return a list of responding host IPs."""
    net = ipaddress.ip_network(network, strict=False)
    ip_list = list(net.hosts())
    total = len(ip_list)

    print(
        f"Scanning {net} ({total} addresses) — started {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )

    active: list[str] = []
    scanned = 0
    lock = threading.Lock()
    start = time.time()

    def worker(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        nonlocal scanned
        is_up = ping(str(ip))
        with lock:
            scanned += 1
            if scanned % 10 == 0 or scanned == total:
                pct = scanned / total * 100
                print(f"  {scanned}/{total} ({pct:.0f}%) — {time.time() - start:.1f}s elapsed")
            if is_up:
                print(f"  UP: {ip}")
                active.append(str(ip))

    threads = []
    for ip in ip_list:
        while threading.active_count() > max_threads:
            time.sleep(0.05)
        t = threading.Thread(target=worker, args=(ip,), daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    elapsed = time.time() - start
    print(f"\nDone in {elapsed:.1f}s — {len(active)}/{total} hosts responding")
    return active


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python network_scanner.py <cidr>  e.g. 192.168.1.0/24")
        sys.exit(1)

    active = scan_network(sys.argv[1])
    if active:
        print("\nActive hosts:")
        for idx, host in enumerate(active, 1):
            print(f"  {idx}. {host}")


if __name__ == "__main__":
    main()
