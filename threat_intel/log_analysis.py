#!/usr/bin/env python3
"""Log analysis utilities for detecting attack patterns."""

import sys
from pathlib import Path

SQLI_SIGNATURES = [
    "OR 1=1",
    "' OR '",
    "DROP TABLE",
    "UNION SELECT",
    "--",
    "/*",
    "EXEC xp_",
    "WAITFOR DELAY",
    "admin'--",
]


def detect_sqli_attacks(log_file_path: str | Path) -> list[str]:
    """Return lines from a web log that contain SQLi signatures."""
    hits = []
    with Path(log_file_path).open() as f:
        for line in f:
            if any(sig.lower() in line.lower() for sig in SQLI_SIGNATURES):
                hits.append(line.strip())
    return hits


def find_most_active_source_ip(log_file_path: str | Path) -> tuple[str | None, int]:
    """Return the source IP with the highest occurrence count in a netflow log."""
    counts: dict[str, int] = {}
    with Path(log_file_path).open() as f:
        for line in f:
            fields = line.strip().split(" ")
            if len(fields) >= 2:
                src_ip = fields[1]
                counts[src_ip] = counts.get(src_ip, 0) + 1

    if not counts:
        return None, 0

    top_ip = max(counts, key=lambda ip: counts[ip])
    return top_ip, counts[top_ip]


def main() -> None:
    if len(sys.argv) < 3:
        print("Usage: python log_analysis.py <sqli|netflow> <log-file>")
        sys.exit(1)

    mode, log_file = sys.argv[1], sys.argv[2]

    if mode == "sqli":
        hits = detect_sqli_attacks(log_file)
        if hits:
            print(f"Found {len(hits)} suspicious line(s):")
            for i, line in enumerate(hits, 1):
                print(f"  {i}. {line}")
        else:
            print("No SQLi signatures detected.")

    elif mode == "netflow":
        ip, count = find_most_active_source_ip(log_file)
        if ip:
            print(f"Most active source IP: {ip} ({count} occurrences)")
        else:
            print("No valid source IPs found.")

    else:
        print(f"Unknown mode: {mode}. Use 'sqli' or 'netflow'.")
        sys.exit(1)


if __name__ == "__main__":
    main()
