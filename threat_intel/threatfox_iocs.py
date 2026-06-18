#!/usr/bin/env python3
"""Query ThreatFox (abuse.ch) for recent indicators of compromise."""

import json
import sys

import urllib3


def fetch_recent_iocs(days: int) -> dict:
    pool = urllib3.HTTPSConnectionPool("threatfox-api.abuse.ch", port=443, maxsize=50)
    payload = json.dumps({"query": "get_iocs", "days": days})
    response = pool.request("POST", "/api/v1/", body=payload)
    return json.loads(response.data.decode("utf-8", "ignore"))


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python threatfox_iocs.py <number-of-days>")
        sys.exit(1)

    days = int(sys.argv[1])
    result = fetch_recent_iocs(days)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
