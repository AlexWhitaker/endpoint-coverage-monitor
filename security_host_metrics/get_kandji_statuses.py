"""Debug utility: enumerate all unique device/enrollment/MDM status combinations in Kandji."""

import logging
from collections import defaultdict

import requests

from security_host_metrics.config import KANDJI_API_TOKEN, KANDJI_API_URL, LIMIT

logger = logging.getLogger("kandji-status-check")


def get_unique_statuses():
    headers = {"Authorization": f"Bearer {KANDJI_API_TOKEN}"}
    offset = 0
    all_devices = []

    logger.info("Fetching devices from Kandji...")
    while True:
        response = requests.get(
            KANDJI_API_URL,
            headers=headers,
            params={"limit": LIMIT, "offset": offset},
        )
        response.raise_for_status()
        data = response.json()
        devices = data.get("data", [])
        if not devices:
            break

        all_devices.extend(devices)
        if len(devices) < LIMIT:
            break
        offset += LIMIT

    logger.info(f"Found {len(all_devices)} total devices")

    status_combinations = defaultdict(list)
    for device in all_devices:
        combo = (
            device.get("device_status", "Unknown"),
            device.get("enrollment_status", "Unknown"),
            device.get("mdm_status", "Unknown"),
        )
        status_combinations[combo].append(
            {
                "name": device.get("device_name"),
                "last_check_in": device.get("last_check_in"),
                "os_version": device.get("os_version"),
            }
        )

    print("\nStatus Combination Analysis:")
    print("=" * 80)
    for (device_status, enrollment_status, mdm_status), devices in sorted(
        status_combinations.items()
    ):
        count = len(devices)
        percentage = (count / len(all_devices)) * 100

        print(f"\nDevice Status: {device_status}")
        print(f"Enrollment Status: {enrollment_status}")
        print(f"MDM Status: {mdm_status}")
        print(f"Count: {count} ({percentage:.1f}% of total)")

        if devices:
            example = devices[0]
            print(
                f"  Example: {example['name']} | OS: {example.get('os_version')} | Last check-in: {example.get('last_check_in')}"
            )

        print("-" * 40)

    return status_combinations


if __name__ == "__main__":
    get_unique_statuses()
