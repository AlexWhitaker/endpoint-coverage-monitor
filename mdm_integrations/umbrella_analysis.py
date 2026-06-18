import os
from datetime import UTC, datetime, timedelta

import pandas as pd
import requests

# Umbrella status values:
# Encrypted  — data is encrypted; device is secure
# Open       — device is operational but not encrypted
# Off        — Umbrella client is disabled or powered off
# Uninstalled — Umbrella agent has been removed

TOKEN_ENDPOINT = "https://api.umbrella.com/auth/v2/token"
API_ENDPOINT = "https://api.umbrella.com/deployments/v2/roamingcomputers"

API_KEY = os.environ["UMBRELLA_API_KEY"]
API_SECRET = os.environ["UMBRELLA_API_SECRET"]


def get_access_token() -> str:
    response = requests.post(
        TOKEN_ENDPOINT, auth=(API_KEY, API_SECRET), data={"grant_type": "client_credentials"}
    )
    response.raise_for_status()
    return response.json()["access_token"]


def fetch_all_computers(access_token: str) -> list:
    """Retrieve all roaming computers from Umbrella with pagination."""
    headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
    page_number = 1
    all_computers = []

    while True:
        response = requests.get(API_ENDPOINT, params={"page": page_number}, headers=headers)
        if response.status_code != 200:
            print(f"Error fetching page {page_number}: {response.json()}")
            break

        data = response.json()
        all_computers.extend(data)

        if len(data) < 200:
            break
        page_number += 1

    return all_computers


def partition_by_status(computers: list) -> dict:
    """Group computers by their Umbrella status."""
    groups = {"Encrypted": [], "Open": [], "Off": [], "Uninstalled": []}
    for computer in computers:
        status = computer.get("status")
        if status in groups:
            groups[status].append(computer)
    return groups


def enrich_with_sync_age(computers: list) -> tuple[list, list]:
    """Split computers into within/outside 24-hour sync window and annotate with time_since_sync."""
    current_time = datetime.now(UTC)
    within = []
    outside = []

    for computer in computers:
        last_sync = computer.get("lastSync")
        if not last_sync:
            continue
        last_sync_time = datetime.fromisoformat(last_sync.replace("Z", "+00:00"))
        diff = current_time - last_sync_time
        days = diff.days
        hours, remainder = divmod(diff.seconds, 3600)
        minutes, _ = divmod(remainder, 60)
        computer["time_since_sync"] = f"{days} days, {hours} hours, {minutes} minutes"

        if diff < timedelta(hours=24):
            within.append(computer)
        else:
            outside.append(computer)

    outside.sort(key=lambda x: x.get("lastSync", ""))
    return within, outside


def count_by_os(computers: list) -> dict:
    """Return Mac vs Windows counts for a list of computers."""
    counts = {"Mac OS": 0, "Windows": 0, "Other": 0}
    for computer in computers:
        os_name = computer.get("osVersionName", "")
        if "Mac OS" in os_name:
            counts["Mac OS"] += 1
        elif "Windows" in os_name:
            counts["Windows"] += 1
        else:
            counts["Other"] += 1
    return counts


def print_summary(groups: dict, within_24h: list, outside_24h: list, all_computers: list):
    total = len(all_computers)
    print(f"\nTotal computers: {total}")

    print("\nCount by Status:")
    for status, devices in groups.items():
        print(f"  {status}: {len(devices)}")

    print("\nOff computers by sync window:")
    off_within = [c for c in groups["Off"] if c in within_24h]
    off_outside = [c for c in groups["Off"] if c in outside_24h]
    print(f"  Off within 24 hours:     {len(off_within)}")
    print(f"  Off outside 24 hours:    {len(off_outside)}")

    enc_os = count_by_os(groups["Encrypted"])
    print("\nEncrypted computers by OS:")
    print(f"  Mac OS:  {enc_os['Mac OS']}")
    print(f"  Windows: {enc_os['Windows']}")

    all_os = count_by_os(all_computers)
    print("\nAll computers by OS:")
    print(f"  Mac OS:  {all_os['Mac OS']}")
    print(f"  Windows: {all_os['Windows']}")

    within_os = count_by_os(within_24h)
    outside_os = count_by_os(outside_24h)
    print(f"\nWithin 24 hours ({len(within_24h)} total):")
    print(f"  Mac OS: {within_os['Mac OS']}  Windows: {within_os['Windows']}")
    print(f"\nOutside 24 hours ({len(outside_24h)} total):")
    print(f"  Mac OS: {outside_os['Mac OS']}  Windows: {outside_os['Windows']}")


def export_to_excel(
    within_24h: list, outside_24h: list, output_path: str = "umbrella_summary.xlsx"
):
    df_within = pd.DataFrame(within_24h)
    df_outside = pd.DataFrame(outside_24h)

    with pd.ExcelWriter(output_path) as writer:
        df_within.to_excel(writer, sheet_name="Within 24 Hours", index=False)
        df_outside.to_excel(writer, sheet_name="Outside 24 Hours", index=False)

    print(f"\nExported summary to {output_path}")


def main():
    print("Fetching Umbrella access token...")
    access_token = get_access_token()

    print("Fetching roaming computers...")
    all_computers = fetch_all_computers(access_token)

    groups = partition_by_status(all_computers)
    within_24h, outside_24h = enrich_with_sync_age(all_computers)

    print_summary(groups, within_24h, outside_24h, all_computers)
    export_to_excel(within_24h, outside_24h)


if __name__ == "__main__":
    main()
