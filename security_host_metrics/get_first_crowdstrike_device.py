"""Debug utility: fetch and display a single CrowdStrike device record with all field names."""

import json
import logging
from typing import Any

import requests

from security_host_metrics.config import CROWDSTRIKE_BASE_URL, CROWDSTRIKE_CLIENT_ID
from security_host_metrics.crowdstrike_module import CrowdstrikeAPI

logger = logging.getLogger("crowdstrike-sample")


def get_sample_device() -> dict[str, Any]:
    try:
        logger.info(f"Connecting to CrowdStrike at {CROWDSTRIKE_BASE_URL}")
        logger.info(f"Using Client ID: {CROWDSTRIKE_CLIENT_ID[:8]}...")

        cs_api = CrowdstrikeAPI()

        headers = {
            "Authorization": f"Bearer {cs_api.access_token}",
            "Accept": "application/json",
        }

        devices_url = f"{cs_api.base_url}/devices/queries/devices/v1"
        response = requests.get(devices_url, headers=headers, params={"limit": 1})
        response.raise_for_status()

        device_ids = response.json().get("resources", [])
        if not device_ids:
            logger.error("No devices found")
            return {}

        details_url = f"{cs_api.base_url}/devices/entities/devices/v1"
        response = requests.get(details_url, headers=headers, params={"ids": device_ids})
        response.raise_for_status()

        devices = response.json().get("resources", [])
        if not devices:
            logger.error("Could not get device details")
            return {}

        sample_device = devices[0]
        print("\nSample Device Details:")
        print(json.dumps(sample_device, indent=2))
        return sample_device

    except Exception as e:
        logger.error(f"Error getting device: {e!s}")
        return {}


if __name__ == "__main__":
    device = get_sample_device()
    if device:
        print("\nAvailable fields for tagging:")
        for field in device.keys():
            print(f"- {field}")
