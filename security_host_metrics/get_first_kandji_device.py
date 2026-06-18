"""Debug utility: fetch and display a single Kandji device record with all field names."""

import json
import logging
from typing import Any

import requests

from security_host_metrics.config import KANDJI_API_TOKEN, KANDJI_API_URL

logger = logging.getLogger("kandji-device-check")


def get_first_device() -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {KANDJI_API_TOKEN}"}

    try:
        response = requests.get(KANDJI_API_URL, headers=headers, params={"limit": 1})
        response.raise_for_status()

        data = response.json()
        if data.get("data"):
            device = data["data"][0]
            print("\nKandji Device Data:")
            print(json.dumps(device, indent=2))

            print("\nAvailable fields for tagging:")
            print("=" * 40)
            for key, value in device.items():
                print(f"- {key}: {type(value).__name__}")
                if isinstance(value, dict):
                    for sub_key in value.keys():
                        print(f"  • {key}.{sub_key}")
            return device

    except Exception as e:
        logger.error(f"Error getting Kandji device: {e!s}")

    return {}


if __name__ == "__main__":
    get_first_device()
