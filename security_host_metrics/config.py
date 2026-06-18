import os
from typing import Any


def _require_env(var: str) -> str:
    value = os.environ.get(var)
    if not value:
        raise OSError(f"Required environment variable '{var}' is not set.")
    return value


DATADOG_API_KEY: str = _require_env("DATADOG_API_KEY")
DATADOG_SITE: str = os.environ.get("DATADOG_SITE", "datadoghq.com")

CROWDSTRIKE_CLIENT_ID: str = _require_env("CROWDSTRIKE_CLIENT_ID")
CROWDSTRIKE_CLIENT_SECRET: str = _require_env("CROWDSTRIKE_CLIENT_SECRET")
CROWDSTRIKE_BASE_URL: str = os.environ.get(
    "CROWDSTRIKE_BASE_URL", "https://api.us-2.crowdstrike.com"
)

UMBRELLA_ORG_ID: str = _require_env("UMBRELLA_ORG_ID")
UMBRELLA_API_KEY: str = _require_env("UMBRELLA_API_KEY")
UMBRELLA_API_SECRET: str = _require_env("UMBRELLA_API_SECRET")
UMBRELLA_BASE_URL: str = os.environ.get("UMBRELLA_BASE_URL", "https://api.umbrella.com/v1")
UMBRELLA_TOKEN_ENDPOINT: str = os.environ.get(
    "UMBRELLA_TOKEN_ENDPOINT", "https://api.umbrella.com/auth/v2/token"
)

KANDJI_API_TOKEN: str = _require_env("KANDJI_API_TOKEN")
KANDJI_SUBDOMAIN: str = _require_env("KANDJI_SUBDOMAIN")
KANDJI_API_URL: str = f"https://{KANDJI_SUBDOMAIN}.api.kandji.io/api/v1/prism/device_information"
LIMIT: int = 100

AIRWATCH_CLIENT_ID: str = _require_env("AIRWATCH_CLIENT_ID")
AIRWATCH_CLIENT_SECRET: str = _require_env("AIRWATCH_CLIENT_SECRET")
ACCESS_TOKEN_URL: str = _require_env("AIRWATCH_TOKEN_URL")
AIRWATCH_URL: str = _require_env("AIRWATCH_URL")

SERVICE_CONFIGS: dict[str, dict[str, Any]] = {
    "crowdstrike": {
        "hostname_field": "hostname",
        "last_check_in_field": "last_seen",
        "service_name": "crowdstrike_host",
    },
    "umbrella": {
        "hostname_field": "name",
        "last_check_in_field": "lastSyncTime",
        "service_name": "umbrella_host",
    },
    "kandji": {
        "hostname_field": "device__name",
        "last_check_in_field": "last_checkin",
        "service_name": "kandji_host",
    },
    "airwatch": {
        "hostname_field": "DeviceFriendlyName",
        "last_check_in_field": "LastSeen",
        "service_name": "airwatch_host",
    },
}
