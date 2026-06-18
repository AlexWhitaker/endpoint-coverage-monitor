import json
import os
import sys
import time

import requests
from requests.adapters import HTTPAdapter

KANDJI_SUBDOMAIN = os.environ["KANDJI_SUBDOMAIN"]
KANDJI_API_TOKEN = os.environ["KANDJI_API_TOKEN"]
KANDJI_API_URL = f"https://{KANDJI_SUBDOMAIN}.api.kandji.io/api"
HEADERS = {
    "Authorization": f"Bearer {KANDJI_API_TOKEN}",
    "Accept": "application/json",
    "Content-Type": "application/json;charset=utf-8",
    "Cache-Control": "no-cache",
}


def http_errors(resp, resp_code, err_msg):
    """Log a descriptive error based on the HTTP status code."""
    if resp_code == requests.codes["bad_request"]:
        print(f"\n\t{err_msg}")
        print(f"\tResponse msg: {resp.text}\n")
    elif resp_code == requests.codes["unauthorized"]:
        print("Make sure that you have the required permissions to access this data.")
        sys.exit(f"\t{err_msg}")
    elif resp_code == requests.codes["forbidden"]:
        print("The API key may be invalid or missing.")
        sys.exit(f"\t{err_msg}")
    elif resp_code == requests.codes["not_found"]:
        print("\nEndpoint not found.")
        print(f"\tError: {err_msg}")
        print(f"\tResponse msg: {resp}")
    elif resp_code == requests.codes["too_many_requests"]:
        print("Rate limit reached — try again later.")
        sys.exit(f"\t{err_msg}")
    elif resp_code == requests.codes["internal_server_error"]:
        print("The Kandji service returned a 500.")
        sys.exit(err_msg)
    elif resp_code == requests.codes["service_unavailable"]:
        print("Unable to reach Kandji. Try again later.")
    else:
        print(f"Unexpected error: {err_msg}")
        sys.exit()


def kandji_api(method, endpoint, params=None, payload=None):
    """Execute a Kandji API call with automatic retry (3 attempts)."""
    adapter = HTTPAdapter(max_retries=3)
    session = requests.Session()
    session.mount(KANDJI_API_URL, adapter)

    try:
        response = session.request(
            method,
            KANDJI_API_URL + endpoint,
            data=payload,
            headers=HEADERS,
            params=params,
            timeout=30,
        )

        try:
            data = response.json()
        except Exception:
            data = response.text

        response.raise_for_status()

    except requests.exceptions.RequestException as err:
        http_errors(resp=response, resp_code=response.status_code, err_msg=err)
        data = {"error": f"{response.status_code}", "api resp": f"{err}"}

    return data


def get_devices(params=None):
    """Fetch all device information records with pagination."""
    if params is None:
        params = {}

    limit = 300
    offset = 0
    data = []

    while True:
        params.update({"limit": str(limit), "offset": str(offset)})
        response = kandji_api(method="GET", endpoint="/v1/prism/device_information", params=params)

        if isinstance(response, list):
            if len(response) == 0:
                break
            data.extend(response)
            offset += limit
        else:
            print("Error in API response:")
            print(response)
            break

    if not data:
        print("No devices found.")
        sys.exit()

    return data


def fetch_kandji_data():
    return get_devices()


def main():
    while True:
        data = fetch_kandji_data()
        print(json.dumps(data, indent=4))
        time.sleep(60)


if __name__ == "__main__":
    main()
