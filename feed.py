import requests


KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json")


def fetch_feed(url: str = KEV_URL, timeout: int = 30) -> dict:
    response = requests.get(url=url, timeout=timeout)
    response.raise_for_status()
    return response.json()


def validate_feed(data: dict) -> list[dict]:
    if "vulnerabilities" not in data:
        raise ValueError("No data returned from CISA.gov")
    elif data["count"] != len(data["vulnerabilities"]):
        raise ValueError("Incorrect count detected")
    return data["vulnerabilities"]
