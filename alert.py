import os

import requests


def format_alert(cves: list[tuple[str, str, str]]) -> str:
    alert = [f"New CISA KEV Entries: {len(cves)}"]
    for cve_id, vendor, product in cves:
        alert.append(f"{cve_id}: {vendor} {product}")
    return "\n".join(alert)


def send_alert(message: str) -> None:
    response = requests.post(
        url=f"{os.getenv('NTFY_URL')}KEV-Alerts", data=message,
        headers={"Authorization": f"Bearer {os.getenv('NTFY_API_KEY')}", "Title": "New CISA KEV(s)"}, timeout=10)
    response.raise_for_status()
