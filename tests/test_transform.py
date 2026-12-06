import json

from datetime import date
from pathlib import Path
import pytest

import transform

RECORD = {
    "cveID": "CVE-2024-0001",
    "vendorProject": "Acme",
    "product": "Router X",
    "vulnerabilityName": "Acme Router X Command Injection",
    "dateAdded": "2024-03-05",
    "shortDescription": "Allows remote command execution.",
    "requiredAction": "Apply vendor patch.",
    "dueDate": "2024-03-26",
    "knownRansomwareCampaignUse": "Known",
    "forensicTriage": "No",
    "notes": "https://example.com/advisory",
    "cwes": ["CWE-78", "CWE-20"],}


def test_to_row_in_order():
    assert transform.to_row(RECORD) == (
        "CVE-2024-0001", "Acme", "Router X", "Acme Router X Command Injection", date(2024, 3, 5), date(2024, 3, 26), "Allows remote command execution.", "Apply vendor patch.", True, False, "https://example.com/advisory")

def test_to_row_booleans_and_dates():
    record = {**RECORD, "knownRansomwareCampaignUse": "Unknown", "forensicTriage": "Yes"}
    row = transform.to_row(record)
    assert row[8] is False
    assert row[9] is True
    assert row[4] == date(2024, 3, 5)
    assert row[5] == date(2024, 3, 26)

def test_to_cwe_rows():
    assert transform.to_cwe_rows(RECORD) == [
        ("CVE-2024-0001", "CWE-78"), ("CVE-2024-0001", "CWE-20")]

def test_to_cwe_rows_empty_list():
    assert transform.to_cwe_rows({**RECORD, "cwes": []}) == []

KEV_FILE = Path(__file__).parent.parent / "kev.json"

@pytest.mark.skipif(not KEV_FILE.exists(), reason="kev.json not downloaded")
def test_entire_json_converts_over():
    with open(KEV_FILE) as f:
        data = json.load(f)
    rows = [transform.to_row(v) for v in data["vulnerabilities"]]
    assert len(rows) == data["count"]
