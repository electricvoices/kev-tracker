import alert


def test_format_alert_one():
    row = [("CVE-2024-0001", "Acme", "Router X")]
    assert alert.format_alert(row) == "New CISA KEV Entries: 1\nCVE-2024-0001: Acme Router X"

def test_format_alert_two_lines_and_header():
    cves = [("CVE-2024-0001", "Acme", "Router X"), ("CVE-2024-0002", "Acme", "Switch Y")]
    lines = alert.format_alert(cves).splitlines()
    assert len(lines) == 3
    assert lines[0] == "New CISA KEV Entries: 2"
