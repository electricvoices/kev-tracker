from datetime import date

# a name for the long tuple type, so the signature stays readable
KevRow = tuple[str, str, str, str, date, date, str, str, bool, bool, str]


def to_row(record: dict) -> KevRow:
    return (record["cveID"], record["vendorProject"], record["product"], record["vulnerabilityName"], date.fromisoformat(record["dateAdded"]), date.fromisoformat(record["dueDate"]), record["shortDescription"], record["requiredAction"], record["knownRansomwareCampaignUse"] == "Known", record["forensicTriage"] == "Yes", record["notes"])


def to_cwe_rows(record: dict) -> list[tuple[str, str]]:
    cve_id = record["cveID"]
    cwes = record["cwes"]
    return [
        (cve_id, cwe) for cwe in cwes]


