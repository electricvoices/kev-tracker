CREATE TABLE IF NOT EXISTS kevs (
    cve_id TEXT NOT NULL PRIMARY KEY,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    vuln_name TEXT NOT NULL,
    date_added DATE NOT NULL,
    due_date DATE NOT NULL,
    short_description TEXT NOT NULL,
    required_action TEXT NOT NULL,
    ransomware_known BOOLEAN NOT NULL,
    forensic_triage BOOLEAN NOT NULL,
    notes TEXT NOT NULL,
    first_seen TIMESTAMP NOT NULL DEFAULT NOW());

CREATE TABLE IF NOT EXISTS kev_cwes (
    cve_id TEXT NOT NULL REFERENCES kevs(cve_id),
    cwe TEXT NOT NULL, PRIMARY KEY (cve_id, cwe));

GRANT SELECT ON kevs, kev_cwes TO dashboard_reader;
