import psycopg

from transform import KevRow

UPSERT_KEV = """INSERT INTO kevs (cve_id, vendor, product, vuln_name, date_added,
due_date, short_description, required_action, ransomware_known, forensic_triage, notes)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (cve_id) DO UPDATE SET
vendor = EXCLUDED.vendor,
product = EXCLUDED.product,
vuln_name = EXCLUDED.vuln_name,
date_added = EXCLUDED.date_added,
due_date = EXCLUDED.due_date,
short_description = EXCLUDED.short_description,
required_action = EXCLUDED.required_action,
ransomware_known = EXCLUDED.ransomware_known,
forensic_triage = EXCLUDED.forensic_triage,
notes = EXCLUDED.notes"""


def save_kevs(conn: psycopg.Connection, rows: list[KevRow]) -> None:
    with conn.cursor() as cursor:
        cursor.executemany(UPSERT_KEV, rows)


def save_cwes(conn: psycopg.Connection, pairs: list[tuple[str, str]]) -> None:
    with conn.cursor() as cursor:
        cursor.executemany(
            """INSERT INTO kev_cwes (cve_id, cwe)
            VALUES (%s, %s) ON CONFLICT (cve_id, cwe) DO NOTHING""", pairs)

def new_cves(conn: psycopg.Connection) -> list[tuple[str, str, str]]:
    with conn.cursor() as cursor:
        return cursor.execute(
            """SELECT cve_id, vendor, product FROM kevs
            WHERE first_seen = NOW() ORDER BY cve_id""").fetchall()
