import os

from dotenv import load_dotenv
import psycopg

load_dotenv()

import alert
import db
import feed
import transform


def load(conn: psycopg.Connection, vulns: list[dict]) -> tuple[int, int]:
    kev_rows = [transform.to_row(cve) for cve in vulns]
    pairs: list[tuple[str, str]] = []
    for cve in vulns:
        pairs.extend(transform.to_cwe_rows(cve))
    db.save_kevs(conn, kev_rows)
    db.save_cwes(conn, pairs)
    return len(kev_rows), len(pairs)


def main() -> None:
    # 1. Download data
    data = feed.fetch_feed()
    # 2. Check (validate) the data
    vulns = feed.validate_feed(data)
    # 3. Connect with psycopg
    with psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"), port=5432, dbname="kev_tracker",
        user=os.getenv("POSTGRES_USER"), password=os.getenv("POSTGRES_PASSWORD")) as conn:
        kevs, cwes = load(conn, vulns)
        new = db.new_cves(conn)
        conn.commit()
    # 4. Print the final results
    print(f"saved {kevs} kevs, {cwes} cwe pairs, {len(new)} new")
    # 5. Alert only if something is new
    if new:
        alert.send_alert(alert.format_alert(new))


if __name__ == "__main__":
    main()

