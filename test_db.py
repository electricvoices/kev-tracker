import os

from dotenv import load_dotenv
import psycopg
import pytest

load_dotenv()

import db
import ingest
from test_transform import RECORD
import transform


@pytest.fixture
def kev_conn():
    conn = psycopg.connect(host=os.getenv("POSTGRES_HOST", "localhost"), port=5432, dbname="kev_tracker", user=os.getenv("POSTGRES_USER"), password=os.getenv("POSTGRES_PASSWORD"))
    yield conn
    conn.rollback()
    conn.close()

def test_save_kevs_inserts(kev_conn):
    # 1. build: RECORD, plus a copy with a different id
    second = {**RECORD, "cveID": "CVE-2024-0002"}
    rows = [transform.to_row(RECORD), transform.to_row(second)]
    # 2. save
    db.save_kevs(kev_conn, rows)
    # 3. query + assert
    row = kev_conn.execute(
        "SELECT COUNT(*) FROM kevs "
        "WHERE cve_id IN ('CVE-2024-0001', 'CVE-2024-0002')").fetchone()
    assert row is not None
    assert row[0] == 2

def test_save_kevs_twice_no_duplicates(kev_conn):
    rows = [transform.to_row(RECORD)]
    db.save_kevs(kev_conn, rows)
    db.save_kevs(kev_conn, rows)
    row = kev_conn.execute(
        "SELECT COUNT(*) FROM kevs WHERE cve_id = 'CVE-2024-0001'").fetchone()
    assert row is not None
    assert row[0] == 1

def test_save_kevs_updates_changed_field(kev_conn):
    yesterday = {**RECORD, "knownRansomwareCampaignUse": "Unknown"}
    db.save_kevs(kev_conn, [transform.to_row(yesterday)])
    db.save_kevs(kev_conn, [transform.to_row(RECORD)])
    row = kev_conn.execute(
        "SELECT ransomware_known FROM kevs WHERE cve_id = 'CVE-2024-0001'").fetchone()
    assert row is not None
    assert row[0] is True

def test_save_cwes_twice_no_duplicates(kev_conn):
    db.save_kevs(kev_conn, [transform.to_row(RECORD)])
    pairs = transform.to_cwe_rows(RECORD)
    db.save_cwes(kev_conn, pairs)
    db.save_cwes(kev_conn, pairs)
    row = kev_conn.execute(
        "SELECT COUNT(*) FROM kev_cwes WHERE cve_id = 'CVE-2024-0001'").fetchone()
    assert row is not None
    assert row[0] == 2

def test_save_cwes_unknown_cve_rejected(kev_conn):
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        db.save_cwes(kev_conn, [("CVE-NOT-SAVED", "CWE-79")])


def test_load_returns_counts(kev_conn):
    assert ingest.load(kev_conn, [RECORD]) == (1, 2)


def test_new_cves_none_when_nothing_saved(kev_conn):
    assert db.new_cves(kev_conn) == []


def test_new_cves_finds_inserted(kev_conn):
    new = [transform.to_row(RECORD)]
    db.save_kevs(kev_conn, new)
    assert db.new_cves(kev_conn) == [("CVE-2024-0001", "Acme", "Router X")]
