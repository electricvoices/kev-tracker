# Daily Tracker for CISA's Known Exploited Vulnerabilities Catalog

Ingests the feed into Postgres, alerts on new entries, and analyzes it in SQL, pandas, Grafana, and Power BI.

## Screenshots (Grafana & Power BI Dashboards)

![Grafana dashboard](docs/grafana.png)

![Power BI report](docs/powerbi.png)

## Findings

(as of 2026-12-05)

| Finding | Numbers |
| :--- | :--- |
| Catalog size | **1,814** exploited CVEs from **305** vendors, since 2021-11-03 |
| Concentrated | The top 10 vendors account for **943** (**52%**) |
| Count ≠ danger | **Microsoft** is #1 by count (**392**) but only **10th** by ransomware rate (**29.8%**). **QNAP** (81.8%) and **SonicWall** (65.0%) lead, both NAS or network-edge devices (vendors with 10+ CVEs) |
| Ransomware's favorite weakness | **CWE-502** (deserialization of untrusted data) is linked to the most ransomware CVEs (**29**), even though it's only 7th by count |
| Caveat | Ransomware share drops from **27%** of 2021 additions to **8.5%** in 2026. That most likely reflects **attribution lag** (CISA marks ransomware use once it's confirmed), not less ransomware. |

## How it works

### Pipeline

CISA feed -> feed.py > transform.py > db.py (Postgres) -> alert.py (Ntfy) || Grafana & Power BI reports reading from Postgres

| File | One line about |
| :--- | :--- |
| feed.py | Downloads & Validates raw info |
| transform.py | Converts each feed entry into a KevRow & its CWE pairs |
| db.py | "UPSERT" & the "New Today" Query |
| ingest.py | The daily job |
| alert.py | Ntfy push |
| sql/reports.sql / reports.py | Analysis Queries |
| sql/schema.sql | Tables + read-only permission grant |

## Why

- **UPSERT** (ON CONFLICT DO UPDATE): The advantage here is that re-running this daily query will NEVER duplicate rows ensuring the data is raw & accurate.
- **first_seen = NOW()**: Detects new CVEs, and makes sure to run before the commit
- **Only 1 Commit per run allowed**: A crash never leaves unfinished data.
- **Least Privilege Concept**: dashboard_reader as a read-only role that only has the access to what it needs, nothing else

## Order to be run

- Create the **database**, the read-only **role**, and the **tables**:
    ```bash
    psql -U <user> -c "CREATE DATABASE kev_tracker;"
    psql -U <user> -c "CREATE ROLE dashboard_reader LOGIN PASSWORD '<choose-one>';"
    psql -U <user> -d kev_tracker -f sql/schema.sql
    ```
- **cp .env.example .env** and fill in the values needed
- **pip install -r requirements.txt pytest**
- **python3 -m pytest -q**
- **python3 ingest.py**
- Or run it in Docker:
    ```bash
    docker build -t kev-tracker .
    docker run --rm --env-file .env -e POSTGRES_HOST=<db_host> kev-tracker
    ```

*Tests: The database tests need a running Postgres with the schema loaded, and the real-feed test skips if 'kev.json' is not present.*

## Tech Stack

- Python 3.13
- PostgreSQL 16
- psycopg 3
- SQLAlchemy
- pandas
- Docker
- Grafana
- Power BI
- Ntfy
