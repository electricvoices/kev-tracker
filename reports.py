import os

from dotenv import load_dotenv
from sqlalchemy import URL, Engine, create_engine
import pandas as pd

load_dotenv()


YEARLY_SQL = """SELECT DATE_TRUNC('year', date_added)::date AS year,
    COUNT(*) AS added,
    COUNT(*) FILTER (WHERE ransomware_known) AS ransomware
FROM kevs
GROUP BY year
ORDER BY year ASC;"""

def make_engine() -> Engine:
    url = URL.create(
        drivername="postgresql+psycopg", username=os.getenv("POSTGRES_USER"),
        password=os.getenv("POSTGRES_PASSWORD"),
        host=os.getenv("POSTGRES_HOST", "localhost"), port=5432, database="kev_tracker")
    return create_engine(url)


def query_df(engine: Engine, sql: str) -> pd.DataFrame:
    return pd.read_sql(sql, engine)


def add_pct(df: pd.DataFrame) -> pd.DataFrame:
    df["pct"] = (df["ransomware"] / df["added"] * 100).round(1)
    return df


def main() -> None:
    # 1. Create the engine w/sqlalchemy
    engine = make_engine()
    # 2. Run the yearly query
    df = query_df(engine, YEARLY_SQL)
    # 3. Add the pct column
    df = add_pct(df)
    # 4. Print DataFrame without the indexes
    print(df.to_string(index=False))
    # 5. Throw away the engine
    engine.dispose()


if __name__ == "__main__":
    main()
