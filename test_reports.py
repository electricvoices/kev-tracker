from dotenv import load_dotenv
import pandas as pd

load_dotenv()

import reports


def test_query_df_columns_and_rows():
    engine = reports.make_engine()
    df = reports.query_df(engine, "SELECT 1 AS n")
    assert list(df.columns) == ["n"]
    assert len(df) == 1


def test_add_pct():
    df = pd.DataFrame({"added": [10, 4], "ransomware": [3, 1]})
    df = reports.add_pct(df)
    assert df["pct"].tolist() == [30.0, 25.0]
