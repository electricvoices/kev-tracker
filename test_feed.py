import pytest
import requests

import feed


def test_validate_feed_returns_records():
    data = {"count": 2, "vulnerabilities": [{"cveID": "A"}, {"cveID": "B"}]}
    assert feed.validate_feed(data) == [{"cveID": "A"}, {"cveID": "B"}]

def test_validate_feed_missing_key_raises():
    with pytest.raises(ValueError):
        feed.validate_feed({"count": 0})

def test_validate_feed_count_mismatch_raises():
    with pytest.raises(ValueError):
        feed.validate_feed({"count": 3, "vulnerabilities": [{"cveID": "A"}]})

def test_fetch_feed_real():
    vulns = feed.validate_feed(feed.fetch_feed())
    assert len(vulns) > 1000

def test_fetch_feed_404_raises():
    with pytest.raises(requests.HTTPError):
        feed.fetch_feed("https://www.cisa.gov/sites/default/files/feeds/nope.json")
