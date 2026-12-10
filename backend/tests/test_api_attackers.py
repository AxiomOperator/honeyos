"""Tests for backend/api/attackers.py, credentials.py and throttle.py"""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from models import Event, IPGeoCache, db
from utils.helpers import generate_id


def _event(ip, protocol="ssh", minutes_ago=0, **extra):
    fields = dict(
        id=generate_id(), event_type="connection", protocol=protocol,
        source_ip=ip, destination_port=22, severity="low",
        timestamp=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
    )
    fields.update(extra)
    db.session.add(Event(**fields))


@pytest.fixture()
def seeded(app):
    with app.app_context():
        # 1.1.1.1: 3 events (ssh, ftp), oldest activity
        for i in range(3):
            _event("1.1.1.1", protocol="ssh" if i else "ftp", minutes_ago=60 + i)
        # 2.2.2.2: 1 event, most recent
        _event("2.2.2.2", minutes_ago=1)
        # 3.3.3.3: 2 events
        _event("3.3.3.3", minutes_ago=10)
        _event("3.3.3.3", minutes_ago=11)
        db.session.add(IPGeoCache(ip="1.1.1.1", country="Aland", country_code="AX"))
        db.session.add(IPGeoCache(ip="3.3.3.3", country="Beeland", country_code="BB"))
        db.session.commit()


class TestListAttackers:
    def test_default_sort_last_seen(self, client, seeded):
        data = client.get("/api/attackers").get_json()
        assert [i["ip"] for i in data["items"]] == ["2.2.2.2", "3.3.3.3", "1.1.1.1"]
        assert data["total"] == 3

    def test_sort_by_count(self, client, seeded):
        data = client.get("/api/attackers?sort_by=count").get_json()
        assert [i["ip"] for i in data["items"]] == ["1.1.1.1", "3.3.3.3", "2.2.2.2"]
        assert data["items"][0]["event_count"] == 3
        assert data["items"][0]["protocols"] == ["ftp", "ssh"]
        assert data["items"][0]["country_code"] == "AX"

    def test_paging_in_sql(self, client, seeded):
        data = client.get("/api/attackers?sort_by=count&per_page=2&page=2").get_json()
        assert [i["ip"] for i in data["items"]] == ["2.2.2.2"]
        assert data["total"] == 3
        assert data["pages"] == 2

    def test_country_filter_counts_before_paging(self, client, seeded):
        data = client.get("/api/attackers?country_code=bb").get_json()
        assert [i["ip"] for i in data["items"]] == ["3.3.3.3"]
        assert data["total"] == 1

    def test_protocol_filter(self, client, seeded):
        data = client.get("/api/attackers?protocol=ftp").get_json()
        assert [i["ip"] for i in data["items"]] == ["1.1.1.1"]
        assert data["items"][0]["protocols"] == ["ftp"]

    def test_search_wildcards_are_literal(self, client, seeded):
        assert client.get("/api/attackers?search=%25").get_json()["total"] == 0
        assert client.get("/api/attackers?search=3.3").get_json()["total"] == 1

    def test_sort_by_blocked(self, client, app, seeded):
        throttler = MagicMock()
        throttler.get_all_blocked.return_value = [
            {"ip": "1.1.1.1", "protocol": "ssh", "expires_in": 100},
        ]
        app.connection_throttler = throttler
        try:
            data = client.get("/api/attackers?sort_by=blocked").get_json()
        finally:
            del app.connection_throttler
        assert data["items"][0]["ip"] == "1.1.1.1"
        assert data["items"][0]["throttled"] == [{"protocol": "ssh", "expires_in": 100}]

    def test_many_ips_do_not_hit_parameter_limit(self, client, app):
        with app.app_context():
            now = datetime.now(timezone.utc)
            db.session.execute(
                Event.__table__.insert(),
                [{"id": generate_id(), "event_type": "connection", "protocol": "ssh",
                  "source_ip": f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}",
                  "destination_port": 22, "severity": "low", "timestamp": now}
                 for i in range(40_000)],
            )
            db.session.commit()
        resp = client.get("/api/attackers?per_page=10")
        assert resp.status_code == 200
        assert resp.get_json()["total"] == 40_000


class TestGetAttacker:
    def test_found(self, client, seeded):
        data = client.get("/api/attackers/1.1.1.1").get_json()
        assert data["event_count"] == 3
        assert data["country"] == "Aland"
        assert data["throttled"] == []

    def test_not_found(self, client, seeded):
        assert client.get("/api/attackers/9.9.9.9").status_code == 404


class TestCredentials:
    def test_aggregates(self, client, app):
        with app.app_context():
            for user, pw in (("root", "123"), ("root", "123"), ("admin", "pw")):
                _event("1.1.1.1", event_type="authentication",
                       details=json.dumps({"username": user, "password": pw}))
            db.session.commit()
        data = client.get("/api/credentials").get_json()
        assert data["total_attempts"] == 3
        assert data["top_usernames"][0] == {"username": "root", "count": 2, "protocols": ["ssh"]}
        assert data["top_passwords"][0]["password"] == "123"
        assert data["top_combos"][0]["count"] == 2

    def test_limit_clamped(self, client):
        assert client.get("/api/credentials?limit=100000").status_code == 200


class TestThrottleApi:
    def test_no_throttler(self, client):
        assert client.get("/api/throttle/blocked").get_json() == {"items": []}

    def test_lists_blocks(self, client, app):
        throttler = MagicMock()
        throttler.get_all_blocked.return_value = [{"ip": "1.2.3.4", "protocol": "ssh", "expires_in": 5}]
        app.connection_throttler = throttler
        try:
            data = client.get("/api/throttle/blocked").get_json()
        finally:
            del app.connection_throttler
        assert data["items"][0]["ip"] == "1.2.3.4"
