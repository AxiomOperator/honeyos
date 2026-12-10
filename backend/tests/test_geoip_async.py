"""Tests for background GeoIP lookups: events are stored at once and their
geolocation is filled in when the lookup completes."""

import json
import threading
from unittest.mock import MagicMock, patch

import pytest

from config import Config
from models import Event, IPGeoCache, db
from services.event_processor import EventProcessor
from services.geoip import GeoIPService, backfill_events

GEO_REPLY = {
    "status": "success", "country": "United States", "countryCode": "US",
    "regionName": "California", "city": "Mountain View", "lat": 37.4, "lon": -122.1,
    "isp": "Google LLC", "org": "Google Public DNS", "as": "AS15169 Google LLC",
}


def _reply(status=200, data=None, headers=None):
    resp = MagicMock(status_code=status, headers=headers or {})
    resp.json.return_value = data if data is not None else GEO_REPLY
    return resp


@pytest.fixture(autouse=True)
def _geo_on(monkeypatch):
    monkeypatch.setattr(Config, "GEOIP_ENABLED", True)
    GeoIPService._reset_state()
    yield
    GeoIPService.wait_for_idle(5)
    GeoIPService._reset_state()


def _store(ip="8.8.8.8"):
    return EventProcessor().process_event({
        "event_type": "connection", "protocol": "ssh", "source_ip": ip, "destination_port": 22})


class TestAsyncLookup:
    def test_event_stored_without_waiting_then_backfilled(self, app):
        release = threading.Event()

        def slow_get(*a, **k):
            release.wait(5)
            return _reply()

        with app.app_context(), patch("services.geoip.requests.get", side_effect=slow_get):
            event = _store()
            # Stored immediately, before the lookup has answered.
            assert db.session.get(Event, event.id).geolocation is None
            release.set()
            assert GeoIPService.wait_for_idle(5)
            db.session.expire_all()
            geo = json.loads(db.session.get(Event, event.id).geolocation)
            assert geo["country_code"] == "US"
            assert db.session.get(IPGeoCache, "8.8.8.8") is not None

    def test_cached_address_is_used_inline(self, app):
        with app.app_context():
            db.session.add(IPGeoCache(ip="8.8.8.8", country="X", country_code="XX"))
            db.session.commit()
            with patch("services.geoip.requests.get") as get:
                event = _store()
            get.assert_not_called()
            assert json.loads(event.geolocation)["country_code"] == "XX"

    def test_private_addresses_are_not_queued(self, app):
        with app.app_context(), patch("services.geoip.requests.get") as get:
            _store("10.0.0.1")
            assert GeoIPService.wait_for_idle(2)
            get.assert_not_called()

    def test_duplicate_addresses_are_looked_up_once(self, app):
        release = threading.Event()
        calls = []

        def slow_get(*a, **k):
            calls.append(1)
            release.wait(5)
            return _reply()

        with app.app_context(), patch("services.geoip.requests.get", side_effect=slow_get):
            for _ in range(5):
                _store()
            release.set()
            assert GeoIPService.wait_for_idle(5)
        assert len(calls) == 1

    def test_failed_lookup_is_negatively_cached(self, app):
        with app.app_context(), patch("services.geoip.requests.get",
                                      return_value=_reply(data={"status": "fail"})) as get:
            _store()
            assert GeoIPService.wait_for_idle(5)
            assert GeoIPService().enqueue("8.8.8.8") is False
        assert get.call_count == 1

    def test_full_queue_drops(self, app, monkeypatch):
        import queue as queue_mod
        monkeypatch.setattr(GeoIPService, "_queue", queue_mod.Queue(maxsize=1))
        GeoIPService._queue.put_nowait(("x", "1.1.1.1"))  # occupy the only slot
        before = GeoIPService.dropped
        with app.app_context():
            assert GeoIPService().enqueue("9.9.9.9") is False
        assert GeoIPService.dropped == before + 1
        GeoIPService._queue.get_nowait()
        GeoIPService._queue.task_done()


def test_backfill_only_touches_missing_rows(app):
    with app.app_context():
        e1 = _store("8.8.8.8")
        e2 = Event(id="other", event_type="c", protocol="ssh", source_ip="8.8.8.8",
                   geolocation=json.dumps({"country": "keep"}))
        db.session.add(e2)
        db.session.commit()
        GeoIPService.wait_for_idle(5)
        backfill_events("8.8.8.8", {"country": "new"})
        db.session.expire_all()
        assert json.loads(db.session.get(Event, "other").geolocation) == {"country": "keep"}
        assert json.loads(db.session.get(Event, e1.id).geolocation)["country"] in ("new", "United States")
