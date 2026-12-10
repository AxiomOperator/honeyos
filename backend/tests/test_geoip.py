"""Tests for backend/services/geoip.py"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import requests

from models import IPGeoCache, db
from services import geoip
from services.geoip import GeoIPService, prune_cache

_OK = {
    "status": "success", "country": "Testland", "countryCode": "TL",
    "regionName": "R", "city": "C", "lat": 1.0, "lon": 2.0,
    "isp": "ISP", "org": "Org", "as": "AS1",
}


def _resp(status=200, payload=None, headers=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = payload if payload is not None else _OK
    r.headers = headers or {}
    return r


@pytest.fixture(autouse=True)
def _clean_state():
    GeoIPService._reset_state()
    yield
    GeoIPService._reset_state()


class TestLookup:
    def test_private_ip_skipped(self, app):
        with app.app_context(), patch.object(geoip.requests, "get") as get:
            assert GeoIPService().lookup("10.1.2.3") is None
            assert GeoIPService().lookup("not-an-ip") is None
            get.assert_not_called()

    def test_success_is_cached(self, app):
        with app.app_context(), patch.object(geoip.requests, "get", return_value=_resp()) as get:
            svc = GeoIPService()
            assert svc.lookup("8.8.8.8")["country_code"] == "TL"
            assert svc.lookup("8.8.8.8")["country_code"] == "TL"
            assert get.call_count == 1
            assert db.session.get(IPGeoCache, "8.8.8.8") is not None

    def test_failure_is_negatively_cached(self, app):
        with app.app_context(), patch.object(
                geoip.requests, "get", side_effect=requests.ConnectionError()) as get:
            svc = GeoIPService()
            assert svc.lookup("8.8.4.4") is None
            assert svc.lookup("8.8.4.4") is None
            assert get.call_count == 1

    def test_rate_limit_pauses_all_lookups(self, app):
        with app.app_context(), patch.object(
                geoip.requests, "get", return_value=_resp(429, headers={"X-Ttl": "30"})) as get:
            svc = GeoIPService()
            assert svc.lookup("1.1.1.1") is None
            assert svc.lookup("9.9.9.9") is None
            assert get.call_count == 1

    def test_invalid_json_handled(self, app):
        bad = _resp()
        bad.json.side_effect = ValueError("nope")
        with app.app_context(), patch.object(geoip.requests, "get", return_value=bad):
            assert GeoIPService().lookup("8.8.8.8") is None

    def test_cache_write_failure_rolls_back(self, app):
        with app.app_context(), patch.object(geoip.requests, "get", return_value=_resp()):
            with patch.object(db.session, "commit", side_effect=RuntimeError("locked")):
                result = GeoIPService().lookup("8.8.8.8")
            assert result["country"] == "Testland"
            # Session still usable after the failed write.
            assert db.session.get(IPGeoCache, "8.8.8.8") is None


class TestPrune:
    def test_prunes_old_entries(self, app):
        with app.app_context():
            old = datetime.now(timezone.utc) - timedelta(days=200)
            db.session.add(IPGeoCache(ip="1.2.3.4", looked_up_at=old))
            db.session.add(IPGeoCache(ip="5.6.7.8", looked_up_at=datetime.now(timezone.utc)))
            db.session.commit()
            assert prune_cache(90) == 1
            assert db.session.get(IPGeoCache, "1.2.3.4") is None
            assert db.session.get(IPGeoCache, "5.6.7.8") is not None
