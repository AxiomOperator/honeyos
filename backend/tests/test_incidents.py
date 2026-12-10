"""Tests for incident grouping, internal-contact alerts and the incidents API."""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
import sqlalchemy

from config import Config
from models import Event, Incident, InternalContact, db
from services import incidents
from services.event_processor import EventProcessor
from tests.test_migrations import _columns, _indexes, _load_run_migrations


@pytest.fixture(autouse=True)
def _fresh_classifier(monkeypatch):
    monkeypatch.setattr(Config, "INTERNAL_NETWORKS", "", raising=False)
    monkeypatch.setattr(Config, "INTERNAL_IGNORE", "", raising=False)
    monkeypatch.setattr(Config, "INTERNAL_IGNORE_DOCKER_GATEWAY", False, raising=False)
    incidents.reset_classifier()
    yield
    incidents.reset_classifier()


def _event(processor, ip="10.0.0.5", protocol="ssh", event_type="connection",
           severity="medium", ts=None, **extra):
    data = {
        "event_type": event_type, "protocol": protocol, "source_ip": ip,
        "destination_port": 22, "severity": severity,
    }
    if ts is not None:
        data["timestamp"] = ts
    data.update(extra)
    return processor.process_event(data)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

class TestClassifier:
    @pytest.mark.parametrize("ip", [
        "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
        "100.64.0.1", "169.254.10.10", "fe80::1", "fd00::1", "::ffff:192.168.1.9",
    ])
    def test_internal(self, ip):
        assert incidents.InternalClassifier().is_internal(ip)

    @pytest.mark.parametrize("ip", [
        "8.8.8.8", "172.32.0.1", "100.128.0.1", "127.0.0.1", "::1", "0.0.0.0",
        "2001:4860::8888", "not-an-ip", "",
    ])
    def test_not_internal(self, ip):
        assert not incidents.InternalClassifier().is_internal(ip)

    def test_extra_networks_and_ignore(self):
        c = incidents.InternalClassifier(extra_networks="203.0.113.0/24, bogus",
                                         ignore="10.0.0.9,192.168.5.0/24")
        assert c.is_internal("203.0.113.7")
        assert not c.is_internal("10.0.0.9")
        assert not c.is_internal("192.168.5.20")
        assert c.is_internal("10.0.0.10")

    def test_docker_gateway_parsed(self, tmp_path):
        route = tmp_path / "route"
        route.write_text(
            "Iface\tDestination\tGateway\tFlags\n"
            "eth0\t00000000\t010011AC\t0003\n"  # 172.17.0.1, little-endian
        )
        marker = tmp_path / ".dockerenv"
        marker.write_text("")
        assert incidents.docker_default_gateway(str(route), str(marker)) == "172.17.0.1"
        assert incidents.docker_default_gateway(str(route), str(tmp_path / "missing")) is None


# ---------------------------------------------------------------------------
# Grouping and escalation
# ---------------------------------------------------------------------------

class TestGrouping:
    def test_events_from_one_source_share_an_incident(self, app):
        with app.app_context():
            p = EventProcessor()
            e1 = _event(p)
            e2 = _event(p, event_type="authentication")
            assert e1.incident_id and e1.incident_id == e2.incident_id
            inc = db.session.get(Incident, e1.incident_id)
            assert inc.event_count == 2
            assert inc.is_internal is True
            assert e1.is_internal is True
            assert "credentials tried" in inc.summary

    def test_different_sources_get_different_incidents(self, app):
        with app.app_context():
            p = EventProcessor()
            assert _event(p, ip="10.0.0.5").incident_id != _event(p, ip="10.0.0.6").incident_id

    def test_gap_opens_a_new_incident(self, app, monkeypatch):
        monkeypatch.setattr(Config, "INCIDENT_GAP_MINUTES", 30)
        with app.app_context():
            p = EventProcessor()
            old = datetime.now(timezone.utc) - timedelta(hours=2)
            first = _event(p, ts=old)
            second = _event(p)
            assert first.incident_id != second.incident_id

    def test_closed_incident_is_not_reused(self, app):
        with app.app_context():
            p = EventProcessor()
            first = _event(p)
            db.session.get(Incident, first.incident_id).status = "closed"
            db.session.commit()
            assert _event(p).incident_id != first.incident_id

    def test_second_protocol_escalates_to_high(self, app):
        with app.app_context():
            p = EventProcessor()
            e = _event(p, protocol="ssh", severity="low")
            _event(p, protocol="smb", severity="low")
            inc = db.session.get(Incident, e.incident_id)
            assert inc.severity == "high"
            assert json.loads(inc.protocols) == ["ssh", "smb"]

    @pytest.mark.parametrize("event_type", ["port_scan", "canarytoken_triggered"])
    def test_critical_event_types(self, app, event_type):
        with app.app_context():
            e = _event(EventProcessor(), event_type=event_type, severity="low")
            assert db.session.get(Incident, e.incident_id).severity == "critical"

    def test_honeytoken_flag_is_critical(self, app):
        with app.app_context():
            e = _event(EventProcessor(), severity="low", details={"honeytoken": True})
            assert db.session.get(Incident, e.incident_id).severity == "critical"

    def test_sensor_scopes_incidents(self, app):
        with app.app_context():
            p = EventProcessor()
            local = _event(p)
            remote = p.process_event({
                "event_type": "connection", "protocol": "ssh", "source_ip": "10.0.0.5",
                "destination_port": 22,
            }, sensor_id="sensor-a")
            assert local.incident_id != remote.incident_id
            assert db.session.get(Incident, remote.incident_id).sensor_id == "sensor-a"


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------

class TestNotifications:
    def _processor(self):
        alert = MagicMock()
        return EventProcessor(alert_service=alert), alert

    def _kinds(self, alert):
        return [c.args[0]["kind"] for c in alert.notify.call_args_list]

    def test_first_internal_contact_alerts_once(self, app):
        with app.app_context():
            p, alert = self._processor()
            _event(p)
            _event(p)
            _event(p, event_type="authentication")
            assert self._kinds(alert) == ["internal_contact"]
            payload = alert.notify.call_args_list[0].args[0]
            assert payload["severity"] == "critical"
            assert payload["source_ip"] == "10.0.0.5"
            assert payload["incident_id"]
            contact = db.session.get(InternalContact, "local|10.0.0.5")
            assert contact.last_alerted_at is not None

    def test_internal_contact_realerts_after_window(self, app, monkeypatch):
        monkeypatch.setattr(Config, "INTERNAL_CONTACT_REALERT_HOURS", 24.0)
        with app.app_context():
            p, alert = self._processor()
            _event(p)
            contact = db.session.get(InternalContact, "local|10.0.0.5")
            contact.last_alerted_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25)
            db.session.commit()
            _event(p)
            assert self._kinds(alert).count("internal_contact") == 2

    def test_internal_contact_can_be_disabled(self, app, monkeypatch):
        monkeypatch.setattr(Config, "INTERNAL_CONTACT_ALERTS", False)
        with app.app_context():
            p, alert = self._processor()
            _event(p)
            assert self._kinds(alert) == ["incident_opened"]

    def test_external_source_gets_incident_alert_not_contact(self, app):
        with app.app_context():
            p, alert = self._processor()
            e = _event(p, ip="203.0.113.9")
            _event(p, ip="203.0.113.9")
            assert e.is_internal is False
            assert self._kinds(alert) == ["incident_opened"]

    def test_escalation_alerts_once_per_level(self, app):
        with app.app_context():
            p, alert = self._processor()
            _event(p, ip="203.0.113.9", protocol="ssh")           # opened (medium)
            _event(p, ip="203.0.113.9", protocol="ftp")           # -> high
            _event(p, ip="203.0.113.9", protocol="mysql")         # still high
            _event(p, ip="203.0.113.9", event_type="port_scan")   # -> critical
            assert self._kinds(alert) == ["incident_opened", "incident_escalated", "incident_escalated"]

    def test_escalation_reopens_acknowledged_incident(self, app):
        with app.app_context():
            p, alert = self._processor()
            e = _event(p, ip="203.0.113.9", protocol="ssh")
            inc = db.session.get(Incident, e.incident_id)
            inc.status = "acknowledged"
            db.session.commit()
            _event(p, ip="203.0.113.9", protocol="smb")
            inc = db.session.get(Incident, e.incident_id)
            assert inc.status == "open"
            assert inc.acknowledged_at is None

    def test_min_severity_threshold(self, app, monkeypatch):
        monkeypatch.setattr(Config, "INCIDENT_ALERT_MIN_SEVERITY", "high")
        with app.app_context():
            p, alert = self._processor()
            _event(p, ip="203.0.113.9", protocol="ssh")
            assert self._kinds(alert) == []
            _event(p, ip="203.0.113.9", protocol="ftp")
            # First notification for this incident, so it is "opened".
            assert self._kinds(alert) == ["incident_opened"]

    def test_incident_failure_does_not_lose_event(self, app, monkeypatch):
        def boom(*a, **k):
            raise RuntimeError("boom")
        monkeypatch.setattr(incidents, "attach_event", boom)
        with app.app_context():
            p, alert = self._processor()
            e = _event(p)
            assert db.session.get(Event, e.id) is not None
            assert e.incident_id is None
            assert Incident.query.count() == 0

    def test_concurrent_events_open_one_incident_and_alert_once(self, tmp_path):
        import threading

        from tests.file_db import file_backed_app

        with file_backed_app(tmp_path) as app:
            alert = MagicMock()
            p = EventProcessor(alert_service=alert)
            errors = []

            def worker():
                try:
                    with app.app_context():
                        for _ in range(5):
                            _event(p, ip="10.9.9.9")
                        db.session.remove()
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert not errors
            with app.app_context():
                assert Incident.query.count() == 1
                assert db.session.query(Incident.event_count).scalar() == 20
            assert [c.args[0]["kind"] for c in alert.notify.call_args_list] == ["internal_contact"]


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def _seed(app, n_sources=3):
    with app.app_context():
        p = EventProcessor()
        ids = []
        for i in range(n_sources):
            e = _event(p, ip=f"10.0.0.{i + 1}", event_type="authentication",
                       details={"username": "root", "password": f"pw{i}"})
            _event(p, ip=f"10.0.0.{i + 1}", event_type="authentication",
                   details={"username": "root", "password": f"pw{i}"})
            ids.append(e.incident_id)
        return ids


class TestIncidentsApi:
    def test_list_and_filters(self, client, app):
        ids = _seed(app)
        data = client.get("/api/incidents").get_json()
        assert data["total"] == 3 and len(data["items"]) == 3
        assert {"id", "source_ip", "status", "severity", "event_count", "protocols",
                "summary", "is_internal"} <= set(data["items"][0])
        assert client.get("/api/incidents?ip=10.0.0.2").get_json()["total"] == 1
        assert client.get("/api/incidents?status=open").get_json()["total"] == 3
        assert client.get("/api/incidents?status=closed").get_json()["total"] == 0
        assert client.get("/api/incidents?sensor_id=local").get_json()["total"] == 3
        assert client.get("/api/incidents?per_page=2").get_json()["pages"] == 2
        assert ids[0] in {i["id"] for i in data["items"]}

    def test_list_validation(self, client):
        assert client.get("/api/incidents?status=bogus").status_code == 400
        assert client.get("/api/incidents?severity=bogus").status_code == 400
        assert client.get("/api/incidents?page=0").status_code == 400
        assert client.get("/api/incidents?is_internal=maybe").status_code == 400

    def test_detail(self, client, app):
        ids = _seed(app, 1)
        data = client.get(f"/api/incidents/{ids[0]}").get_json()
        assert data["incident"]["id"] == ids[0]
        assert len(data["events"]) == 2 and data["events_total"] == 2
        assert data["events_truncated"] is False
        assert data["events"][0]["timestamp"] <= data["events"][1]["timestamp"]
        assert data["credentials"] == [{
            "protocol": "ssh", "username": "root", "password": "pw0", "count": 2,
            "first_seen": data["events"][0]["timestamp"],
        }]
        assert data["sessions"] == []
        assert client.get("/api/incidents/nope").status_code == 404

    def test_patch_status_and_notes(self, client, app):
        iid = _seed(app, 1)[0]
        resp = client.patch(f"/api/incidents/{iid}", json={"status": "acknowledged", "notes": "printer"})
        body = resp.get_json()
        assert resp.status_code == 200
        assert body["status"] == "acknowledged" and body["acknowledged_at"] and body["notes"] == "printer"
        body = client.patch(f"/api/incidents/{iid}", json={"status": "open"}).get_json()
        assert body["acknowledged_at"] is None
        assert client.patch(f"/api/incidents/{iid}", json={"status": "bad"}).status_code == 400
        assert client.patch(f"/api/incidents/{iid}", json={}).status_code == 400
        assert client.patch(f"/api/incidents/{iid}", json={"notes": 5}).status_code == 400
        assert client.patch(f"/api/incidents/{iid}", json={"notes": "x" * 10001}).status_code == 400
        assert client.patch("/api/incidents/nope", json={"status": "closed"}).status_code == 404

    def test_bulk_acknowledge(self, client, app):
        ids = _seed(app)
        assert client.post("/api/incidents/acknowledge", json={"ids": ids[:2]}).get_json() == {"updated": 2}
        assert client.post("/api/incidents/acknowledge", json={"all_open": True}).get_json() == {"updated": 1}
        assert client.get("/api/incidents?status=open").get_json()["total"] == 0
        assert client.post("/api/incidents/acknowledge", json={"ids": []}).status_code == 400
        assert client.post("/api/incidents/acknowledge", json={"ids": [1]}).status_code == 400

    def test_requires_auth(self, anon_client):
        assert anon_client.get("/api/incidents").status_code == 401

    def test_dashboard_counts(self, client, app):
        _seed(app, 2)
        data = client.get("/api/dashboard/summary").get_json()
        assert data["open_incidents"] == 2
        assert data["open_critical_incidents"] == 0
        assert data["internal_sources"] == 2

    def test_event_filters(self, client, app):
        ids = _seed(app, 2)
        with app.app_context():
            EventProcessor().process_event({
                "event_type": "connection", "protocol": "ssh", "source_ip": "198.51.100.1",
                "destination_port": 22}, sensor_id="s1")
        assert client.get(f"/api/events?incident_id={ids[0]}").get_json()["total"] == 2
        assert client.get("/api/events?is_internal=true").get_json()["total"] == 4
        assert client.get("/api/events?is_internal=false").get_json()["total"] == 1
        assert client.get("/api/events?sensor_id=s1").get_json()["total"] == 1
        assert client.get("/api/events?sensor_id=local").get_json()["total"] == 4
        assert client.get("/api/events?is_internal=x").status_code == 400
        item = client.get("/api/events?sensor_id=s1").get_json()["items"][0]
        assert item["sensor_id"] == "s1" and item["incident_id"] and item["is_internal"] is False


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------

def test_migration_adds_detection_columns(app):
    run_migrations = _load_run_migrations()
    with app.app_context():
        db.drop_all()
        with db.engine.connect() as conn:
            conn.execute(sqlalchemy.text(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, source_ip VARCHAR(45), "
                "protocol VARCHAR(32), start_time DATETIME, status VARCHAR(16))"))
            conn.execute(sqlalchemy.text(
                "CREATE TABLE events (id TEXT PRIMARY KEY, session_id TEXT, timestamp DATETIME)"))
            conn.execute(sqlalchemy.text(
                "CREATE TABLE ip_geo_cache (ip VARCHAR(45) PRIMARY KEY, looked_up_at DATETIME)"))
            conn.commit()
        run_migrations()
        run_migrations()
        with db.engine.connect() as conn:
            assert {"is_internal", "incident_id", "sensor_id"} <= _columns(conn, "events")
            assert "sensor_id" in _columns(conn, "sessions")
            assert {"ix_events_incident_id", "ix_events_sensor_id", "ix_events_is_internal"} <= _indexes(conn, "events")
        db.drop_all()
        db.create_all()
