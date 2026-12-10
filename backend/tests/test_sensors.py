"""Tests for multi-sensor mode: the central API and the sensor link."""

import json
import time
from types import SimpleNamespace

import pytest

from config import Config
from models import Event, Incident, Sensor, db
from api.sensors import hash_key, ingest_limiter
from services import forwarder as fwd
from services.event_processor import EventProcessor
from services.sensor_link import SensorLink, honeyos_version, sensor_mode


def _event(i=0, **extra):
    data = {
        "id": f"0000000{i}-aaaa-bbbb-cccc-dddddddddddd",
        "event_type": "authentication", "protocol": "ssh",
        "source_ip": "10.0.0.5", "source_port": 50000, "destination_port": 22,
        "timestamp": "2026-12-10T10:00:00Z", "severity": "medium",
        "details": {"username": "root", "password": "x"},
        "session_id": "remote-session", "incident_id": "ignored", "is_internal": False,
    }
    data.update(extra)
    return data


@pytest.fixture()
def central(monkeypatch):
    monkeypatch.setattr(Config, "SENSOR_MODE", "central")
    ingest_limiter.reset()
    yield
    ingest_limiter.reset()


def _register(client, name="Branch office"):
    resp = client.post("/api/sensors", json={"name": name})
    assert resp.status_code == 201
    body = resp.get_json()
    return body["sensor"]["id"], body["api_key"]


class TestRegistration:
    def test_create_returns_key_once_and_stores_hash(self, client, app, central):
        sid, key = _register(client)
        assert key.startswith("hsk_")
        with app.app_context():
            sensor = db.session.get(Sensor, sid)
            assert sensor.key_hash == hash_key(key) and key not in json.dumps(sensor.to_dict())
        listed = client.get("/api/sensors").get_json()
        assert listed["mode"] == "central"
        assert [s["id"] for s in listed["items"]] == [sid]
        assert "api_key" not in listed["items"][0] and listed["items"][0]["online"] is False

    def test_create_validation(self, client, central):
        assert client.post("/api/sensors", json={}).status_code == 400
        assert client.post("/api/sensors", json={"name": "x" * 200}).status_code == 400

    def test_not_central(self, client):
        assert client.post("/api/sensors", json={"name": "x"}).status_code == 409
        assert client.get("/api/sensors").get_json() == {"mode": "standalone", "items": [], "link": None}
        assert client.post("/api/sensors/ingest", json={"events": []}).status_code == 409

    def test_admin_routes_need_login(self, anon_client, central):
        assert anon_client.get("/api/sensors").status_code == 401
        assert anon_client.post("/api/sensors", json={"name": "x"}).status_code == 401


class TestIngest:
    def test_requires_valid_key(self, client, anon_client, central):
        sid, key = _register(client)
        assert anon_client.post("/api/sensors/ingest", json={"events": []}).status_code == 401
        assert anon_client.post("/api/sensors/ingest", json={"events": []},
                                headers={"X-Sensor-Key": "hsk_wrong"}).status_code == 401
        client.delete(f"/api/sensors/{sid}")
        assert anon_client.post("/api/sensors/ingest", json={"events": []},
                                headers={"X-Sensor-Key": key}).status_code == 401

    def test_stores_events_with_sensor_id(self, client, anon_client, app, central):
        sid, key = _register(client)
        resp = anon_client.post("/api/sensors/ingest", headers={"X-Sensor-Key": key}, json={
            "sensor": {"version": "9.9", "hostname": "nas01"},
            "events": [_event(0), _event(1, protocol="smb")],
        })
        assert resp.get_json() == {"accepted": 2, "duplicates": 0, "rejected": 0, "errors": []}
        with app.app_context():
            events = Event.query.order_by(Event.id).all()
            assert {e.sensor_id for e in events} == {sid}
            assert all(e.is_internal for e in events)  # recomputed, not trusted
            assert events[0].session_id is None
            assert json.loads(events[0].details)["sensor_session_id"] == "remote-session"
            inc = Incident.query.one()
            assert inc.sensor_id == sid and inc.event_count == 2 and inc.severity == "high"
            sensor = db.session.get(Sensor, sid)
            assert sensor.event_count == 2 and sensor.version == "9.9" and sensor.hostname == "nas01"
        listed = client.get("/api/sensors").get_json()["items"][0]
        assert listed["online"] is True and listed["event_count"] == 2

    def test_resend_is_idempotent(self, client, anon_client, central):
        _, key = _register(client)
        hdr = {"X-Sensor-Key": key}
        anon_client.post("/api/sensors/ingest", headers=hdr, json={"events": [_event(0)]})
        resp = anon_client.post("/api/sensors/ingest", headers=hdr, json={"events": [_event(0)]})
        assert resp.get_json()["duplicates"] == 1 and resp.get_json()["accepted"] == 0

    @pytest.mark.parametrize("bad", [
        "not an object",
        {"event_type": "x y z", "protocol": "ssh", "source_ip": "1.2.3.4"},
        {"event_type": "c", "protocol": "ssh", "source_ip": "999.1.1.1"},
        {"event_type": "c", "protocol": "ssh", "source_ip": "1.2.3.4", "destination_port": 70000},
        {"event_type": "c", "protocol": "ssh", "source_ip": "1.2.3.4", "timestamp": "yesterday"},
        {"event_type": "c", "protocol": "ssh", "source_ip": "1.2.3.4", "details": ["x"]},
    ])
    def test_rejects_invalid_events(self, client, anon_client, central, bad):
        _, key = _register(client)
        resp = anon_client.post("/api/sensors/ingest", headers={"X-Sensor-Key": key},
                                json={"events": [bad, _event(0)]})
        body = resp.get_json()
        assert body["accepted"] == 1 and body["rejected"] == 1 and body["errors"][0]["index"] == 0

    def test_future_timestamps_are_clamped(self, client, anon_client, app, central):
        _, key = _register(client)
        anon_client.post("/api/sensors/ingest", headers={"X-Sensor-Key": key},
                         json={"events": [_event(0, timestamp="2099-01-01T00:00:00Z")]})
        with app.app_context():
            assert Event.query.one().timestamp.year < 2099

    def test_limits(self, client, anon_client, central, monkeypatch):
        _, key = _register(client)
        hdr = {"X-Sensor-Key": key}
        too_many = {"events": [_event(0)] * 501}
        assert anon_client.post("/api/sensors/ingest", headers=hdr, json=too_many).status_code == 413
        monkeypatch.setattr("api.sensors.MAX_INGEST_BYTES", 100)
        assert anon_client.post("/api/sensors/ingest", headers=hdr,
                                json={"events": [_event(0)]}).status_code == 413
        assert anon_client.post("/api/sensors/ingest", headers=hdr, data="{not json",
                                content_type="application/json").status_code == 400

    def test_rate_limit(self, client, anon_client, central, monkeypatch):
        monkeypatch.setattr(Config, "SENSOR_INGEST_MAX_REQUESTS_PER_MINUTE", 2)
        _, key = _register(client)
        hdr = {"X-Sensor-Key": key}
        codes = [anon_client.post("/api/sensors/ingest", headers=hdr, json={"events": []}).status_code
                 for _ in range(3)]
        assert codes == [200, 200, 429]

    def test_heartbeat(self, client, anon_client, app, central):
        sid, key = _register(client)
        resp = anon_client.post("/api/sensors/heartbeat", headers={"X-Sensor-Key": key},
                                json={"version": "1.2.3", "hostname": "pi", "stats": {"queued": 3}})
        assert resp.status_code == 200
        with app.app_context():
            sensor = db.session.get(Sensor, sid)
            assert sensor.version == "1.2.3" and json.loads(sensor.stats) == {"queued": 3}

    def test_revoke(self, client, central):
        sid, _ = _register(client)
        body = client.delete(f"/api/sensors/{sid}").get_json()
        assert body["status"] == "revoked" and body["sensor"]["revoked"] is True
        assert client.delete("/api/sensors/nope").status_code == 404


class TestSensorLink:
    def test_events_reach_central(self, client, anon_client, app, central, monkeypatch):
        """Sensor -> central round trip through the real link and ingest endpoint."""
        sid, key = _register(client)

        link = SensorLink("https://central.example:7778/", key, heartbeat_seconds=60)

        def fake_post(url, json, headers, timeout, verify):
            assert url.startswith("https://central.example:7778/api/sensors/")
            assert verify is True and timeout == 10
            # The sensor's own events would be stored by its own processor;
            # the central side receives them here.
            r = anon_client.post(url[len("https://central.example:7778"):], json=json,
                                 headers=headers)
            return SimpleNamespace(status_code=r.status_code)

        link._session.post = fake_post
        assert link.heartbeat() is True

        # Feed the link the way the sink would, without starting its thread
        # (the test client is not thread-safe).
        link.output.send_batch([_event(0, source_ip="10.20.30.40")])
        with app.app_context():
            e = Event.query.one()
            assert e.sensor_id == sid and e.source_ip == "10.20.30.40"

    def test_link_registers_as_sink_and_retries(self, monkeypatch):
        monkeypatch.setattr("services.forwarder.MAX_BACKOFF", 0.05)
        link = SensorLink("https://c", "k", heartbeat_seconds=3600)
        posts = []

        def post(url, json, headers, timeout, verify):
            posts.append(url)
            ok = url.endswith("/heartbeat") or len([p for p in posts if p.endswith("/ingest")]) > 1
            return SimpleNamespace(status_code=200 if ok else 503)

        link._session.post = post
        link.output._stop.wait = (lambda orig: (lambda t: orig(0.01)))(link.output._stop.wait)
        link.start()
        try:
            assert fwd.has_sinks()
            fwd.publish(_event(0))
            deadline = time.monotonic() + 5
            while link.output.sent < 1 and time.monotonic() < deadline:
                time.sleep(0.02)
            assert link.output.sent == 1 and link.output.failures == 1
        finally:
            link.stop()
        assert not fwd.has_sinks()

    def test_tls_options(self):
        assert SensorLink("https://c", "k", ca_cert="/ca.pem").verify == "/ca.pem"
        assert SensorLink("https://c", "k", insecure=True).verify is False
        assert SensorLink("https://c", "k").verify is True

    def test_mode_and_version(self, monkeypatch):
        monkeypatch.setattr(Config, "SENSOR_MODE", "bogus")
        assert sensor_mode() == "standalone"
        assert honeyos_version()


def test_processor_sensor_events_skip_local_state(app):
    """Remote events must not touch local throttling or honeypot counters."""
    from unittest.mock import MagicMock

    throttler = MagicMock()
    throttler.is_blocked.return_value = True
    with app.app_context():
        e = EventProcessor(connection_throttler=throttler).process_event({
            "event_type": "connection", "protocol": "ssh", "source_ip": "10.0.0.1",
            "destination_port": 22}, sensor_id="s1")
    assert e is not None
    throttler.is_blocked.assert_not_called()
    throttler.record_event.assert_not_called()


# ---------------------------------------------------------------------------
# Session recordings from sensors
# ---------------------------------------------------------------------------

SESSION_ID = "5e551011-aaaa-bbbb-cccc-dddddddddddd"


def _session(**extra):
    data = {
        "id": SESSION_ID, "protocol": "ssh", "source_ip": "10.0.0.5",
        "start_time": "2026-12-10T10:00:00Z", "end_time": "2026-12-10T10:05:00Z",
        "duration_seconds": 300.0, "status": "completed",
        "keystrokes": [{"key": "l", "timestamp": "2026-12-10T10:00:01Z"}],
        "commands": [{"command": "uname -a", "output": "Linux", "timestamp": "2026-12-10T10:00:02Z"}],
        "file_transfers": [],
    }
    data.update(extra)
    return data


class TestSessionIngest:
    def _post(self, anon_client, key, sessions):
        return anon_client.post("/api/sensors/sessions", json={"sensor": {"name": "x"}, "sessions": sessions},
                                headers={"X-Sensor-Key": key})

    def test_stores_session_and_links_events(self, client, anon_client, app, central):
        from models import Session

        sid, key = _register(client)
        # The event arrives first, carrying the sensor's session id.
        r = anon_client.post("/api/sensors/ingest", json={"events": [_event(session_id=SESSION_ID)]},
                             headers={"X-Sensor-Key": key})
        assert r.get_json()["accepted"] == 1
        r = self._post(anon_client, key, [_session()])
        assert r.status_code == 200 and r.get_json()["accepted"] == 1
        with app.app_context():
            s = db.session.get(Session, SESSION_ID)
            assert s.sensor_id == sid and s.status == "completed" and s.commands_count == 1
            ev = db.session.get(Event, _event()["id"])
            assert ev.session_id == SESSION_ID
        # Visible through the normal session detail API.
        detail = client.get(f"/api/sessions/{SESSION_ID}").get_json()
        assert detail["commands"][0]["command"] == "uname -a"

    def test_resend_replaces_and_other_sensor_cannot_overwrite(self, client, anon_client, app, central):
        from models import Session

        _, key_a = _register(client, "A")
        _, key_b = _register(client, "B")
        assert self._post(anon_client, key_a, [_session()]).get_json()["accepted"] == 1
        assert self._post(anon_client, key_a, [_session(commands=[])]).get_json()["accepted"] == 1
        r = self._post(anon_client, key_b, [_session()]).get_json()
        assert r["accepted"] == 0 and r["errors"][0]["error"] == "id_conflict"
        with app.app_context():
            assert db.session.get(Session, SESSION_ID).commands_count == 0

    def test_cannot_overwrite_local_session(self, client, anon_client, app, central):
        from models import Session

        _, key = _register(client)
        with app.app_context():
            db.session.add(Session(id=SESSION_ID, source_ip="10.0.0.1", protocol="ssh"))
            db.session.commit()
        r = self._post(anon_client, key, [_session()]).get_json()
        assert r["errors"][0]["error"] == "id_conflict"

    @pytest.mark.parametrize("bad", [
        {"id": "x"}, {"protocol": "bad proto"}, {"source_ip": "nope"},
        {"keystrokes": "not a list"}, {"start_time": "yesterday"},
    ])
    def test_rejects_invalid(self, client, anon_client, central, bad):
        _, key = _register(client)
        r = self._post(anon_client, key, [_session(**bad)]).get_json()
        assert r["accepted"] == 0 and r["rejected"] == 1

    def test_caps_and_limits(self, client, anon_client, app, central):
        from models import Session
        from services import session_recorder as rec

        _, key = _register(client)
        huge = [{"command": "x" * 10_000, "output": "y" * 50_000, "timestamp": "t"}] * 3
        assert self._post(anon_client, key, [_session(commands=huge)]).get_json()["accepted"] == 1
        with app.app_context():
            cmds = json.loads(db.session.get(Session, SESSION_ID).commands)
            assert len(cmds[0]["command"]) == rec.MAX_COMMAND_CHARS
            assert len(cmds[0]["output"]) == rec.MAX_OUTPUT_CHARS
        r = self._post(anon_client, key, [_session(id=f"5e551011-aaaa-bbbb-cccc-{i:012d}") for i in range(11)])
        assert r.status_code == 413

    def test_requires_key_and_central(self, client, anon_client, central, monkeypatch):
        assert anon_client.post("/api/sensors/sessions", json={"sessions": []}).status_code == 401
        monkeypatch.setattr(Config, "SENSOR_MODE", "standalone")
        assert anon_client.post("/api/sensors/sessions", json={"sessions": []}).status_code == 409


def test_session_recorder_notifies_sinks_on_end(app):
    from services import session_recorder as rec

    seen: list[dict] = []
    rec.register_session_sink(seen.append)
    try:
        with app.app_context():
            r = rec.SessionRecorder()
            sid = r.start_session("10.0.0.7", "ssh").id
            r.record_command(sid, "id", output="uid=0(root)")
            r.end_session(sid)
            empty = r.start_session("10.0.0.8", "ssh").id
            r.end_session(empty)  # zero commands: deleted, not sent
    finally:
        rec.unregister_session_sink(seen.append)
    assert [s["id"] for s in seen] == [sid]
    assert seen[0]["commands"][0]["command"] == "id"


def test_sensor_link_sends_sessions(monkeypatch):
    from services import session_recorder as rec

    posted: list[tuple[str, dict]] = []

    class FakeResp:
        status_code = 200

    link = SensorLink("https://central.example:7778", "hsk_test", heartbeat_seconds=3600)
    monkeypatch.setattr(link, "post", lambda path, body: posted.append((path, body)) or FakeResp())
    link.start()
    try:
        rec._notify_session_ended(SimpleNamespace(id="s1", to_dict=lambda: {"id": "s1"}))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not any(p == "/api/sensors/sessions" for p, _ in posted):
            time.sleep(0.05)
    finally:
        link.stop()
    sent = [b for p, b in posted if p == "/api/sensors/sessions"]
    assert sent and sent[0]["sessions"] == [{"id": "s1"}]
    assert link.submit_session not in rec._session_sinks  # unregistered on stop
