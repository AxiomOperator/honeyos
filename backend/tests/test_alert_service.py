"""Tests for backend/services/alert_service.py"""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from models import Alert, Event, db
from services.alert_service import AlertService
from utils.helpers import generate_id


def _make_event(**kwargs) -> Event:
    defaults = {
        "id": generate_id(),
        "event_type": "connection",
        "protocol": "ssh",
        "source_ip": "10.0.0.1",
        "source_port": 12345,
        "destination_port": 2222,
        "timestamp": datetime.now(timezone.utc),
        "severity": "high",
    }
    defaults.update(kwargs)
    return Event(**defaults)


class TestMatches:
    def test_empty_conditions_always_matches(self):
        service = AlertService()
        event = _make_event()
        assert service._matches({}, event) is True

    def test_event_type_match(self):
        service = AlertService()
        event = _make_event(event_type="authentication")
        assert service._matches({"event_type": "authentication"}, event) is True
        assert service._matches({"event_type": "connection"}, event) is False

    def test_protocol_case_insensitive(self):
        service = AlertService()
        event = _make_event(protocol="SSH")
        assert service._matches({"protocol": "ssh"}, event) is True
        assert service._matches({"protocol": "SSH"}, event) is True

    def test_severity_list(self):
        service = AlertService()
        event = _make_event(severity="high")
        assert service._matches({"severity": ["high", "critical"]}, event) is True
        assert service._matches({"severity": ["low"]}, event) is False

    def test_severity_string(self):
        service = AlertService()
        event = _make_event(severity="medium")
        assert service._matches({"severity": "medium"}, event) is True
        assert service._matches({"severity": "high"}, event) is False

    def test_source_ip_match(self):
        service = AlertService()
        event = _make_event(source_ip="192.168.1.1")
        assert service._matches({"source_ip": "192.168.1.1"}, event) is True
        assert service._matches({"source_ip": "10.0.0.1"}, event) is False

    def test_multiple_conditions_all_must_match(self):
        service = AlertService()
        event = _make_event(
            event_type="authentication",
            protocol="ssh",
            severity="high",
        )
        conditions = {
            "event_type": "authentication",
            "protocol": "ssh",
            "severity": ["high", "critical"],
        }
        assert service._matches(conditions, event) is True

    def test_multiple_conditions_partial_fails(self):
        service = AlertService()
        event = _make_event(event_type="connection", protocol="ssh")
        conditions = {"event_type": "authentication", "protocol": "ssh"}
        assert service._matches(conditions, event) is False


def _make_alert(**kwargs) -> Alert:
    fields = dict(
        id=generate_id(),
        name="All Events",
        enabled=True,
        alert_type="webhook",
        config=json.dumps({"url": "http://example.com/hook"}),
        conditions=json.dumps({}),
        send_count=0,
    )
    fields.update(kwargs)
    alert = Alert(**fields)
    db.session.add(alert)
    db.session.commit()
    return alert


class TestCooldown:
    def test_no_last_sent_allows(self, app):
        with app.app_context():
            alert = _make_alert(last_sent=None)
            assert AlertService()._claim_cooldown(alert) is True

    def test_within_cooldown_blocks(self, app):
        with app.app_context():
            alert = _make_alert(last_sent=datetime.now(timezone.utc) - timedelta(seconds=60))
            service = AlertService()
            service.cooldown_seconds = 300
            assert service._claim_cooldown(alert) is False

    def test_past_cooldown_allows(self, app):
        with app.app_context():
            alert = _make_alert(last_sent=datetime.now(timezone.utc) - timedelta(seconds=600))
            service = AlertService()
            service.cooldown_seconds = 300
            assert service._claim_cooldown(alert) is True

    def test_second_claim_in_window_fails(self, app):
        with app.app_context():
            alert = _make_alert()
            service = AlertService()
            assert service._claim_cooldown(alert) is True
            assert service._claim_cooldown(alert) is False

    def test_only_one_of_many_events_sends(self, app):
        with app.app_context():
            _make_alert()
            service = AlertService(async_send=False)
            service.send_alert = MagicMock(return_value=True)
            for _ in range(5):
                service.check_conditions(_make_event())
            service.send_alert.assert_called_once()


class TestConfigAccess:
    def test_reads_mapping_config(self):
        service = AlertService(config={"SMTP_HOST": "mail.example", "ALERT_COOLDOWN_SECONDS": 42})
        assert service._cfg("SMTP_HOST") == "mail.example"
        assert service.cooldown_seconds == 42

    def test_reads_attribute_config(self):
        class Cfg:
            SMTP_HOST = "attr.example"
            ALERT_COOLDOWN_SECONDS = 7

        service = AlertService(config=Cfg)
        assert service._cfg("SMTP_HOST") == "attr.example"
        assert service.cooldown_seconds == 7

    def test_slack_uses_mapping_webhook_url(self):
        service = AlertService(config={"SLACK_WEBHOOK_URL": "https://hooks.example/x"})
        with patch("services.alert_service.requests.post") as post:
            post.return_value.raise_for_status.return_value = None
            assert service.send_slack({}, {"subject": "s", "body": "b"}) is True
            assert post.call_args[0][0] == "https://hooks.example/x"


class TestSmtp:
    def test_connection_closed_when_login_fails(self):
        service = AlertService(config={"SMTP_HOST": "mail.example"})
        with patch("services.alert_service.smtplib.SMTP") as smtp_cls:
            server = smtp_cls.return_value.__enter__.return_value
            server.login.side_effect = RuntimeError("bad password")
            ok = service.send_email(
                {"to_addresses": ["a@example.com"], "smtp_username": "u"}, "s", "b")
            assert ok is False
            smtp_cls.return_value.__exit__.assert_called_once()


class TestAsyncSend:
    def test_check_conditions_does_not_send_on_caller_thread(self, app):
        import threading

        with app.app_context():
            _make_alert()
            service = AlertService()  # async by default
            caller = threading.current_thread()
            seen_threads = []

            def fake_send(alert, event):
                seen_threads.append(threading.current_thread())
                return True

            service.send_alert = fake_send
            service.check_conditions(_make_event())
            assert service.wait_for_pending(timeout=5)
            assert len(seen_threads) == 1
            assert seen_threads[0] is not caller


class TestBuildPayload:
    def test_payload_structure(self):
        alert = MagicMock()
        alert.id = "alert-1"
        alert.name = "SSH Alert"

        event = _make_event(
            event_type="authentication",
            protocol="ssh",
            source_ip="10.0.0.5",
            severity="high",
        )

        payload = AlertService._build_payload(alert, event)
        assert "subject" in payload
        assert "body" in payload
        assert "SSH Alert" in payload["subject"]
        assert "10.0.0.5" in payload["subject"]
        assert payload["alert_name"] == "SSH Alert"
        assert payload["event_type"] == "authentication"
        assert payload["source_ip"] == "10.0.0.5"
        assert payload["protocol"] == "ssh"


class TestCheckConditions:
    def test_matching_alert_triggers_send(self, app):
        with app.app_context():
            alert = Alert(
                id=generate_id(),
                name="All Events",
                enabled=True,
                alert_type="webhook",
                config=json.dumps({"url": "http://example.com/hook"}),
                conditions=json.dumps({}),
                send_count=0,
            )
            db.session.add(alert)
            db.session.commit()

            service = AlertService(async_send=False)
            service.send_alert = MagicMock(return_value=True)
            event = _make_event()
            service.check_conditions(event)
            service.send_alert.assert_called_once()

    def test_disabled_alert_skipped(self, app):
        with app.app_context():
            alert = Alert(
                id=generate_id(),
                name="Disabled",
                enabled=False,
                alert_type="webhook",
                config=json.dumps({}),
                conditions=json.dumps({}),
                send_count=0,
            )
            db.session.add(alert)
            db.session.commit()

            service = AlertService(async_send=False)
            service.send_alert = MagicMock()
            event = _make_event()
            service.check_conditions(event)
            service.send_alert.assert_not_called()

    def test_non_matching_conditions_skipped(self, app):
        with app.app_context():
            alert = Alert(
                id=generate_id(),
                name="SSH Only",
                enabled=True,
                alert_type="webhook",
                config=json.dumps({}),
                conditions=json.dumps({"protocol": "ftp"}),
                send_count=0,
            )
            db.session.add(alert)
            db.session.commit()

            service = AlertService(async_send=False)
            service.send_alert = MagicMock()
            event = _make_event(protocol="ssh")
            service.check_conditions(event)
            service.send_alert.assert_not_called()
