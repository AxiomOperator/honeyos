"""Tests for backend/services/session_recorder.py"""

import json
from datetime import datetime, timedelta, timezone

from models import Session, db
from services.session_recorder import SessionRecorder
from utils.helpers import generate_id


class TestStartSession:
    def test_creates_session(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            assert session.id is not None
            assert session.source_ip == "10.0.0.1"
            assert session.protocol == "ssh"
            assert session.status == "active"
            assert session.commands_count == 0

    def test_persisted_in_db(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "telnet")
            found = db.session.get(Session, session.id)
            assert found is not None
            assert found.protocol == "telnet"


class TestEndSession:
    def test_marks_completed_with_commands(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            recorder.record_command(session.id, "ls")
            result = recorder.end_session(session.id)
            assert result is not None
            assert result.status == "completed"
            assert result.end_time is not None
            assert result.duration_seconds is not None
            assert result.duration_seconds >= 0

    def test_deletes_session_with_zero_commands(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            sid = session.id
            result = recorder.end_session(sid)
            assert result is None
            assert db.session.get(Session, sid) is None

    def test_unknown_session_returns_none(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            result = recorder.end_session("nonexistent-id")
            assert result is None


class TestRecordCommand:
    def test_appends_command(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            assert recorder.record_command(session.id, "whoami") is True
            assert recorder.record_command(session.id, "ls -la") is True

            db.session.refresh(session)
            assert session.commands_count == 2
            cmds = json.loads(session.commands)
            assert len(cmds) == 2
            assert cmds[0]["command"] == "whoami"
            assert cmds[1]["command"] == "ls -la"

    def test_stores_output(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            recorder.record_command(session.id, "id", output="uid=0(root)")

            db.session.refresh(session)
            cmds = json.loads(session.commands)
            assert cmds[0]["output"] == "uid=0(root)"

    def test_unknown_session_returns_false(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            assert recorder.record_command("bad-id", "ls") is False


class TestRecordKeystroke:
    def test_appends_keystroke(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            assert recorder.record_keystroke(session.id, "a") is True
            assert recorder.record_keystroke(session.id, "b") is True
            assert recorder.flush(session.id) is True

            db.session.refresh(session)
            keystrokes = json.loads(session.keystrokes)
            assert len(keystrokes) == 2
            assert keystrokes[0]["key"] == "a"

    def test_unknown_session_returns_false(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            assert recorder.record_keystroke("bad-id", "x") is False


class TestRecordFileTransfer:
    def test_appends_transfer(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ftp")
            assert recorder.record_file_transfer(
                session.id, "malware.bin", "upload", 1024
            ) is True

            db.session.refresh(session)
            transfers = json.loads(session.file_transfers)
            assert len(transfers) == 1
            assert transfers[0]["filename"] == "malware.bin"
            assert transfers[0]["direction"] == "upload"
            assert transfers[0]["size"] == 1024


class TestGetReplayData:
    def test_returns_none_for_unknown(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            assert recorder.get_replay_data("nonexistent") is None

    def test_returns_replay_structure(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            recorder.record_keystroke(session.id, "l")
            recorder.record_keystroke(session.id, "s")
            recorder.record_command(session.id, "ls", output="Desktop Documents")

            replay = recorder.get_replay_data(session.id)
            assert replay is not None
            assert replay["session_id"] == session.id
            assert replay["source_ip"] == "10.0.0.1"
            assert replay["protocol"] == "ssh"
            assert len(replay["entries"]) == 3
            # Entries should be sorted by timestamp
            types = [e["type"] for e in replay["entries"]]
            assert "keystroke" in types
            assert "command" in types


class TestGetOrStartSession:
    def test_reuses_active_session(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            s1 = recorder.start_session("10.0.0.1", "mysql")
            s2, created = recorder.get_or_start_session("10.0.0.1", "mysql")
            assert s2.id == s1.id
            assert created is False

    def test_creates_new_when_none_exists(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session, created = recorder.get_or_start_session("10.0.0.1", "ssh")
            assert session is not None
            assert created is True

    def test_ends_stale_session(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            old_session = Session(
                id=generate_id(),
                source_ip="10.0.0.1",
                protocol="ssh",
                status="active",
                start_time=datetime.now(timezone.utc) - timedelta(seconds=600),
                commands_count=0,
                commands=json.dumps([]),
                keystrokes=json.dumps([]),
                file_transfers=json.dumps([]),
            )
            db.session.add(old_session)
            db.session.commit()

            new_session, created = recorder.get_or_start_session(
                "10.0.0.1", "ssh", max_idle_seconds=300
            )
            assert created is True
            assert new_session.id != old_session.id


class TestReapStaleSessions:
    def test_reaps_old_active_sessions_with_commands(self, app):
        with app.app_context():
            s = Session(
                id=generate_id(),
                source_ip="10.0.0.1",
                protocol="ssh",
                status="active",
                start_time=datetime.now(timezone.utc) - timedelta(seconds=600),
                commands_count=3,
                commands=json.dumps([{"command": "ls"}]),
                keystrokes=json.dumps([]),
                file_transfers=json.dumps([]),
            )
            db.session.add(s)
            db.session.commit()

            count = SessionRecorder().reap_stale_sessions(max_age_seconds=300)
            assert count == 1
            refreshed = db.session.get(Session, s.id)
            assert refreshed.status == "completed"

    def test_deletes_old_sessions_with_zero_commands(self, app):
        with app.app_context():
            s = Session(
                id=generate_id(),
                source_ip="10.0.0.1",
                protocol="mysql",
                status="active",
                start_time=datetime.now(timezone.utc) - timedelta(seconds=600),
                commands_count=0,
                commands=json.dumps([]),
                keystrokes=json.dumps([]),
                file_transfers=json.dumps([]),
            )
            db.session.add(s)
            db.session.commit()
            sid = s.id

            count = SessionRecorder().reap_stale_sessions(max_age_seconds=300)
            assert count == 1
            assert db.session.get(Session, sid) is None

    def test_does_not_reap_recent_sessions(self, app):
        with app.app_context():
            s = Session(
                id=generate_id(),
                source_ip="10.0.0.1",
                protocol="ssh",
                status="active",
                start_time=datetime.now(timezone.utc) - timedelta(seconds=60),
                commands_count=1,
                commands=json.dumps([{"command": "ls"}]),
                keystrokes=json.dumps([]),
                file_transfers=json.dumps([]),
            )
            db.session.add(s)
            db.session.commit()

            count = SessionRecorder().reap_stale_sessions(max_age_seconds=300)
            assert count == 0
            assert db.session.get(Session, s.id).status == "active"


def _session(**overrides) -> Session:
    now = datetime.now(timezone.utc)
    fields = dict(
        id=generate_id(),
        source_ip="10.0.0.1",
        protocol="ssh",
        status="active",
        start_time=now,
        commands_count=0,
        commands=json.dumps([]),
        keystrokes=json.dumps([]),
        file_transfers=json.dumps([]),
    )
    fields.update(overrides)
    s = Session(**fields)
    db.session.add(s)
    db.session.commit()
    return s


class TestKeystrokeBatching:
    def test_keystrokes_are_buffered_until_batch_size(self, app):
        from services import session_recorder as sr

        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            for ch in "abc":
                recorder.record_keystroke(session.id, ch)
            db.session.refresh(session)
            assert json.loads(session.keystrokes) == []

            for _ in range(sr.KEYSTROKE_FLUSH_COUNT):
                recorder.record_keystroke(session.id, "x")
            db.session.refresh(session)
            assert len(json.loads(session.keystrokes)) == sr.KEYSTROKE_FLUSH_COUNT

    def test_end_session_flushes_pending_keystrokes(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            sid = session.id
            recorder.record_command(sid, "id")
            recorder.record_keystroke(sid, "q")
            recorder.end_session(sid)
            stored = db.session.get(Session, sid)
            assert [k["key"] for k in json.loads(stored.keystrokes)] == ["q"]

    def test_command_flushes_keystrokes_first(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            recorder.record_keystroke(session.id, "l")
            recorder.record_command(session.id, "ls")
            db.session.refresh(session)
            assert len(json.loads(session.keystrokes)) == 1


class TestRecordingCaps:
    def test_keystroke_cap(self, app, monkeypatch):
        from services import session_recorder as sr

        monkeypatch.setattr(sr, "MAX_KEYSTROKES_PER_SESSION", 5)
        monkeypatch.setattr(sr, "KEYSTROKE_FLUSH_COUNT", 2)
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            results = [recorder.record_keystroke(session.id, "k") for _ in range(10)]
            recorder.flush(session.id)
            db.session.refresh(session)
            assert len(json.loads(session.keystrokes)) == 5
            assert results.count(False) == 5

    def test_command_cap_and_truncation(self, app, monkeypatch):
        from services import session_recorder as sr

        monkeypatch.setattr(sr, "MAX_COMMANDS_PER_SESSION", 3)
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            long_cmd = "A" * (sr.MAX_COMMAND_CHARS + 100)
            assert recorder.record_command(session.id, long_cmd, output="B" * (sr.MAX_OUTPUT_CHARS + 5))
            assert recorder.record_command(session.id, "two")
            assert recorder.record_command(session.id, "three")
            assert recorder.record_command(session.id, "four") is False
            db.session.refresh(session)
            cmds = json.loads(session.commands)
            assert session.commands_count == 3
            assert len(cmds[0]["command"]) == sr.MAX_COMMAND_CHARS
            assert len(cmds[0]["output"]) == sr.MAX_OUTPUT_CHARS


class TestLastActivity:
    def test_command_updates_last_activity(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            old = datetime.now(timezone.utc) - timedelta(hours=1)
            s = _session(start_time=old, last_activity=old)
            recorder.record_command(s.id, "ls")
            db.session.refresh(s)
            last = s.last_activity.replace(tzinfo=timezone.utc)
            assert last > old + timedelta(minutes=59)

    def test_long_running_active_session_not_reaped(self, app):
        """Idle is measured from last_activity, not start_time."""
        with app.app_context():
            now = datetime.now(timezone.utc)
            s = _session(
                start_time=now - timedelta(hours=2),
                last_activity=now - timedelta(seconds=30),
                commands_count=1,
            )
            assert SessionRecorder().reap_stale_sessions(max_age_seconds=300) == 0
            assert db.session.get(Session, s.id).status == "active"

    def test_reaped_end_time_is_last_activity(self, app):
        with app.app_context():
            now = datetime.now(timezone.utc)
            start = now - timedelta(hours=2)
            last = now - timedelta(hours=1)
            s = _session(start_time=start, last_activity=last, commands_count=1)
            assert SessionRecorder().reap_stale_sessions(max_age_seconds=300) == 1
            reaped = db.session.get(Session, s.id)
            assert reaped.status == "completed"
            assert abs(reaped.duration_seconds - 3600) < 1
            assert abs((reaped.end_time.replace(tzinfo=timezone.utc) - last).total_seconds()) < 1

    def test_live_session_is_never_reaped(self, app):
        with app.app_context():
            recorder = SessionRecorder()
            session = recorder.start_session("10.0.0.1", "ssh")
            sid = session.id
            old = datetime.now(timezone.utc) - timedelta(hours=1)
            session.start_time = old
            session.last_activity = old
            db.session.commit()

            assert recorder.reap_stale_sessions(max_age_seconds=300) == 0
            assert db.session.get(Session, sid) is not None
            # The handler can keep recording.
            assert recorder.record_command(sid, "whoami") is True

    def test_get_or_start_reuses_session_with_recent_activity(self, app):
        with app.app_context():
            now = datetime.now(timezone.utc)
            s = _session(protocol="mysql", start_time=now - timedelta(hours=1),
                         last_activity=now - timedelta(seconds=10))
            got, created = SessionRecorder().get_or_start_session("10.0.0.1", "mysql")
            assert created is False
            assert got.id == s.id


class TestConcurrentRecording:
    def test_concurrent_commands_are_not_lost(self, tmp_path):
        from tests.file_db import file_backed_app

        with file_backed_app(tmp_path) as app:
            self._run(app)

    @staticmethod
    def _run(app):
        import threading

        recorder = SessionRecorder()
        with app.app_context():
            sid = recorder.start_session("10.0.0.1", "mysql").id

        errors: list[Exception] = []

        def worker(n: int) -> None:
            try:
                with app.app_context():
                    for i in range(10):
                        assert recorder.record_command(sid, f"q{n}-{i}")
                    db.session.remove()
            except Exception as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        with app.app_context():
            stored = db.session.get(Session, sid)
            assert stored.commands_count == 40
            assert len(json.loads(stored.commands)) == 40
