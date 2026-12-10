"""Tests for backend/purge_db.py (the standalone sqlite3 cleanup script)."""

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

import purge_db
from models import Event, Session, db
from tests.file_db import file_backed_app
from utils.helpers import generate_id


def _digest(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture()
def db_file(tmp_path):
    """A real database file with old and recent events and sessions."""
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=30)
    with file_backed_app(tmp_path) as app:
        with app.app_context():
            for ts, proto in ((old, "ssh"), (old, "ftp"), (now, "ssh")):
                db.session.add(Event(
                    id=generate_id(), event_type="authentication", protocol=proto,
                    source_ip="1.2.3.4", destination_port=22, severity="low", timestamp=ts,
                    details=json.dumps({"username": "root", "password": "x"}),
                ))
            db.session.add(Session(id=generate_id(), source_ip="1.2.3.4", protocol="ssh",
                                   start_time=old, status="completed", commands_count=1))
            db.session.add(Session(id=generate_id(), source_ip="1.2.3.4", protocol="ssh",
                                   start_time=old, last_activity=old, status="active",
                                   commands_count=0))
            db.session.add(Session(id=generate_id(), source_ip="1.2.3.4", protocol="ssh",
                                   start_time=old, last_activity=now, status="active",
                                   commands_count=2))
            db.session.commit()
            db.session.execute(db.text("PRAGMA wal_checkpoint(TRUNCATE)"))
            db.session.execute(db.text("PRAGMA journal_mode=DELETE"))
            db.session.commit()
    return tmp_path / "concurrency.db"


def _count(path, sql):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchone()[0]
    finally:
        conn.close()


def test_dry_run_changes_nothing(db_file, capsys):
    before = _digest(db_file)
    purge_db.main([str(db_file), "--dry-run"])
    assert _digest(db_file) == before
    out = capsys.readouterr().out
    assert "Aggregate daily stats for 1 day(s)" in out
    assert _count(db_file, "SELECT COUNT(*) FROM daily_stats") == 0


def test_dry_run_on_wal_database_in_use(db_file, capsys):
    """Production databases are in WAL mode and open by the app."""
    app_conn = sqlite3.connect(db_file)
    app_conn.execute("PRAGMA journal_mode=WAL")
    app_conn.execute("SELECT COUNT(*) FROM events").fetchone()
    try:
        before = _count(db_file, "SELECT COUNT(*) FROM events")
        purge_db.main([str(db_file), "--dry-run"])
        assert "would:" in capsys.readouterr().out
        assert _count(db_file, "SELECT COUNT(*) FROM events") == before
        assert _count(db_file, "SELECT COUNT(*) FROM daily_stats") == 0
    finally:
        app_conn.close()


def test_purge_aggregates_only_purged_days_and_deletes(db_file):
    purge_db.main([str(db_file)])

    today = datetime.now(timezone.utc).date().isoformat()
    assert _count(db_file, "SELECT COUNT(*) FROM events") == 1
    # Old days aggregated (one row per protocol); today left to the app.
    assert _count(db_file, "SELECT COUNT(*) FROM daily_stats") == 2
    assert _count(db_file, f"SELECT COUNT(*) FROM daily_stats WHERE date = '{today}'") == 0
    # Old completed session and empty stale active session removed; the
    # active session with recent activity is kept and still active.
    assert _count(db_file, "SELECT COUNT(*) FROM sessions") == 1
    assert _count(db_file, "SELECT COUNT(*) FROM sessions WHERE status = 'active'") == 1


def test_batched_delete_chunks(tmp_path, monkeypatch):
    monkeypatch.setattr(purge_db, "DELETE_BATCH_SIZE", 4)
    monkeypatch.setattr(purge_db, "DELETE_CHUNK_SIZE", 3)
    conn = sqlite3.connect(tmp_path / "t.db")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER)")
    conn.executemany("INSERT INTO t (v) VALUES (?)", [(i % 2,) for i in range(11)])
    conn.commit()
    assert purge_db.batched_delete(conn, "t", "v = ?", (1,)) == 5
    assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 6
    conn.close()
