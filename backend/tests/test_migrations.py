"""Tests for the ad-hoc schema migrations in backend/app.py.

app.py builds the whole application (and starts listeners) at import time,
so the function is loaded from its source instead of imported.
"""

import ast
import logging
import os

import sqlalchemy

from models import db

_APP_PY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py")


def _load_run_migrations():
    with open(_APP_PY, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    fn = next(n for n in tree.body
              if isinstance(n, ast.FunctionDef) and n.name == "_run_migrations")
    module = ast.Module(body=[fn], type_ignores=[])
    namespace = {"db": db, "logger": logging.getLogger("test-migrations")}
    exec(compile(module, _APP_PY, "exec"), namespace)
    return namespace["_run_migrations"]


def _columns(conn, table):
    return {row[1] for row in conn.execute(sqlalchemy.text(f"PRAGMA table_info({table})"))}


def _indexes(conn, table):
    return {row[1] for row in conn.execute(sqlalchemy.text(f"PRAGMA index_list({table})"))}


def test_migrates_legacy_schema(app):
    run_migrations = _load_run_migrations()
    with app.app_context():
        db.drop_all()
        with db.engine.connect() as conn:
            # Legacy shapes: no threat_intel/last_activity, no throttled, no indexes.
            conn.execute(sqlalchemy.text(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, source_ip VARCHAR(45), "
                "protocol VARCHAR(32), start_time DATETIME, status VARCHAR(16))"
            ))
            conn.execute(sqlalchemy.text(
                "CREATE TABLE events (id TEXT PRIMARY KEY, session_id TEXT, timestamp DATETIME)"
            ))
            conn.execute(sqlalchemy.text(
                "CREATE TABLE ip_geo_cache (ip VARCHAR(45) PRIMARY KEY, looked_up_at DATETIME)"
            ))
            conn.commit()

        run_migrations()
        run_migrations()  # idempotent

        with db.engine.connect() as conn:
            assert {"threat_intel", "last_activity"} <= _columns(conn, "sessions")
            assert "throttled" in _columns(conn, "events")
            assert "ix_events_session_id" in _indexes(conn, "events")
            assert "ix_sessions_start_time" in _indexes(conn, "sessions")
            assert "ix_ip_geo_cache_looked_up_at" in _indexes(conn, "ip_geo_cache")

        with db.engine.connect() as conn:
            for table in ("sessions", "events", "ip_geo_cache"):
                conn.execute(sqlalchemy.text(f"DROP TABLE {table}"))
            conn.commit()
        db.create_all()


def test_fresh_schema_has_indexes(app):
    with app.app_context():
        with db.engine.connect() as conn:
            assert "ix_events_session_id" in _indexes(conn, "events")
            assert "ix_sessions_start_time" in _indexes(conn, "sessions")
