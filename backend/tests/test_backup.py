"""Tests for services.backup and the /api/system endpoints."""

import gzip
import os
import sqlite3
import time

import pytest

from models import SystemConfig, db
from services import backup


@pytest.fixture()
def backup_dir(app, tmp_path):
    directory = tmp_path / "backups"
    app.config["BACKUP_DIR"] = str(directory)
    return directory


def _restore(path) -> sqlite3.Connection:
    """Decompress a backup into memory-backed sqlite for inspection."""
    raw = gzip.decompress(path.read_bytes())
    out = path.parent.parent / (path.name + ".restored")
    out.write_bytes(raw)
    return sqlite3.connect(out)


class TestService:
    def test_backup_is_a_consistent_gzipped_database(self, app, backup_dir):
        with app.app_context():
            db.session.add(SystemConfig(key="marker", value="kept", description="", config_type="string"))
            db.session.commit()
            info = backup.create_backup("manual")
        path = backup_dir / info["name"]
        assert info["name"].startswith("honeyos-manual-") and info["name"].endswith(".db.gz")
        assert info["kind"] == "manual" and info["size_bytes"] == path.stat().st_size
        con = _restore(path)
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert con.execute("SELECT value FROM system_config WHERE key='marker'").fetchone() == ("kept",)
        con.close()
        # No temporary files left behind.
        assert [p.name for p in backup_dir.iterdir()] == [info["name"]]

    def test_list_newest_first_and_kinds(self, app, backup_dir):
        backup_dir.mkdir()
        for i, name in enumerate(("honeyos-auto-20260101-000000.db.gz",
                                  "honeyos-manual-20260102-000000.db.gz",
                                  "honeyos-pre-update-20260103-000000.db.gz",
                                  "honeyos-20260104_000000.db")):
            p = backup_dir / name
            p.write_bytes(b"x")
            os.utime(p, (1_700_000_000 + i, 1_700_000_000 + i))
        (backup_dir / "notes.txt").write_text("ignored")
        with app.app_context():
            items = backup.list_backups()
        assert [b["name"] for b in items][0] == "honeyos-20260104_000000.db"
        assert {b["kind"] for b in items} == {"auto", "manual", "pre-update"}
        assert "notes.txt" not in [b["name"] for b in items]

    def test_prune_keeps_newest_auto_only(self, app, backup_dir):
        backup_dir.mkdir()
        for i in range(5):
            p = backup_dir / f"honeyos-auto-2026010{i}-000000.db.gz"
            p.write_bytes(b"x")
            os.utime(p, (1_700_000_000 + i, 1_700_000_000 + i))
        (backup_dir / "honeyos-manual-20250101-000000.db.gz").write_bytes(b"x")
        with app.app_context():
            assert backup.prune(2) == 3
            names = sorted(b["name"] for b in backup.list_backups())
        assert names == ["honeyos-auto-20260103-000000.db.gz", "honeyos-auto-20260104-000000.db.gz",
                         "honeyos-manual-20250101-000000.db.gz"]

    def test_scheduled_backup_only_when_due(self, app, backup_dir):
        app.config["BACKUP_INTERVAL_HOURS"] = 24
        first = backup.run_due_backup(app)
        assert first is not None and first["kind"] == "auto"
        assert backup.run_due_backup(app) is None
        app.config["BACKUP_INTERVAL_HOURS"] = 0
        assert backup.run_due_backup(app) is None

    def test_auto_backups_are_pruned_to_keep(self, app, backup_dir):
        app.config["BACKUP_KEEP"] = 2
        with app.app_context():
            for _ in range(3):
                backup.create_backup("auto")
                time.sleep(1.05)  # names are per-second
            autos = [b for b in backup.list_backups() if b["kind"] == "auto"]
        assert len(autos) == 2

    def test_scheduler_disabled(self, app):
        app.config["BACKUP_INTERVAL_HOURS"] = 0
        assert backup.start_backup_scheduler(app) is None

    def test_unsafe_names_refused(self, app, backup_dir):
        with app.app_context():
            for name in ("../honeyos.db", "a/b.db", ".hidden.db", "x.txt", ""):
                assert backup.backup_path(name) is None

    def test_default_dir_next_to_file_database(self, app, tmp_path):
        app.config["BACKUP_DIR"] = ""
        app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{tmp_path.as_posix()}/data/honeyos.db"
        assert backup.backup_dir(app) == os.path.join(str(tmp_path / "data"), "backups")


class TestApi:
    def test_create_list_download(self, client, backup_dir):
        created = client.post("/api/system/backups")
        assert created.status_code == 201
        name = created.get_json()["name"]
        listing = client.get("/api/system/backups").get_json()
        assert [b["name"] for b in listing["backups"]] == [name]
        assert listing["keep"] >= 1
        download = client.get(f"/api/system/backups/{name}/download")
        assert download.status_code == 200
        assert download.headers["Content-Type"] == "application/gzip"
        assert gzip.decompress(download.data)[:16] == b"SQLite format 3\x00"

    def test_download_unknown_or_unsafe(self, client, backup_dir):
        assert client.get("/api/system/backups/nope.db.gz/download").status_code == 404
        assert client.get("/api/system/backups/..%2Fhoneyos.db/download").status_code == 404

    def test_read_only_refuses_backups(self, client, app, backup_dir):
        app.config["READ_ONLY"] = True
        assert client.get("/api/system/backups").status_code == 403
        assert client.post("/api/system/backups").status_code == 403
        assert client.get("/api/system/backups/x.db.gz/download").status_code == 403

    def test_requires_login(self, app, client):
        assert app.test_client().get("/api/system/backups").status_code == 401
        assert app.test_client().get("/api/system/info").status_code == 401

    def test_info(self, client, backup_dir):
        client.post("/api/system/backups")
        info = client.get("/api/system/info").get_json()
        repo_version = open(os.path.join(os.path.dirname(__file__), "..", "..", "VERSION")).read().strip()
        assert info["version"] == repo_version
        assert info["uptime_seconds"] >= 0 and info["started_at"]
        assert info["backup_count"] == 1 and info["last_backup_at"]
        assert "persona" in info and "db_size_bytes" in info

    def test_personas_is_a_list(self, client):
        assert isinstance(client.get("/api/system/personas").get_json()["personas"], list)
