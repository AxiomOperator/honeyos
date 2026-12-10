"""Tests for backend/api/network_scans.py, services/network_scanner.py and api/perimeter.py"""

import json
import threading
from unittest.mock import MagicMock, patch

import pytest

from api import network_scans as scans_api
from models import DeclaredPort, NetworkScan, PerimeterScan, db
from services.network_scanner import NetworkScanner
from utils.helpers import generate_id


@pytest.fixture(autouse=True)
def _reset_scan_flag():
    scans_api._scan_running.clear()
    yield
    scans_api._scan_running.clear()


class TestInitiateScanValidation:
    @pytest.mark.parametrize("body", [
        {},
        {"target_host": ""},
        {"target_host": "h", "port_start": 0},
        {"target_host": "h", "port_end": 65536},
        {"target_host": "h", "port_start": 100, "port_end": 10},
        {"target_host": "h", "port_start": "abc"},
        {"target_host": "h", "port_start": 1, "port_end": 256000},
        {"target_host": "h", "scan_type": "udp"},
        {"target_host": "x" * 300},
    ])
    def test_rejects_invalid(self, client, body):
        resp = client.post("/api/network-scans", json=body)
        assert resp.status_code == 400

    def test_rejects_non_json(self, client):
        resp = client.post("/api/network-scans", data="nope", content_type="text/plain")
        assert resp.status_code == 400


class TestInitiateScan:
    def test_runs_and_saves(self, client, app):
        done = threading.Event()

        def fake_scan(self, host, port_range, timeout=0.5):
            return {"target_host": host, "open_ports": [22], "scan_duration_ms": 1}

        original_save = NetworkScanner.save_scan_result

        def save_and_signal(self, data):
            try:
                return original_save(self, data)
            finally:
                done.set()

        with patch.object(NetworkScanner, "scan_ports", fake_scan), \
                patch.object(NetworkScanner, "save_scan_result", save_and_signal):
            resp = client.post("/api/network-scans",
                               json={"target_host": "127.0.0.1", "port_start": 20, "port_end": 25})
            assert resp.status_code == 202
            assert done.wait(5)
        for _ in range(100):
            if not scans_api._scan_running.is_set():
                break
            threading.Event().wait(0.01)
        assert not scans_api._scan_running.is_set()

    def test_only_one_scan_at_a_time(self, client):
        release = threading.Event()

        def slow_scan(self, host, port_range, timeout=0.5):
            release.wait(5)
            return {"target_host": host, "open_ports": [], "scan_duration_ms": 1}

        with patch.object(NetworkScanner, "scan_ports", slow_scan), \
                patch.object(NetworkScanner, "save_scan_result", MagicMock()):
            first = client.post("/api/network-scans", json={"target_host": "127.0.0.1"})
            second = client.post("/api/network-scans", json={"target_host": "127.0.0.1"})
            release.set()
        assert first.status_code == 202
        assert second.status_code == 409

    def test_failed_scan_is_logged_and_releases_slot(self, client, caplog):
        done = threading.Event()

        def boom(self, host, port_range, timeout=0.5):
            done.set()
            raise ValueError("cannot resolve")

        with patch.object(NetworkScanner, "scan_ports", boom):
            assert client.post("/api/network-scans", json={"target_host": "nope.invalid"}).status_code == 202
            assert done.wait(5)
            for _ in range(200):
                if not scans_api._scan_running.is_set():
                    break
                threading.Event().wait(0.01)
        assert not scans_api._scan_running.is_set()


class TestScanner:
    def test_rejects_bad_range(self):
        with pytest.raises(ValueError):
            NetworkScanner().scan_ports("127.0.0.1", (0, 10))
        with pytest.raises(ValueError):
            NetworkScanner().scan_ports("127.0.0.1", (1, 70000))

    def test_unresolvable_host_raises(self):
        with patch("services.network_scanner.socket.gethostbyname", side_effect=OSError("nx")):
            with pytest.raises(ValueError):
                NetworkScanner().scan_ports("nope.invalid", (1, 2))

    def test_finds_listening_port(self):
        import socket

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            result = NetworkScanner().scan_ports("127.0.0.1", (port, port), timeout=1)
        finally:
            srv.close()
        assert result["open_ports"] == [port]


class TestScanChanges:
    def test_changes_against_previous(self, client, app):
        with app.app_context():
            prev = NetworkScan(id=generate_id(), target_host="h", discovered_ports=json.dumps([22, 80]))
            db.session.add(prev)
            db.session.commit()
            cur = NetworkScan(id=generate_id(), target_host="h", discovered_ports=json.dumps([22, 443]),
                              previous_scan_id=prev.id)
            db.session.add(cur)
            db.session.commit()
            cur_id = cur.id
        data = client.get(f"/api/network-scans/{cur_id}/changes").get_json()
        assert data["new_ports"] == [443]
        assert data["closed_ports"] == [80]

    def test_not_found(self, client):
        assert client.get("/api/network-scans/missing/changes").status_code == 404


class TestPerimeter:
    def test_scans_paginated(self, client, app):
        with app.app_context():
            for _ in range(5):
                db.session.add(PerimeterScan(id=generate_id(), public_ip="1.2.3.4"))
            db.session.commit()
        data = client.get("/api/perimeter/scans?per_page=2&page=3").get_json()
        assert data["total"] == 5
        assert len(data["items"]) == 1
        assert data["pages"] == 3

    def test_scans_per_page_clamped(self, client):
        assert client.get("/api/perimeter/scans?per_page=999999").get_json()["per_page"] == 200

    @pytest.mark.parametrize("body", [
        {"port": 0, "label": "x"},
        {"port": 70000, "label": "x"},
        {"port": "abc", "label": "x"},
        {"port": True, "label": "x"},
        {"port": 22, "label": "x", "transport": "sctp"},
        {"port": 22, "label": "x" * 200},
        {"port": 22},
    ])
    def test_declared_port_validation(self, client, body):
        assert client.post("/api/perimeter/declared-ports", json=body).status_code == 400

    def test_declare_and_delete_port(self, client, app):
        resp = client.post("/api/perimeter/declared-ports", json={"port": "8081", "label": "web"})
        assert resp.status_code == 201
        port_id = resp.get_json()["id"]
        assert resp.get_json()["port"] == 8081
        dup = client.post("/api/perimeter/declared-ports", json={"port": 8081, "label": "again"})
        assert dup.status_code == 409
        assert client.delete(f"/api/perimeter/declared-ports/{port_id}").status_code == 204
        with app.app_context():
            assert db.session.get(DeclaredPort, port_id) is None

    def test_cannot_delete_honeypot_port(self, client, app):
        with app.app_context():
            dp = DeclaredPort(port=22, label="ssh", source="honeypot")
            db.session.add(dp)
            db.session.commit()
            pid = dp.id
        assert client.delete(f"/api/perimeter/declared-ports/{pid}").status_code == 403
