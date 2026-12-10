"""Lifecycle tests for HoneypotManager: start races, bind failures,
status reflecting thread liveness, joining on stop, and the global-cap
event hook."""

import socket
import threading
import time

import pytest

from services import honeypot_manager as hm
from services.connection_throttle import ConnectionThrottler
from services.honeypot_manager import HoneypotManager
from tests._listener import RecordingProcessor, free_port, wait_for


class FakeListener:
    """Listener stand-in whose behaviour each test controls."""

    bind_delay = 0.0
    fail_bind = False
    crash_after_bind = False
    instances: list = []

    def __init__(self, port, config, event_processor, session_recorder, app,
                 connection_throttler):
        self.port = port
        self.bound = threading.Event()
        self._stop = threading.Event()
        FakeListener.instances.append(self)

    def run(self):
        time.sleep(self.bind_delay)
        if self.fail_bind:
            return
        self.bound.set()
        if self.crash_after_bind:
            return
        self._stop.wait()

    def stop(self):
        self._stop.set()


@pytest.fixture()
def fake(monkeypatch):
    for attr in ("bind_delay", "fail_bind", "crash_after_bind"):
        monkeypatch.setattr(FakeListener, attr, getattr(FakeListener, attr))
    FakeListener.instances = []
    monkeypatch.setattr(HoneypotManager, "_resolve_class",
                        staticmethod(lambda protocol: FakeListener))
    return FakeListener


def _cfg(hp_id="hp1", protocol="ssh", port=2222):
    return {"id": hp_id, "protocol": protocol, "port": port}


def test_protocol_map_removed():
    assert not hasattr(HoneypotManager, "PROTOCOL_MAP")


def test_start_status_stop(fake):
    mgr = HoneypotManager()
    assert mgr.start_honeypot(_cfg())
    assert mgr.get_status("hp1")["running"] is True
    thread = mgr._running["hp1"]["thread"]
    assert mgr.stop_honeypot("hp1")
    assert not thread.is_alive()  # joined
    assert mgr.get_status("hp1")["running"] is False
    assert mgr.stop_honeypot("hp1") is False


def test_restart_after_stop(fake):
    mgr = HoneypotManager()
    assert mgr.start_honeypot(_cfg())
    assert mgr.stop_honeypot("hp1")
    assert mgr.start_honeypot(_cfg())


def test_concurrent_starts_launch_one_listener(fake):
    fake.bind_delay = 0.2
    mgr = HoneypotManager()
    results = []
    barrier = threading.Barrier(8)

    def go():
        barrier.wait()
        results.append(mgr.start_honeypot(_cfg()))

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1
    assert len(fake.instances) == 1
    mgr.stop_honeypot("hp1")


def test_bind_failure_reports_not_running(fake):
    fake.fail_bind = True
    mgr = HoneypotManager()
    assert mgr.start_honeypot(_cfg()) is False
    status = mgr.get_status("hp1")
    assert status["running"] is False
    assert "bind" in status["error"]
    fake.fail_bind = False
    assert mgr.start_honeypot(_cfg())  # can retry
    mgr.stop_honeypot("hp1")


def test_crashed_listener_reports_not_running(fake):
    fake.crash_after_bind = True
    mgr = HoneypotManager()
    mgr.start_honeypot(_cfg())
    assert wait_for(lambda: not mgr.get_status("hp1")["thread_alive"])
    status = mgr.get_status("hp1")
    assert status["running"] is False
    assert status["error"]


def test_unknown_protocol():
    mgr = HoneypotManager()
    assert mgr.start_honeypot(_cfg(protocol="gopher")) is False
    assert mgr.get_status("hp1")["running"] is False


def test_real_port_conflict_is_detected():
    """A real listener on a port that is already taken fails to start."""
    port = free_port()
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    blocker.bind(("0.0.0.0", port))
    blocker.listen(1)
    try:
        mgr = HoneypotManager()
        assert mgr.start_honeypot(_cfg(protocol="telnet", port=port)) is False
        assert mgr.get_status("hp1")["running"] is False
    finally:
        blocker.close()


def test_global_cap_records_event(app, monkeypatch):
    processor = RecordingProcessor()
    throttler = ConnectionThrottler()
    HoneypotManager(app=app, event_processor=processor, connection_throttler=throttler)
    assert throttler.on_global_cap is not None
    throttler._global_cap_hit("10.0.0.9", "ssh")
    assert wait_for(lambda: processor.of_type("global_connection_limit"))
    event = processor.of_type("global_connection_limit")[0]
    assert event["severity"] == "high"
    assert event["source_ip"] == "10.0.0.9"


def test_global_cap_event_failure_is_contained(app):
    throttler = ConnectionThrottler()
    HoneypotManager(app=app, event_processor=RecordingProcessor(fail=True),
                    connection_throttler=throttler)
    throttler._global_cap_hit("10.0.0.9", "ssh")  # must not raise


def test_bind_wait_is_bounded(fake, monkeypatch):
    monkeypatch.setattr(hm, "BIND_WAIT_SECONDS", 0.2)
    fake.bind_delay = 2.0
    mgr = HoneypotManager()
    start = time.monotonic()
    assert mgr.start_honeypot(_cfg()) is False
    assert time.monotonic() - start < 1.5
