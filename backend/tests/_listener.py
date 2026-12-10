"""Helpers for socket-level honeypot tests: run a real listener on a free
loopback port and collect the events it records."""

import contextlib
import socket
import threading
import time


class FakeApp:
    """Stand-in for the Flask app: only ``app_context()`` is used."""

    def app_context(self):
        return contextlib.nullcontext()


class RecordingProcessor:
    """Collects events passed to ``process_event`` (thread-safe)."""

    def __init__(self, fail: bool = False):
        self.events: list[dict] = []
        self.fail = fail
        self._lock = threading.Lock()

    def process_event(self, event):
        if self.fail:
            raise RuntimeError("database is locked")
        with self._lock:
            self.events.append(event)

    def of_type(self, event_type):
        with self._lock:
            return [e for e in self.events if e["event_type"] == event_type]


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(listener, timeout: float = 5.0):
    """Run ``listener.run`` in a daemon thread and wait until it is bound."""
    thread = threading.Thread(target=listener.run, daemon=True)
    thread.start()
    bound = getattr(listener, "bound", None)
    if bound is not None:
        assert bound.wait(timeout), "listener did not bind"
    else:
        time.sleep(0.3)
    return thread


def wait_for(predicate, timeout: float = 5.0, interval: float = 0.02) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def recv_until(sock, marker: bytes, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf
