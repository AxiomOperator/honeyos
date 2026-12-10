"""
Port-scan detection across every honeypot and tripwire port.

One source touching ``PORTSCAN_THRESHOLD`` distinct ports within
``PORTSCAN_WINDOW_SECONDS`` is reported once per window as a ``port_scan``
event (severity high) listing the ports.  Each listener reports what it sees
(``observe``); TCP listeners do so in ``_common.admit``, the HTTP server in
``process_request`` and the UDP tripwires per datagram.

Ports are reported as attackers see them: ``HoneypotManager`` registers each
listener's internal port with the external one it is published on.

Memory is bounded: at most ``MAX_SOURCES`` sources are tracked (LRU), each
with at most ``MAX_PORTS_PER_SOURCE`` recent hits.  Events are recorded on a
background thread so an accept loop is never held up by the database.

Event shape::

    {"event_type": "port_scan", "protocol": "scan", "severity": "high",
     "source_ip": ip,
     "details": {"ports": [int, ...],          # distinct external ports, sorted
                 "port_count": int,
                 "window_seconds": int,
                 "protocols": [str, ...],      # listeners touched
                 "first_seen": iso8601, "last_seen": iso8601}}
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

MAX_SOURCES = 4096
MAX_PORTS_PER_SOURCE = 256


def _config(name: str, default: int) -> int:
    try:
        from config import Config
        return int(getattr(Config, name, default))
    except Exception:  # pragma: no cover
        return default


class ScanDetector:
    """Thread-safe sliding-window counter of distinct ports per source."""

    def __init__(self, threshold: int | None = None, window: float | None = None,
                 clock=time.monotonic) -> None:
        self.threshold = threshold if threshold is not None else _config("PORTSCAN_THRESHOLD", 3)
        self.window = window if window is not None else _config("PORTSCAN_WINDOW_SECONDS", 60)
        self._clock = clock
        self._lock = threading.Lock()
        # ip -> deque[(t, external_port, protocol)]
        self._hits: OrderedDict[str, deque] = OrderedDict()
        # ip -> time of the last report (one report per window)
        self._reported: dict[str, float] = {}
        # internal port -> (external port, protocol)
        self._ports: dict[int, tuple[int, str]] = {}
        self.app = None
        self.event_processor = None
        # Synchronous emit for tests (no background thread).
        self.synchronous = False

    # -- wiring ---------------------------------------------------------
    def configure(self, app=None, event_processor=None) -> None:
        self.app = app
        self.event_processor = event_processor

    def register_port(self, internal: int, external: int, protocol: str) -> None:
        """Record that *internal* is published to attackers as *external*."""
        with self._lock:
            self._ports[int(internal)] = (int(external), protocol)

    def external(self, internal: int) -> tuple[int, str | None]:
        with self._lock:
            ext = self._ports.get(int(internal))
        return ext if ext else (int(internal), None)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._reported.clear()

    # -- detection ------------------------------------------------------
    def observe(self, ip: str, internal_port: int, protocol: str | None = None) -> dict | None:
        """Record that *ip* touched *internal_port*.

        Returns the ``port_scan`` event if this hit crossed the threshold
        (and emits it), else None.  Never raises.
        """
        try:
            if not ip or self.threshold <= 0:
                return None
            port, proto = self.external(internal_port)
            proto = protocol or proto or "tcp"
            now = self._clock()
            with self._lock:
                hits = self._hits.get(ip)
                if hits is None:
                    hits = deque(maxlen=MAX_PORTS_PER_SOURCE)
                    self._hits[ip] = hits
                    if len(self._hits) > MAX_SOURCES:
                        old_ip, _ = self._hits.popitem(last=False)
                        self._reported.pop(old_ip, None)
                else:
                    self._hits.move_to_end(ip)
                hits.append((now, port, proto))
                while hits and hits[0][0] < now - self.window:
                    hits.popleft()
                ports = sorted({p for _, p, _ in hits})
                if len(ports) < self.threshold:
                    return None
                last = self._reported.get(ip)
                if last is not None and now - last < self.window:
                    return None
                self._reported[ip] = now
                first_t = hits[0][0]
                protocols = sorted({pr for _, _, pr in hits})
            wall_now = datetime.now(timezone.utc)
            event = {
                "event_type": "port_scan",
                "protocol": "scan",
                "source_ip": ip,
                "severity": "high",
                "details": {
                    "ports": ports,
                    "port_count": len(ports),
                    "window_seconds": int(self.window),
                    "protocols": protocols,
                    "first_seen": (wall_now - timedelta(seconds=now - first_t)).isoformat(),
                    "last_seen": wall_now.isoformat(),
                },
            }
            self._emit(event)
            return event
        except Exception:  # never break a listener
            logger.exception("scan detector failed for %s", ip)
            return None

    def _emit(self, event: dict) -> None:
        processor = self.event_processor
        if processor is None:
            return

        def _run() -> None:
            from services.protocols._common import safe_process_event
            if self.app is not None:
                with self.app.app_context():
                    try:
                        safe_process_event(processor, event)
                    finally:
                        try:
                            from models import db
                            db.session.remove()
                        except Exception:  # pragma: no cover
                            pass
            else:
                safe_process_event(processor, event)

        if self.synchronous:
            _run()
        else:
            threading.Thread(target=_run, name="port-scan-event", daemon=True).start()


# Process-wide detector shared by every listener.
detector = ScanDetector()


def observe(ip: str, internal_port: int, protocol: str | None = None) -> dict | None:
    """Report a touch to the shared detector."""
    return detector.observe(ip, internal_port, protocol)
