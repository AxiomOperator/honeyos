"""
Sensor side of multi-sensor mode (``SENSOR_MODE=sensor``).

Every event this instance stores is sent to the central instance's
``POST /api/sensors/ingest`` in batches, authenticated with ``SENSOR_KEY``
(header ``X-Sensor-Key``).  It reuses the forwarder's output machinery: a
bounded queue that drops the oldest event when full, and retries with
exponential backoff while the central instance is unreachable.  A heartbeat
(``POST /api/sensors/heartbeat``) reports version and queue statistics.
Each session recording is sent once it ends (``POST /api/sensors/sessions``),
one per request because a recording can be large.

TLS: the central URL should be https.  ``CENTRAL_CA_CERT`` pins a private
CA (e.g. the central instance's self-signed certificate);
``CENTRAL_INSECURE_SKIP_VERIFY`` turns verification off (lab use only).
"""

from __future__ import annotations

import logging
import os
import socket
import threading

import requests

from config import Config
from services.forwarder import HTTP_TIMEOUT, _Output, register_sink, unregister_sink

logger = logging.getLogger(__name__)

SENSOR_MODES = ("standalone", "sensor", "central")
KEY_HEADER = "X-Sensor-Key"

_version_cache: str | None = None


def honeyos_version() -> str:
    """Version string: HONEYOS_VERSION, else the repository VERSION file."""
    global _version_cache
    if _version_cache is not None:
        return _version_cache
    version = os.environ.get("HONEYOS_VERSION", "").strip()
    if not version:
        here = os.path.dirname(os.path.abspath(__file__))
        for path in (os.path.join(here, "..", "..", "VERSION"), "/app/VERSION"):
            try:
                with open(path, encoding="utf-8") as fh:
                    version = fh.read().strip()
            except OSError:
                continue
            if version:
                break
    _version_cache = version[:64] or "unknown"
    return _version_cache


def sensor_mode() -> str:
    mode = getattr(Config, "SENSOR_MODE", "standalone")
    mode = mode.lower() if isinstance(mode, str) else "standalone"
    return mode if mode in SENSOR_MODES else "standalone"


def _identity() -> dict:
    name = getattr(Config, "SENSOR_NAME", "")
    return {
        "name": name if isinstance(name, str) and name else socket.gethostname(),
        "hostname": socket.gethostname(),
        "version": honeyos_version(),
    }


class _CentralOutput(_Output):
    name = "central"

    def __init__(self, link: "SensorLink", queue_size: int, batch_size: int):
        super().__init__(queue_size, batch_size)
        self.link = link

    def send_batch(self, batch: list[dict]) -> None:
        resp = self.link.post("/api/sensors/ingest", {"sensor": _identity(), "events": batch})
        if resp.status_code >= 300:
            raise RuntimeError(f"central replied HTTP {resp.status_code}")


class _CentralSessionOutput(_Output):
    name = "central_sessions"

    def __init__(self, link: "SensorLink", queue_size: int):
        super().__init__(queue_size, 1)
        self.link = link

    def send_batch(self, batch: list[dict]) -> None:
        resp = self.link.post("/api/sensors/sessions", {"sensor": _identity(), "sessions": batch})
        if resp.status_code >= 300:
            raise RuntimeError(f"central replied HTTP {resp.status_code}")


class SensorLink:
    """Ships events to the central instance and sends heartbeats."""

    def __init__(self, central_url: str, key: str, *, ca_cert: str = "",
                 insecure: bool = False, queue_size: int = 10000,
                 batch_size: int = 200, heartbeat_seconds: int = 60):
        self.central_url = central_url.rstrip("/")
        self.key = key
        if ca_cert:
            self.verify: str | bool = ca_cert
        else:
            self.verify = not insecure
        self.heartbeat_seconds = max(5, int(heartbeat_seconds))
        self.output = _CentralOutput(self, queue_size, min(max(1, batch_size), 500))
        self.session_output = _CentralSessionOutput(self, min(max(10, queue_size // 20), 1000))
        self._session = requests.Session()
        self._stop = threading.Event()
        self._heartbeat: threading.Thread | None = None
        self.last_heartbeat_ok: bool | None = None

    def post(self, path: str, body: dict) -> requests.Response:
        return self._session.post(
            self.central_url + path, json=body,
            headers={KEY_HEADER: self.key}, timeout=HTTP_TIMEOUT, verify=self.verify,
        )

    def submit(self, event: dict) -> None:
        self.output.put(event)

    def submit_session(self, session: dict) -> None:
        self.session_output.put(session)

    def start(self) -> None:
        from services.session_recorder import register_session_sink

        self.output.start()
        self.session_output.start()
        register_sink(self.submit)
        register_session_sink(self.submit_session)
        self._heartbeat = threading.Thread(target=self._heartbeat_loop, daemon=True,
                                           name="sensor-heartbeat")
        self._heartbeat.start()
        logger.info("Sensor mode: sending events to %s", self.central_url)

    def stop(self) -> None:
        from services.session_recorder import unregister_session_sink

        unregister_sink(self.submit)
        unregister_session_sink(self.submit_session)
        self._stop.set()
        self.output.stop()
        self.session_output.stop()

    def heartbeat(self) -> bool:
        try:
            resp = self.post("/api/sensors/heartbeat", {**_identity(), "stats": self.output.stats()})
            ok = resp.status_code < 300
        except requests.RequestException as exc:
            logger.warning("Sensor heartbeat failed: %s", exc)
            ok = False
        self.last_heartbeat_ok = ok
        return ok

    def _heartbeat_loop(self) -> None:
        while not self._stop.is_set():
            self.heartbeat()
            if self._stop.wait(self.heartbeat_seconds):
                break

    def stats(self) -> dict:
        return {
            "central_url": self.central_url,
            "last_heartbeat_ok": self.last_heartbeat_ok,
            **self.output.stats(),
            "sessions": self.session_output.stats(),
        }


sensor_link: SensorLink | None = None


def start_sensor_link() -> SensorLink | None:
    """Start the link when SENSOR_MODE=sensor (called once at startup)."""
    global sensor_link
    if sensor_mode() != "sensor":
        return None
    url = getattr(Config, "CENTRAL_URL", "") or ""
    key = getattr(Config, "SENSOR_KEY", "") or ""
    if not url or not key:
        logger.error("SENSOR_MODE=sensor needs CENTRAL_URL and SENSOR_KEY; not sending events")
        return None
    if url.lower().startswith("http://"):
        logger.warning("CENTRAL_URL uses plain http: events and the sensor key travel unencrypted")
    sensor_link = SensorLink(
        url, key,
        ca_cert=getattr(Config, "CENTRAL_CA_CERT", "") or "",
        insecure=bool(getattr(Config, "CENTRAL_INSECURE_SKIP_VERIFY", False)),
        queue_size=int(getattr(Config, "SENSOR_QUEUE_SIZE", 10000)),
        batch_size=int(getattr(Config, "SENSOR_BATCH_SIZE", 200)),
        heartbeat_seconds=int(getattr(Config, "SENSOR_HEARTBEAT_SECONDS", 60)),
    )
    sensor_link.start()
    return sensor_link
