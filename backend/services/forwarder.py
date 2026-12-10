"""
Event forwarding to SIEMs and log pipelines.

Outputs:

* **syslog** over UDP, TCP or TLS, as RFC 5424 (JSON message, structured
  data with the key fields) or as CEF (ArcSight Common Event Format) inside
  an RFC 5424 envelope.  TCP/TLS use octet-counting framing (RFC 6587).
* **http**: JSON lines (``application/x-ndjson``) POSTed in batches, e.g. to
  Splunk HEC raw, Vector, Logstash or Graylog.

Every stored event is published to the registered *sinks* (this module's
:func:`publish`); the forwarder and the sensor link are sinks.  Publishing
never blocks: each output has its own bounded queue that drops the oldest
event when full (counted in its stats), and a worker thread that sends in
batches and retries failures with exponential backoff.  One slow output
does not hold up the other.

Configuration comes from the ``FORWARD_*`` settings, overridden by what the
dashboard saved (``SystemConfig`` key :data:`CONFIG_KEY`).
"""

from __future__ import annotations

import collections
import json
import logging
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from typing import Callable

import requests

from config import Config

logger = logging.getLogger(__name__)

CONFIG_KEY = "forwarding_config"
SD_ID = "honeyos@32473"  # 32473: the example enterprise number (RFC 5612)
UDP_MAX_BYTES = 8192
STREAM_MAX_BYTES = 65536
HTTP_TIMEOUT = 10
MAX_BACKOFF = 60.0

SYSLOG_PROTOCOLS = ("udp", "tcp", "tls")
SYSLOG_FORMATS = ("rfc5424", "cef")

_SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
_CEF_SEVERITY = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}


# ---------------------------------------------------------------------------
# Sink registry
# ---------------------------------------------------------------------------

_sinks: list[Callable[[dict], None]] = []
_sinks_lock = threading.Lock()


def register_sink(sink: Callable[[dict], None]) -> None:
    with _sinks_lock:
        if sink not in _sinks:
            _sinks.append(sink)


def unregister_sink(sink: Callable[[dict], None]) -> None:
    with _sinks_lock:
        if sink in _sinks:
            _sinks.remove(sink)


def has_sinks() -> bool:
    return bool(_sinks)


def publish(event: dict) -> None:
    """Hand a stored event (``Event.to_dict()``) to every sink.  Never raises."""
    with _sinks_lock:
        sinks = list(_sinks)
    for sink in sinks:
        try:
            sink(event)
        except Exception:
            logger.exception("Event sink %r failed", sink)


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

def _hostname() -> str:
    name = getattr(Config, "SENSOR_NAME", "")
    if not isinstance(name, str) or not name:
        name = socket.gethostname() or "-"
    clean = "".join(c for c in name if 33 <= ord(c) <= 126)
    return clean[:255] or "-"


def _version() -> str:
    from services.sensor_link import honeyos_version
    return honeyos_version()


def _ascii_token(text, limit: int) -> str:
    clean = "".join(c if (c.isalnum() or c in "._-") and ord(c) < 128 else "_" for c in str(text or "-"))
    return clean[:limit] or "-"


def _sd_escape(value) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _timestamp(event: dict) -> str:
    ts = event.get("timestamp")
    if isinstance(ts, str) and ts:
        return ts
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _epoch_ms(event: dict) -> int:
    ts = event.get("timestamp")
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except (TypeError, ValueError):
        return int(time.time() * 1000)


def format_rfc5424(event: dict, *, facility: int = 16, message: str | None = None,
                   hostname: str | None = None) -> str:
    """RFC 5424 line for *event*; the message defaults to the event JSON."""
    severity = _SYSLOG_SEVERITY.get(str(event.get("severity") or "medium"), 4)
    pri = max(0, min(int(facility), 23)) * 8 + severity
    sd_fields = (
        ("id", event.get("id")),
        ("src", event.get("source_ip")),
        ("sport", event.get("source_port")),
        ("dport", event.get("destination_port")),
        ("proto", event.get("protocol")),
        ("severity", event.get("severity")),
        ("incident", event.get("incident_id")),
        ("sensor", event.get("sensor_id")),
        ("internal", "true" if event.get("is_internal") else None),
    )
    sd = "[" + SD_ID + "".join(
        f' {k}="{_sd_escape(v)}"' for k, v in sd_fields if v not in (None, "")
    ) + "]"
    msg = message if message is not None else json.dumps(event, separators=(",", ":"), default=str)
    return (f"<{pri}>1 {_timestamp(event)} {hostname or _hostname()} honeyos - "
            f"{_ascii_token(event.get('event_type'), 32)} {sd} {msg}")


def _cef_header(value) -> str:
    return str(value if value is not None else "").replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext(value) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", "\\r").replace("\n", "\\n"))


def format_cef(event: dict) -> str:
    """ArcSight CEF:0 record for *event*."""
    event_type = event.get("event_type") or "unknown"
    protocol = event.get("protocol") or "unknown"
    severity = _CEF_SEVERITY.get(str(event.get("severity") or "medium"), 5)
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    ext: list[tuple[str, object]] = [
        ("rt", _epoch_ms(event)),
        ("src", event.get("source_ip")),
        ("spt", event.get("source_port")),
        ("dpt", event.get("destination_port")),
        ("app", protocol),
        ("cat", event_type),
        ("externalId", event.get("id")),
        ("suser", details.get("username")),
        ("requestClientApplication", event.get("user_agent")),
        ("cs1Label", "incidentId"), ("cs1", event.get("incident_id")),
        ("cs2Label", "sensorId"), ("cs2", event.get("sensor_id")),
        ("cs3Label", "details"),
        ("cs3", json.dumps(details, separators=(",", ":"), default=str)[:2000] if details else None),
        ("cs4Label", "internalSource"), ("cs4", "true" if event.get("is_internal") else "false"),
    ]
    extension = " ".join(f"{k}={_cef_ext(v)}" for k, v in ext if v not in (None, ""))
    header = "|".join(_cef_header(v) for v in (
        "CEF:0", "HoneyOS", "HoneyOS", _version(), event_type,
        f"{event_type} on {protocol}", severity,
    ))
    return f"{header}|{extension}"


def format_syslog(event: dict, fmt: str, facility: int) -> str:
    if fmt == "cef":
        return format_rfc5424(event, facility=facility, message=format_cef(event))
    return format_rfc5424(event, facility=facility)


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

class _Output:
    """One destination: bounded queue + sender thread with backoff."""

    name = "output"

    def __init__(self, queue_size: int, batch_size: int):
        self.queue: collections.deque = collections.deque()
        self.queue_size = max(1, int(queue_size))
        self.batch_size = max(1, int(batch_size))
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.sent = 0
        self.dropped = 0
        self.failures = 0
        self.last_error: str | None = None
        self.last_success: float | None = None

    # -- queue ---------------------------------------------------------
    def put(self, event: dict) -> None:
        with self._cond:
            if len(self.queue) >= self.queue_size:
                self.queue.popleft()
                self.dropped += 1
            self.queue.append(event)
            self._cond.notify()

    def _take(self) -> list[dict]:
        with self._cond:
            while not self.queue and not self._stop.is_set():
                self._cond.wait(timeout=1.0)
            batch = []
            while self.queue and len(batch) < self.batch_size:
                batch.append(self.queue.popleft())
            return batch

    # -- lifecycle -----------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name=f"forward-{self.name}")
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        with self._cond:
            self._cond.notify_all()
        if self._thread is not None:
            self._thread.join(timeout)
        self.close()

    def _run(self) -> None:
        pending: list[dict] = []
        backoff = 1.0
        while not self._stop.is_set():
            if not pending:
                pending = self._take()
                if not pending:
                    continue
            try:
                self.send_batch(pending)
            except Exception as exc:
                self.failures += 1
                self.last_error = f"{type(exc).__name__}: {exc}"[:300]
                logger.warning("Forwarding to %s failed (%s); retrying in %.0fs",
                               self.name, self.last_error, backoff)
                self.close()
                if self._stop.wait(backoff):
                    break
                backoff = min(backoff * 2, MAX_BACKOFF)
                continue
            self.sent += len(pending)
            self.last_success = time.time()
            self.last_error = None
            pending = []
            backoff = 1.0

    def stats(self) -> dict:
        return {
            "queued": len(self.queue),
            "sent": self.sent,
            "dropped": self.dropped,
            "failures": self.failures,
            "last_error": self.last_error,
            "last_success": (datetime.fromtimestamp(self.last_success, timezone.utc)
                             .isoformat().replace("+00:00", "Z") if self.last_success else None),
        }

    # -- to implement ----------------------------------------------------
    def send_batch(self, batch: list[dict]) -> None:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:
        pass


class SyslogOutput(_Output):
    name = "syslog"

    def __init__(self, cfg: dict, queue_size: int, batch_size: int):
        super().__init__(queue_size, batch_size)
        self.host = cfg["host"]
        self.port = int(cfg.get("port") or 514)
        self.protocol = cfg.get("protocol", "udp")
        self.format = cfg.get("format", "rfc5424")
        self.facility = int(cfg.get("facility", 16))
        self.tls_verify = bool(cfg.get("tls_verify", True))
        self.ca_cert = cfg.get("ca_cert") or None
        self._sock: socket.socket | None = None

    def _connect(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        if self.protocol == "udp":
            info = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)[0]
            sock = socket.socket(info[0], socket.SOCK_DGRAM)
            sock.connect(info[4])
        else:
            sock = socket.create_connection((self.host, self.port), timeout=HTTP_TIMEOUT)
            if self.protocol == "tls":
                ctx = ssl.create_default_context(cafile=self.ca_cert)
                if not self.tls_verify:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=self.host)
            sock.settimeout(HTTP_TIMEOUT)
        self._sock = sock
        return sock

    def encode(self, event: dict) -> bytes:
        line = format_syslog(event, self.format, self.facility).encode("utf-8", "replace")
        if self.protocol == "udp":
            return line[:UDP_MAX_BYTES]
        line = line[:STREAM_MAX_BYTES]
        return str(len(line)).encode("ascii") + b" " + line  # octet counting

    def send_batch(self, batch: list[dict]) -> None:
        sock = self._connect()
        for event in batch:
            data = self.encode(event)
            if self.protocol == "udp":
                sock.send(data)
            else:
                sock.sendall(data)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None


class HttpOutput(_Output):
    name = "http"

    def __init__(self, cfg: dict, queue_size: int, batch_size: int):
        super().__init__(queue_size, batch_size)
        self.url = cfg["url"]
        self.headers = {"Content-Type": "application/x-ndjson", **(cfg.get("headers") or {})}
        self.verify = cfg.get("ca_cert") or bool(cfg.get("verify_tls", True))
        self._session = requests.Session()

    def send_batch(self, batch: list[dict]) -> None:
        body = "".join(json.dumps(e, separators=(",", ":"), default=str) + "\n" for e in batch)
        resp = self._session.post(self.url, data=body.encode("utf-8"), headers=self.headers,
                                  timeout=HTTP_TIMEOUT, verify=self.verify)
        if resp.status_code >= 300:
            raise RuntimeError(f"HTTP {resp.status_code}")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _env_headers() -> dict:
    raw = getattr(Config, "FORWARD_HTTP_HEADERS", "") or ""
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        value = json.loads(raw)
    except ValueError:
        logger.warning("FORWARD_HTTP_HEADERS is not a JSON object; ignored")
        return {}
    return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}


def env_config() -> dict:
    """Forwarding settings from the environment."""
    host = getattr(Config, "FORWARD_SYSLOG_HOST", "") or ""
    url = getattr(Config, "FORWARD_HTTP_URL", "") or ""
    return {
        "syslog": {
            "enabled": bool(host),
            "host": host,
            "port": int(getattr(Config, "FORWARD_SYSLOG_PORT", 514) or 514),
            "protocol": getattr(Config, "FORWARD_SYSLOG_PROTO", "udp") or "udp",
            "format": getattr(Config, "FORWARD_SYSLOG_FORMAT", "rfc5424") or "rfc5424",
            "facility": int(getattr(Config, "FORWARD_SYSLOG_FACILITY", 16)),
            "tls_verify": bool(getattr(Config, "FORWARD_SYSLOG_TLS_VERIFY", True)),
            "ca_cert": getattr(Config, "FORWARD_SYSLOG_CA_CERT", "") or "",
        },
        "http": {
            "enabled": bool(url),
            "url": url,
            "headers": _env_headers(),
            "verify_tls": bool(getattr(Config, "FORWARD_HTTP_VERIFY", True)),
        },
        "queue_size": int(getattr(Config, "FORWARD_QUEUE_SIZE", 10000)),
        "batch_size": int(getattr(Config, "FORWARD_BATCH_SIZE", 100)),
    }


def merge_config(base: dict, override: dict) -> dict:
    merged = json.loads(json.dumps(base))
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key].update(value)
        else:
            merged[key] = value
    return merged


def stored_config() -> dict:
    """What the dashboard saved (needs an app context)."""
    from models import SystemConfig, db

    try:
        row = db.session.get(SystemConfig, CONFIG_KEY)
    except Exception:
        db.session.rollback()
        return {}
    if row is None or not row.value:
        return {}
    try:
        value = json.loads(row.value)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def save_config(cfg: dict) -> None:
    from models import SystemConfig, db

    row = db.session.get(SystemConfig, CONFIG_KEY)
    if row is None:
        row = SystemConfig(key=CONFIG_KEY, description="Event forwarding settings",
                           config_type="json")
        db.session.add(row)
    row.value = json.dumps(cfg)
    db.session.commit()


def effective_config() -> dict:
    return merge_config(env_config(), stored_config())


class ConfigError(ValueError):
    """Invalid forwarding configuration; the message is client-facing."""


def validate_config(cfg: dict) -> dict:
    """Validate and normalise a full forwarding config.  Raises ConfigError."""
    if not isinstance(cfg, dict):
        raise ConfigError("configuration must be an object")
    out = {"syslog": dict(cfg.get("syslog") or {}), "http": dict(cfg.get("http") or {})}

    sl = out["syslog"]
    sl["enabled"] = bool(sl.get("enabled"))
    sl["host"] = str(sl.get("host") or "").strip()
    if sl["enabled"] and not sl["host"]:
        raise ConfigError("syslog.host is required when syslog is enabled")
    if len(sl["host"]) > 255 or any(c.isspace() for c in sl["host"]):
        raise ConfigError("syslog.host is invalid")
    try:
        sl["port"] = int(sl.get("port") or 514)
        sl["facility"] = int(sl.get("facility", 16))
    except (TypeError, ValueError):
        raise ConfigError("syslog.port and syslog.facility must be integers") from None
    if not 1 <= sl["port"] <= 65535:
        raise ConfigError("syslog.port must be 1-65535")
    if not 0 <= sl["facility"] <= 23:
        raise ConfigError("syslog.facility must be 0-23")
    sl["protocol"] = str(sl.get("protocol") or "udp").lower()
    if sl["protocol"] not in SYSLOG_PROTOCOLS:
        raise ConfigError(f"syslog.protocol must be one of {', '.join(SYSLOG_PROTOCOLS)}")
    sl["format"] = str(sl.get("format") or "rfc5424").lower()
    if sl["format"] not in SYSLOG_FORMATS:
        raise ConfigError(f"syslog.format must be one of {', '.join(SYSLOG_FORMATS)}")
    sl["tls_verify"] = bool(sl.get("tls_verify", True))
    sl["ca_cert"] = str(sl.get("ca_cert") or "")

    ht = out["http"]
    ht["enabled"] = bool(ht.get("enabled"))
    ht["url"] = str(ht.get("url") or "").strip()
    if ht["enabled"]:
        if not ht["url"].lower().startswith(("http://", "https://")):
            raise ConfigError("http.url must start with http:// or https://")
    headers = ht.get("headers") or {}
    if not isinstance(headers, dict):
        raise ConfigError("http.headers must be an object")
    clean_headers = {}
    for k, v in headers.items():
        k, v = str(k), str(v)
        if not k or any(c in k + v for c in "\r\n") or len(k) > 128 or len(v) > 4096:
            raise ConfigError(f"http header {k!r} is invalid")
        clean_headers[k] = v
    ht["headers"] = clean_headers
    ht["verify_tls"] = bool(ht.get("verify_tls", True))

    try:
        out["queue_size"] = int(cfg.get("queue_size", 10000))
        out["batch_size"] = int(cfg.get("batch_size", 100))
    except (TypeError, ValueError):
        raise ConfigError("queue_size and batch_size must be integers") from None
    if not 100 <= out["queue_size"] <= 1_000_000:
        raise ConfigError("queue_size must be 100-1000000")
    if not 1 <= out["batch_size"] <= 1000:
        raise ConfigError("batch_size must be 1-1000")
    return out


# ---------------------------------------------------------------------------
# Forwarder
# ---------------------------------------------------------------------------

class EventForwarder:
    """Owns the configured outputs and feeds them from :func:`publish`."""

    def __init__(self):
        self._lock = threading.Lock()
        self.outputs: dict[str, _Output] = {}
        self.config: dict = {}

    def _sink(self, event: dict) -> None:
        for output in list(self.outputs.values()):
            output.put(event)

    @staticmethod
    def build_outputs(cfg: dict) -> dict[str, _Output]:
        outputs: dict[str, _Output] = {}
        qsize, bsize = cfg.get("queue_size", 10000), cfg.get("batch_size", 100)
        if cfg.get("syslog", {}).get("enabled") and cfg["syslog"].get("host"):
            outputs["syslog"] = SyslogOutput(cfg["syslog"], qsize, bsize)
        if cfg.get("http", {}).get("enabled") and cfg["http"].get("url"):
            outputs["http"] = HttpOutput(cfg["http"], qsize, bsize)
        return outputs

    def configure(self, cfg: dict) -> None:
        """Replace the outputs with ones built from *cfg* (validated)."""
        new_outputs = self.build_outputs(cfg)
        with self._lock:
            old = self.outputs
            self.outputs = {}
            for output in old.values():
                output.stop()
            for output in new_outputs.values():
                output.start()
            self.outputs = new_outputs
            self.config = cfg
            if self.outputs:
                register_sink(self._sink)
                logger.info("Event forwarding enabled: %s", ", ".join(self.outputs))
            else:
                unregister_sink(self._sink)

    def stop(self) -> None:
        self.configure({})

    def stats(self) -> dict:
        return {name: output.stats() for name, output in self.outputs.items()}

    @staticmethod
    def test(cfg: dict, only: str | None = None) -> dict:
        """Send one synthetic event synchronously to each enabled output."""
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        event = {
            "id": "test-forwarding", "event_type": "test", "protocol": "test",
            "source_ip": "192.0.2.1", "source_port": 0, "destination_port": 0,
            "timestamp": now, "severity": "low",
            "details": {"message": "HoneyOS forwarding test"},
            "is_internal": False, "incident_id": None, "sensor_id": None,
        }
        results: dict = {}
        for name, output in EventForwarder.build_outputs(cfg).items():
            if only and name != only:
                continue
            try:
                output.send_batch([event])
                results[name] = {"ok": True, "error": None}
            except Exception as exc:
                results[name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
            finally:
                output.close()
        return results


forwarder = EventForwarder()


def start_forwarding() -> None:
    """Configure the global forwarder from settings (app context needed)."""
    try:
        cfg = validate_config(effective_config())
    except ConfigError as exc:
        logger.error("Event forwarding disabled: %s", exc)
        return
    forwarder.configure(cfg)
