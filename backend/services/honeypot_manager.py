"""
HoneypotManager -- start / stop / query protocol-specific listeners.
"""

import importlib
import logging
import threading
import time
from typing import Any

from models import Honeypot, db

logger = logging.getLogger(__name__)

# protocol -> (module, class)
_LISTENERS: dict[str, tuple[str, str]] = {
    "ssh": ("services.protocols.ssh_honeypot", "SSHHoneypot"),
    "http": ("services.protocols.http_honeypot", "HTTPHoneypot"),
    "https": ("services.protocols.https_honeypot", "HTTPSHoneypot"),
    "telnet": ("services.protocols.telnet_honeypot", "TelnetHoneypot"),
    "ftp": ("services.protocols.ftp_honeypot", "FTPHoneypot"),
    "mysql": ("services.protocols.mysql_honeypot", "MySQLHoneypot"),
    "postgresql": ("services.protocols.postgresql_honeypot", "PostgreSQLHoneypot"),
    "dns": ("services.protocols.dns_honeypot", "DNSHoneypot"),
    "smb": ("services.protocols.smb_honeypot", "SMBHoneypot"),
    "rdp": ("services.protocols.rdp_honeypot", "RDPHoneypot"),
    "tripwire": ("services.protocols.tripwire_honeypot", "TripwireHoneypot"),
    "icmp": ("services.protocols.icmp_sensor", "ICMPSensor"),
}

# Listeners that publish no single port of their own (the tripwire registers
# each of its ports itself; the ICMP sensor has none).
_NO_PORT_PROTOCOLS = ("tripwire", "icmp")

# How long start_honeypot waits for a listener to bind its port.
BIND_WAIT_SECONDS = 5.0
# How long stop_honeypot waits for the listener thread to exit.
STOP_JOIN_SECONDS = 5.0


class HoneypotManager:
    """
    Manages the lifecycle of honeypot listener threads.

    Each honeypot is identified by its database ID and mapped to a
    protocol-specific listener class.
    """

    def __init__(self, app=None, event_processor=None, session_recorder=None,
                 connection_throttler=None):
        self.app = app
        self.event_processor = event_processor
        self.session_recorder = session_recorder
        self.connection_throttler = connection_throttler
        # honeypot_id -> {"thread", "instance", "running", "error"}
        self._running: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        if connection_throttler is not None and event_processor is not None:
            connection_throttler.on_global_cap = self._on_global_cap
        # Port-scan detection spans every listener; give it a way to record.
        from services.protocols import scan_detector
        scan_detector.detector.configure(app=app, event_processor=event_processor)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start_honeypot(self, honeypot_config: dict) -> bool:
        """
        Launch the listener for a honeypot described by *honeypot_config*.

        Expected keys: id, protocol, port, config (optional dict).
        Returns True once the listener has bound its port; False if it is
        already running or starting, the protocol is unknown, or the
        listener failed to start (e.g. the port is in use).
        """
        hp_id = honeypot_config["id"]
        protocol = honeypot_config["protocol"].lower()
        port = honeypot_config["port"]

        # Reserve the slot under the lock so two concurrent starts of the
        # same honeypot cannot both launch a listener.
        with self._lock:
            entry = self._running.get(hp_id)
            if entry and (entry.get("starting") or self._alive(entry)):
                logger.warning("Honeypot %s is already running", hp_id)
                return False
            self._running[hp_id] = {"starting": True, "running": False,
                                    "thread": None, "instance": None, "error": None}

        try:
            listener_cls = self._resolve_class(protocol)
            if listener_cls is None:
                raise LookupError(f"no listener class for protocol '{protocol}'")
            if protocol not in _NO_PORT_PROTOCOLS:
                self._register_external_port(protocol, port)
            instance = listener_cls(
                port=port,
                config=honeypot_config.get("config") or {},
                event_processor=self.event_processor,
                session_recorder=self.session_recorder,
                app=self.app,
                connection_throttler=self.connection_throttler,
            )
            thread = threading.Thread(
                target=instance.run,
                name=f"honeypot-{protocol}-{port}",
                daemon=True,
            )
            thread.start()
        except Exception as exc:
            logger.error("Could not start honeypot %s (%s:%s): %s", hp_id, protocol, port, exc)
            with self._lock:
                self._running[hp_id] = {"starting": False, "running": False,
                                        "thread": None, "instance": None,
                                        "error": str(exc)}
            return False

        # Every listener sets `bound` once its socket is listening, and its
        # run() returns early if binding fails.
        bound = getattr(instance, "bound", None)
        ok = True
        if bound is not None:
            give_up = time.monotonic() + BIND_WAIT_SECONDS
            while (not bound.wait(0.05) and thread.is_alive()
                   and time.monotonic() < give_up):
                pass
            ok = bound.is_set() and thread.is_alive()

        with self._lock:
            self._running[hp_id] = {
                "starting": False,
                "thread": thread,
                "instance": instance,
                "running": ok,
                "error": None if ok else f"failed to bind {protocol} port {port}",
            }

        if not ok:
            logger.error("Honeypot %s (%s:%d) failed to start", hp_id, protocol, port)
            try:
                instance.stop()
            except Exception:
                logger.exception("Error cleaning up honeypot %s", hp_id)
            return False

        logger.info("Honeypot %s (%s:%d) started", hp_id, protocol, port)
        return True

    def stop_honeypot(self, honeypot_id: str) -> bool:
        """Stop a running honeypot listener and wait for its thread to exit."""
        with self._lock:
            entry = self._running.get(honeypot_id)
            if not entry or entry.get("starting") or not entry.get("running"):
                logger.warning("Honeypot %s is not running", honeypot_id)
                return False
            entry["running"] = False
            instance, thread = entry["instance"], entry["thread"]

        # Outside the lock: stop() and join() can take seconds.
        try:
            instance.stop()
        except Exception:
            logger.exception("Error stopping honeypot %s", honeypot_id)
        if thread is not None:
            thread.join(STOP_JOIN_SECONDS)
            if thread.is_alive():
                logger.warning("Honeypot %s thread did not exit within %.0fs",
                               honeypot_id, STOP_JOIN_SECONDS)
        logger.info("Honeypot %s stopped", honeypot_id)
        return True

    def get_status(self, honeypot_id: str) -> dict:
        """Return the running status for a honeypot.

        ``running`` is true only while the listener thread is alive, so a
        listener that failed to bind or crashed reports as stopped.
        """
        with self._lock:
            entry = self._running.get(honeypot_id)
            if not entry:
                return {"id": honeypot_id, "running": False}
            thread = entry.get("thread")
            alive = bool(thread and thread.is_alive())
            status = {
                "id": honeypot_id,
                "running": bool(entry.get("running")) and alive,
                "thread_alive": alive,
            }
            if entry.get("error"):
                status["error"] = entry["error"]
            elif entry.get("running") and not alive:
                status["error"] = "listener thread exited"
            return status

    def start_all_enabled(self) -> None:
        """Query the database for enabled honeypots and start them all."""
        from config import Config

        honeypots = Honeypot.query.filter_by(enabled=True).all()
        # The ICMP sensor is seeded disabled (it needs host networking); the
        # environment switch alone turns it on, since enabling it means
        # changing the deployment anyway.
        if getattr(Config, "ICMP_SENSOR_ENABLED", False):
            honeypots += Honeypot.query.filter_by(enabled=False, protocol="icmp").all()
        for hp in honeypots:
            if not Config.HONEYPOT_ENABLED.get(hp.protocol.lower(), True):
                logger.info("Honeypot %s (%s) disabled by environment", hp.id, hp.protocol)
                continue
            try:
                self.start_honeypot(hp.to_dict())
            except Exception:
                logger.exception("Failed to start honeypot %s", hp.id)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    @staticmethod
    def _register_external_port(protocol: str, port: int) -> None:
        """Tell the scan detector which port attackers see for *port*."""
        from config import Config
        from services.protocols import scan_detector
        # Only the default internal port is known to be published as the
        # protocol's external port; any other honeypot keeps its own number.
        default_internal = getattr(Config, f"{protocol.upper()}_HONEYPOT_PORT", None)
        external = Config.EXTERNAL_PORT.get(protocol, port) if port == default_internal else port
        scan_detector.detector.register_port(port, external, protocol)

    @staticmethod
    def _alive(entry: dict) -> bool:
        thread = entry.get("thread")
        return bool(entry.get("running") and thread and thread.is_alive())

    def _on_global_cap(self, ip: str, protocol: str, limit: int) -> None:
        """Record a 'connection limit reached' event (the throttler calls
        this at most once a minute).  Runs on a separate thread so the
        accept loop that hit the cap is not held up by the database."""
        event = {
            "event_type": "global_connection_limit",
            "protocol": protocol,
            "source_ip": ip,
            "severity": "high",
            "details": {
                "limit": limit,
                "message": (f"Global connection limit ({limit}) reached; new "
                            "connections to all honeypots are being refused"),
            },
        }

        def _emit() -> None:
            from services.protocols._common import safe_process_event
            if self.app is not None:
                with self.app.app_context():
                    try:
                        safe_process_event(self.event_processor, event)
                    finally:
                        db.session.remove()
            else:
                safe_process_event(self.event_processor, event)

        threading.Thread(target=_emit, name="global-cap-event", daemon=True).start()

    @staticmethod
    def _resolve_class(protocol: str):
        """Dynamically import and return the listener class for *protocol*."""
        entry = _LISTENERS.get(protocol)
        if not entry:
            return None

        module_path, class_name = entry
        try:
            mod = importlib.import_module(module_path)
            return getattr(mod, class_name)
        except (ImportError, AttributeError) as exc:
            logger.error("Could not import %s.%s: %s", module_path, class_name, exc)
            return None
