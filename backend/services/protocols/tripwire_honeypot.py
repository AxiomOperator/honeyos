"""
TripwireHoneypot -- silent listeners on ports nothing legitimate should touch.

On a LAN, a connection to an unused port is itself the signal: nobody has a
reason to open MSSQL, Redis or WinRM on this box.  The tripwire accepts the
connection, waits up to ``FIRST_BYTES_TIMEOUT`` seconds for the client's
first bytes (up to ``FIRST_BYTES_MAX``), records a ``tripwire`` event and
closes.  It never answers, so it cannot be fingerprinted by its replies and
the UDP side cannot be used for reflection.

Ports come from ``TRIPWIRE_TCP_PORTS`` / ``TRIPWIRE_UDP_PORTS`` (or the
honeypot's config ``tcp_ports`` / ``udp_ports``) as ``external:internal``
pairs, the way docker-compose.yml publishes them; a bare port means both.

Event shape::

    {"event_type": "tripwire", "protocol": "tripwire", "severity": "medium",
     "source_ip": ip, "source_port": int, "destination_port": external_port,
     "details": {"port": external_port, "transport": "tcp" | "udp",
                 "service": str,              # e.g. "redis", "snmp"
                 "bytes": int,                # bytes captured (<= 1024)
                 "first_bytes_hex": str,      # hex of captured bytes
                 "first_bytes_text": str,     # printable rendering
                 "snmp_community": str}}      # SNMP v1/v2c only
"""

from __future__ import annotations

import logging
import selectors
import socket
import threading
import time

from services.protocols import scan_detector
from services.protocols._common import RateLimiter, admit, bind_tcp, safe_process_event

logger = logging.getLogger(__name__)

FIRST_BYTES_MAX = 1024
FIRST_BYTES_TIMEOUT = 3.0
UDP_MAX_DATAGRAM = 2048

# Well-known services on the default tripwire ports.
SERVICE_NAMES: dict[int, str] = {
    135: "msrpc", 139: "netbios-ssn", 161: "snmp", 1433: "mssql", 1521: "oracle",
    1900: "ssdp", 2375: "docker", 3000: "http-alt", 5060: "sip", 5900: "vnc",
    5985: "winrm", 6379: "redis", 8000: "http-alt", 8888: "http-alt",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}


def parse_port_map(spec) -> list[tuple[int, int]]:
    """Parse ``"135:40135,1433"`` (or a list) into ``[(external, internal)]``.

    Invalid entries are skipped with a warning.
    """
    if not spec:
        return []
    items = spec if isinstance(spec, (list, tuple)) else str(spec).split(",")
    out: list[tuple[int, int]] = []
    for item in items:
        text = str(item).strip()
        if not text:
            continue
        try:
            if ":" in text:
                ext_s, int_s = text.split(":", 1)
                ext, internal = int(ext_s), int(int_s)
            else:
                ext = internal = int(text)
        except ValueError:
            logger.warning("Ignoring tripwire port %r", text)
            continue
        if not (1 <= ext <= 65535 and 1 <= internal <= 65535):
            logger.warning("Ignoring out-of-range tripwire port %r", text)
            continue
        out.append((ext, internal))
    return out


def printable(data: bytes, limit: int = FIRST_BYTES_MAX) -> str:
    """Render bytes as text, replacing non-printable bytes with '.'."""
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data[:limit])


def snmp_community(data: bytes) -> str | None:
    """Community string of an SNMP v1/v2c message, or None (bounds-checked)."""
    try:
        if len(data) < 7 or data[0] != 0x30:
            return None
        i = 1
        if data[i] & 0x80:  # long-form length
            i += 1 + (data[i] & 0x7F)
        else:
            i += 1
        if data[i] != 0x02:  # version INTEGER
            return None
        vlen = data[i + 1]
        if vlen > 4:
            return None
        i += 2 + vlen
        if data[i] != 0x04:  # community OCTET STRING
            return None
        clen = data[i + 1]
        if clen & 0x80 or i + 2 + clen > len(data):
            return None
        return data[i + 2:i + 2 + clen].decode("latin-1")[:128]
    except IndexError:
        return None


def _config_spec(name: str) -> str:
    try:
        from config import Config
        return getattr(Config, name, "")
    except Exception:  # pragma: no cover
        return ""


class TripwireHoneypot:
    """Silent TCP/UDP listeners that log anything touching them."""

    PROTOCOL = "tripwire"

    def __init__(self, port=None, config=None, event_processor=None,
                 session_recorder=None, app=None, connection_throttler=None):
        self.port = port
        self.config = config or {}
        self.event_processor = event_processor
        self.session_recorder = session_recorder
        self.app = app
        self.connection_throttler = connection_throttler
        self.tcp_ports = parse_port_map(self.config.get("tcp_ports")
                                        or _config_spec("TRIPWIRE_TCP_PORTS"))
        self.udp_ports = parse_port_map(self.config.get("udp_ports")
                                        or _config_spec("TRIPWIRE_UDP_PORTS"))
        self._stop_event = threading.Event()
        self._sockets: list[socket.socket] = []
        # internal port -> external port
        self._external: dict[int, int] = {}
        self._udp_limiter = RateLimiter(rate=0.2, burst=3, prefix=32)
        self.bound = threading.Event()
        self.bound_ports: list[tuple[str, int]] = []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def run(self) -> None:
        sel = selectors.DefaultSelector()
        for ext, internal in self.tcp_ports:
            try:
                sock = bind_tcp(internal)
            except OSError as exc:
                logger.error("Tripwire could not bind TCP port %d: %s", internal, exc)
                continue
            self._register(sock, "tcp", ext, internal, sel)
        for ext, internal in self.udp_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind(("0.0.0.0", internal))
            except OSError as exc:
                logger.error("Tripwire could not bind UDP port %d: %s", internal, exc)
                sock.close()
                continue
            sock.setblocking(False)
            self._register(sock, "udp", ext, internal, sel)

        if not self._sockets:
            logger.error("Tripwire: no ports could be bound")
            sel.close()
            return
        logger.info("Tripwire listening on %s",
                    ", ".join(f"{t}/{p}" for t, p in self.bound_ports))
        self.bound.set()
        try:
            while not self._stop_event.is_set():
                try:
                    ready = sel.select(timeout=0.5)
                except (OSError, ValueError):
                    if self._stop_event.is_set():
                        break
                    logger.exception("Tripwire select failed")
                    self._stop_event.wait(0.2)
                    continue
                for key, _ in ready:
                    try:
                        if key.data == "tcp":
                            self._accept(key.fileobj)
                        else:
                            self._read_udp(key.fileobj)
                    except Exception:
                        logger.exception("Tripwire error on %s", key.data)
        finally:
            sel.close()
            self._close_all()

    def stop(self) -> None:
        self._stop_event.set()
        self._close_all()

    def _register(self, sock, kind, ext, internal, sel) -> None:
        self._sockets.append(sock)
        self._external[internal] = ext
        scan_detector.detector.register_port(internal, ext, self.PROTOCOL)
        sel.register(sock, selectors.EVENT_READ, kind)
        self.bound_ports.append((kind, ext))

    def _close_all(self) -> None:
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # TCP
    # ------------------------------------------------------------------

    def _accept(self, server_sock) -> None:
        try:
            client, addr = server_sock.accept()
        except (BlockingIOError, socket.timeout, InterruptedError):
            return
        except OSError:
            if not self._stop_event.is_set():
                logger.debug("Tripwire accept failed", exc_info=True)
            return
        admit(client, addr, self.PROTOCOL, self.connection_throttler, self._handle_tcp)

    def _handle_tcp(self, client: socket.socket, addr: tuple) -> None:
        try:
            internal = client.getsockname()[1]
        except OSError:
            internal = 0
        data = bytearray()
        try:
            deadline = time.monotonic() + FIRST_BYTES_TIMEOUT
            while len(data) < FIRST_BYTES_MAX:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                client.settimeout(remaining)
                try:
                    chunk = client.recv(FIRST_BYTES_MAX - len(data))
                except (socket.timeout, TimeoutError):
                    break
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass  # reset by a scanner: still worth recording
        finally:
            try:
                client.close()
            except OSError:
                pass
            try:
                self._record("tcp", addr, internal, bytes(data))
            finally:
                if self.connection_throttler:
                    self.connection_throttler.track_disconnect(addr[0])

    # ------------------------------------------------------------------
    # UDP
    # ------------------------------------------------------------------

    def _read_udp(self, sock) -> None:
        for _ in range(64):  # drain, but never starve the TCP sockets
            try:
                data, addr = sock.recvfrom(UDP_MAX_DATAGRAM)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            internal = sock.getsockname()[1]
            # Each datagram counts for scan detection; events are rate
            # limited per source (UDP sources can be spoofed).
            scan_detector.observe(addr[0], internal, self.PROTOCOL)
            if self._udp_limiter.allow(addr[0]):
                self._record("udp", addr, internal, data[:FIRST_BYTES_MAX])

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def event_for(self, transport: str, addr: tuple, internal: int, data: bytes) -> dict:
        ext = self._external.get(internal, internal)
        details = {
            "port": ext,
            "transport": transport,
            "service": SERVICE_NAMES.get(ext, "unknown"),
            "bytes": len(data),
            "first_bytes_hex": data.hex(),
            "first_bytes_text": printable(data),
        }
        if ext == 161 and transport == "udp":
            community = snmp_community(data)
            if community is not None:
                details["snmp_community"] = community
        return {
            "event_type": "tripwire",
            "protocol": self.PROTOCOL,
            "source_ip": addr[0],
            "source_port": addr[1],
            "destination_port": ext,
            "severity": "medium",
            "details": details,
        }

    def _record(self, transport: str, addr: tuple, internal: int, data: bytes) -> None:
        event = self.event_for(transport, addr, internal, data)
        logger.info("Tripwire %s/%d touched by %s (%d bytes)",
                    transport, event["destination_port"], addr[0], len(data))
        if self.event_processor is None:
            return
        if self.app is not None:
            with self.app.app_context():
                try:
                    safe_process_event(self.event_processor, event)
                finally:
                    try:
                        from models import db
                        db.session.remove()
                    except Exception:  # pragma: no cover
                        pass
        else:
            safe_process_event(self.event_processor, event)
