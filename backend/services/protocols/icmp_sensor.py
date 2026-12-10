"""
ICMPSensor -- ping and ping-sweep detection (optional, Linux, host network).

Two raw sockets, both needing ``CAP_NET_RAW`` and host networking (see
docker-compose.host-sensor.yml), which is why the sensor is off by default:

* a raw ICMP socket sees echo requests sent to this host and records
  ``icmp_probe`` events (rate-limited per source);
* an ``AF_PACKET`` socket sees ARP "who-has" broadcasts on the LAN.  A ping
  sweep (``nmap -sn``, ``arp-scan``, ``fping``) on a LAN shows up as one host
  asking for many addresses in a few seconds, so a source asking for
  ``PING_SWEEP_THRESHOLD`` distinct addresses within
  ``PING_SWEEP_WINDOW_SECONDS`` is reported once per window as a
  ``ping_sweep`` event.  ``PING_SWEEP_IGNORE`` lists sources never reported
  (e.g. the router, which legitimately resolves many hosts).

Without the capability, or on a platform without raw sockets, the sensor
logs one warning and stays off.  It only reads packets; it never sends any.

Event shapes::

    {"event_type": "icmp_probe", "protocol": "icmp", "severity": "low",
     "source_ip": ip,
     "details": {"icmp_type": 8, "target": ip, "ttl": int, "payload_bytes": int}}

    {"event_type": "ping_sweep", "protocol": "icmp", "severity": "high",
     "source_ip": ip,
     "details": {"method": "arp", "target_count": int,
                 "targets": [ip, ...],        # up to 32, sorted
                 "window_seconds": int, "source_mac": "aa:bb:..."}}
"""

from __future__ import annotations

import ipaddress
import logging
import selectors
import socket
import struct
import threading
import time
from collections import OrderedDict, deque

from services.protocols._common import RateLimiter, safe_process_event

logger = logging.getLogger(__name__)

ETH_P_ARP = 0x0806
MAX_SOURCES = 1024
MAX_TARGETS_PER_SOURCE = 512
REPORTED_TARGETS = 32


def _config(name: str, default):
    try:
        from config import Config
        return getattr(Config, name, default)
    except Exception:  # pragma: no cover
        return default


def parse_icmp_echo(packet: bytes) -> dict | None:
    """Parse an IPv4 packet carrying an ICMP echo request; else None."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 8 or packet[9] != socket.IPPROTO_ICMP:
        return None
    if packet[ihl] != 8:  # echo request only
        return None
    return {
        "source": socket.inet_ntoa(packet[12:16]),
        "target": socket.inet_ntoa(packet[16:20]),
        "ttl": packet[8],
        "payload_bytes": max(0, len(packet) - ihl - 8),
    }


def parse_arp_request(frame: bytes) -> dict | None:
    """Parse an Ethernet frame carrying an ARP who-has request; else None.

    Gratuitous ARP (sender == target) and ARP probes (sender 0.0.0.0) are
    ignored: they are hosts announcing themselves, not sweeping.
    """
    if len(frame) < 42 or struct.unpack("!H", frame[12:14])[0] != ETH_P_ARP:
        return None
    htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", frame[14:22])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4 or oper != 1:
        return None
    sha = frame[22:28]
    spa = socket.inet_ntoa(frame[28:32])
    tpa = socket.inet_ntoa(frame[38:42])
    if spa == "0.0.0.0" or spa == tpa:
        return None
    return {"source": spa, "target": tpa, "mac": ":".join(f"{b:02x}" for b in sha)}


class SweepDetector:
    """Distinct ARP targets per source in a sliding window (bounded)."""

    def __init__(self, threshold: int, window: float, ignore=(), clock=time.monotonic):
        self.threshold = threshold
        self.window = window
        self.ignore = {s.strip() for s in ignore if s and s.strip()}
        self._clock = clock
        self._lock = threading.Lock()
        self._targets: OrderedDict[str, deque] = OrderedDict()
        self._reported: dict[str, float] = {}

    def observe(self, source: str, target: str, mac: str = "") -> dict | None:
        """Record one who-has; return a ``ping_sweep`` event when crossed."""
        if source in self.ignore or self.threshold <= 0:
            return None
        now = self._clock()
        with self._lock:
            seen = self._targets.get(source)
            if seen is None:
                seen = deque(maxlen=MAX_TARGETS_PER_SOURCE)
                self._targets[source] = seen
                if len(self._targets) > MAX_SOURCES:
                    old, _ = self._targets.popitem(last=False)
                    self._reported.pop(old, None)
            else:
                self._targets.move_to_end(source)
            seen.append((now, target))
            while seen and seen[0][0] < now - self.window:
                seen.popleft()
            targets = {t for _, t in seen}
            if len(targets) < self.threshold:
                return None
            last = self._reported.get(source)
            if last is not None and now - last < self.window:
                return None
            self._reported[source] = now
        ordered = sorted(targets, key=lambda ip: ipaddress.ip_address(ip))
        return {
            "event_type": "ping_sweep",
            "protocol": "icmp",
            "source_ip": source,
            "severity": "high",
            "details": {
                "method": "arp",
                "target_count": len(targets),
                "targets": ordered[:REPORTED_TARGETS],
                "window_seconds": int(self.window),
                "source_mac": mac,
            },
        }


class ICMPSensor:
    """Raw-socket ping / ARP-sweep sensor.  See the module docstring."""

    PROTOCOL = "icmp"

    def __init__(self, port=0, config=None, event_processor=None,
                 session_recorder=None, app=None, connection_throttler=None):
        self.port = port
        self.config = config or {}
        self.event_processor = event_processor
        self.app = app
        self._stop_event = threading.Event()
        self._sockets: list[socket.socket] = []
        self.bound = threading.Event()
        self.arp_enabled = False
        self._ping_limiter = RateLimiter(rate=1 / 60, burst=1, prefix=32)
        ignore = str(self.config.get("ignore") or _config("PING_SWEEP_IGNORE", "")).split(",")
        self.sweeps = SweepDetector(
            int(self.config.get("threshold") or _config("PING_SWEEP_THRESHOLD", 20)),
            float(self.config.get("window") or _config("PING_SWEEP_WINDOW_SECONDS", 10)),
            ignore,
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def run(self) -> None:
        try:
            icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        except (PermissionError, OSError, AttributeError) as exc:
            logger.warning(
                "ICMP sensor disabled: raw sockets unavailable (%s). It needs host "
                "networking and NET_RAW -- see docker-compose.host-sensor.yml.", exc)
            return
        sel = selectors.DefaultSelector()
        icmp.setblocking(False)
        self._sockets.append(icmp)
        sel.register(icmp, selectors.EVENT_READ, "icmp")

        if hasattr(socket, "AF_PACKET"):
            try:
                arp = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
                arp.setblocking(False)
                self._sockets.append(arp)
                sel.register(arp, selectors.EVENT_READ, "arp")
                self.arp_enabled = True
            except (PermissionError, OSError) as exc:
                logger.warning("ICMP sensor: ARP sweep detection unavailable (%s)", exc)

        logger.info("ICMP sensor listening (ping probes%s)",
                    ", ARP sweeps" if self.arp_enabled else "")
        self.bound.set()
        try:
            while not self._stop_event.is_set():
                try:
                    ready = sel.select(timeout=0.5)
                except (OSError, ValueError):
                    if self._stop_event.is_set():
                        break
                    logger.exception("ICMP sensor select failed")
                    self._stop_event.wait(0.2)
                    continue
                for key, _ in ready:
                    try:
                        self._drain(key.fileobj, key.data)
                    except Exception:
                        logger.exception("ICMP sensor error (%s)", key.data)
        finally:
            sel.close()
            self._close_all()

    def stop(self) -> None:
        self._stop_event.set()
        self._close_all()

    def _close_all(self) -> None:
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Packets
    # ------------------------------------------------------------------

    def _drain(self, sock, kind: str) -> None:
        for _ in range(256):  # bounded per wake-up
            try:
                data = sock.recv(65535)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if kind == "icmp":
                self.handle_icmp(data)
            else:
                self.handle_arp(data)

    def handle_icmp(self, packet: bytes) -> dict | None:
        echo = parse_icmp_echo(packet)
        if echo is None or not self._ping_limiter.allow(echo["source"]):
            return None
        event = {
            "event_type": "icmp_probe",
            "protocol": "icmp",
            "source_ip": echo["source"],
            "severity": "low",
            "details": {"icmp_type": 8, "target": echo["target"], "ttl": echo["ttl"],
                        "payload_bytes": echo["payload_bytes"]},
        }
        self._record(event)
        return event

    def handle_arp(self, frame: bytes) -> dict | None:
        req = parse_arp_request(frame)
        if req is None:
            return None
        event = self.sweeps.observe(req["source"], req["target"], req["mac"])
        if event is not None:
            self._record(event)
        return event

    def _record(self, event: dict) -> None:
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
