"""
Shared plumbing for the protocol honeypots.

Every listener faces hostile clients directly, so the rules here are:

* every session has an absolute deadline *and* an idle timeout, so a client
  can never hold a handler thread (and a throttler slot) forever;
* an accept loop never dies on one bad connection: any exception is logged,
  the client socket is closed and its throttler slot released;
* reads are framed and capped, so a client can never make us buffer an
  unbounded amount of memory;
* recording an event never raises into the protocol handler.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
import threading
import time
from collections import OrderedDict
from typing import Callable

logger = logging.getLogger(__name__)

# Absolute wall-clock limit for one connection, whatever the client does.
SESSION_MAX_SECONDS = int(os.getenv("HONEYPOT_SESSION_MAX_SECONDS", "900"))
# How long a connection may sit without sending anything.
IDLE_TIMEOUT_SECONDS = int(os.getenv("HONEYPOT_IDLE_TIMEOUT", "120"))
# Longest line accepted by line-oriented protocols (FTP, Telnet).
MAX_LINE_BYTES = 4096


class SessionExpired(TimeoutError):
    """Raised when a connection outlives its absolute deadline.

    Subclasses ``TimeoutError`` (which ``socket.timeout`` aliases) so existing
    ``except socket.timeout`` clauses treat it as a timeout.
    """


class Deadline:
    """Absolute per-connection deadline combined with an idle timeout."""

    def __init__(self, seconds: float | None = None,
                 idle: float | None = None) -> None:
        self.seconds = SESSION_MAX_SECONDS if seconds is None else seconds
        self.idle = IDLE_TIMEOUT_SECONDS if idle is None else idle
        self._end = time.monotonic() + self.seconds

    def remaining(self) -> float:
        return self._end - time.monotonic()

    def expired(self) -> bool:
        return self.remaining() <= 0

    def timeout(self, idle: float | None = None) -> float:
        """Socket timeout to use for the next blocking call.

        Raises ``SessionExpired`` once the deadline has passed.
        """
        remaining = self.remaining()
        if remaining <= 0:
            raise SessionExpired("session deadline reached")
        return max(0.01, min(self.idle if idle is None else idle, remaining))

    def apply(self, sock, idle: float | None = None) -> None:
        """Set *sock*'s timeout for the next blocking call."""
        sock.settimeout(self.timeout(idle))


def recv(sock, n: int, deadline: Deadline, idle: float | None = None) -> bytes:
    """``sock.recv(n)`` bounded by the idle timeout and the session deadline."""
    deadline.apply(sock, idle)
    return sock.recv(n)


def recv_exact(sock, n: int, deadline: Deadline,
               idle: float | None = None) -> bytes | None:
    """Read exactly *n* bytes, or return None on EOF.  Uses a bytearray so
    the cost is linear in *n*."""
    buf = bytearray()
    while len(buf) < n:
        chunk = recv(sock, n - len(buf), deadline, idle)
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def safe_process_event(event_processor, event: dict):
    """Record *event*, never letting a database error reach the caller.

    ``EventProcessor.process_event`` re-raises commit failures (e.g. SQLite
    "database is locked"); in a protocol handler that would kill the
    connection or, worse, the listener loop.
    """
    if event_processor is None:
        return None
    try:
        return event_processor.process_event(event)
    except Exception:
        logger.exception("Failed to record %s event from %s",
                         event.get("protocol"), event.get("source_ip"))
        try:
            from models import db
            db.session.rollback()
        except Exception:
            pass
        return None


class LineReader:
    """Buffered, length-capped line reader over a socket.

    Splits on ``\\n`` (stripping a trailing ``\\r``), so pipelined commands
    sent in one TCP segment and commands split across segments are both
    framed correctly.  A line longer than *max_line* is returned truncated
    and the rest of it is discarded.
    """

    def __init__(self, sock, deadline: Deadline,
                 max_line: int = MAX_LINE_BYTES) -> None:
        self.sock = sock
        self.deadline = deadline
        self.max_line = max_line
        self._buf = bytearray()
        self._discarding = False

    def readline(self) -> bytes | None:
        """Return the next line without its terminator, or None on EOF."""
        while True:
            idx = self._buf.find(b"\n")
            if idx >= 0:
                line = bytes(self._buf[:min(idx, self.max_line)])
                del self._buf[:idx + 1]
                if self._discarding:
                    self._discarding = False
                    continue
                return line.rstrip(b"\r")
            if len(self._buf) > self.max_line:
                if self._discarding:
                    self._buf.clear()
                else:
                    line = bytes(self._buf[:self.max_line])
                    self._buf.clear()
                    self._discarding = True
                    return line.rstrip(b"\r")
            chunk = recv(self.sock, 4096, self.deadline)
            if not chunk:
                return None
            self._buf += chunk


def admit(client: socket.socket, addr: tuple, protocol: str,
          throttler, target: Callable, name: str = "") -> bool:
    """Apply the throttler to a freshly accepted connection and start its
    handler thread.

    Returns True if a handler thread was started.  On any failure the client
    socket is closed and the throttler slot released, so a failure here can
    never leak a socket or a slot.
    """
    tracked = False
    # Every connection counts towards port-scan detection, blocked or not.
    try:
        from services.protocols import scan_detector
        scan_detector.observe(addr[0], client.getsockname()[1], protocol)
    except Exception:
        logger.debug("scan detection skipped for %s", addr[0], exc_info=True)
    try:
        if throttler is not None:
            if throttler.is_blocked(addr[0], protocol):
                client.close()
                return False
            if not throttler.track_connect(addr[0], protocol):
                client.close()
                return False
            tracked = True
        # Accepted sockets are blocking (no timeout) regardless of the
        # listening socket; never leave one that way.
        client.settimeout(IDLE_TIMEOUT_SECONDS)
        threading.Thread(
            target=target, args=(client, addr), daemon=True,
            name=name or f"{protocol}-{addr[0]}",
        ).start()
        return True
    except Exception:
        logger.exception("Could not start %s handler for %s", protocol, addr[0])
        try:
            client.close()
        except OSError:
            pass
        if tracked:
            throttler.track_disconnect(addr[0])
        return False


def accept_loop(server_socket: socket.socket, stop_event: threading.Event,
                protocol: str, throttler, target: Callable) -> None:
    """Accept connections until *stop_event* is set.

    Unlike a bare ``while: accept()`` loop this survives every per-connection
    failure (including ``RuntimeError: can't start new thread`` and
    ``EMFILE``), only exiting when the listening socket itself is closed.
    """
    while not stop_event.is_set():
        try:
            client, addr = server_socket.accept()
        except socket.timeout:
            continue
        except OSError:
            if stop_event.is_set() or server_socket.fileno() == -1:
                break
            logger.exception("%s accept error", protocol)
            stop_event.wait(0.1)  # e.g. EMFILE: back off instead of spinning
            continue
        except Exception:
            logger.exception("%s accept error", protocol)
            continue
        admit(client, addr, protocol, throttler, target)


def bind_tcp(port: int, backlog: int = 128) -> socket.socket:
    """Create a listening TCP socket on all interfaces (raises OSError)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        # Windows: SO_REUSEADDR would let a second listener share the port
        # silently, hiding a port conflict.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(1.0)
    try:
        sock.bind(("0.0.0.0", port))
        sock.listen(backlog)
    except OSError:
        sock.close()
        raise
    return sock


def local_address(sock: socket.socket | None, configured: str = "") -> str:
    """The address the client actually connected to.

    Uses *configured* when set (e.g. a NAT deployment); otherwise the local
    end of the client's socket.  Never calls out to the internet, which would
    both announce the deployment and, on a LAN, advertise an address the
    attacker did not connect to.
    """
    if configured:
        return configured
    if sock is not None:
        try:
            addr = sock.getsockname()[0]
            if addr and addr != "0.0.0.0":
                return addr
        except OSError:
            pass
    return "127.0.0.1"


class _Watchdog:
    """One background thread that enforces absolute deadlines on sockets
    whose reads we cannot bound directly (http.server's rfile, paramiko).

    When a registered deadline passes the socket is shut down, which makes
    any blocked read in the handler thread return immediately.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._entries: dict[int, tuple[float, object]] = {}
        self._next_token = 0
        self._thread: threading.Thread | None = None

    def register(self, sock, seconds: float) -> int:
        with self._cond:
            self._next_token += 1
            token = self._next_token
            self._entries[token] = (time.monotonic() + seconds, sock)
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run, daemon=True, name="socket-watchdog")
                self._thread.start()
            self._cond.notify()
            return token

    def cancel(self, token: int) -> None:
        with self._cond:
            self._entries.pop(token, None)

    def _run(self) -> None:
        while True:
            with self._cond:
                now = time.monotonic()
                due = [t for t, (end, _) in self._entries.items() if end <= now]
                expired = [self._entries.pop(t)[1] for t in due]
                if not expired:
                    soonest = min((end for end, _ in self._entries.values()),
                                  default=now + 5)
                    self._cond.wait(max(0.05, min(5, soonest - now)))
                    continue
            for sock in expired:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass


watchdog = _Watchdog()


class RateLimiter:
    """Token-bucket rate limiter keyed by source network.

    Keys are bounded (LRU eviction), so spoofed sources cannot grow memory.
    """

    def __init__(self, rate: float, burst: float, max_keys: int = 4096,
                 prefix: int = 24) -> None:
        self.rate = rate
        self.burst = burst
        self.max_keys = max_keys
        self.prefix = prefix
        self._buckets: OrderedDict[str, list[float]] = OrderedDict()
        self._lock = threading.Lock()

    def _key(self, ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        prefix = self.prefix if addr.version == 4 else 64
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))

    def allow(self, ip: str) -> bool:
        key = self._key(ip)
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = [self.burst, now]
                self._buckets[key] = bucket
                if len(self._buckets) > self.max_keys:
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(key)
                tokens, last = bucket
                bucket[0] = min(self.burst, tokens + (now - last) * self.rate)
                bucket[1] = now
            if bucket[0] >= 1:
                bucket[0] -= 1
                return True
            return False
