"""
ConnectionThrottler -- per-IP, per-protocol event counting with automatic
time-based blocking, plus concurrent connection limiting.

Two independent mechanisms:

1. **Event throttle**: After THROTTLE_EVENT_THRESHOLD events from a single IP
   on a single protocol *within one THROTTLE_BLOCK_SECONDS window*, block that
   (IP, protocol) pair for THROTTLE_BLOCK_SECONDS.  The count is windowed, so
   a slow scanner never accumulates its way into a block, and idle counters
   are evicted so the table cannot grow without bound.

2. **Connection limit**: If an IP holds >= MAX_CONNECTIONS_PER_IP concurrent
   connections (across all protocols), refuse just the new connection.  No
   block is created: blocking a scanner's parallel probes for an hour would
   blind the honeypot and show up in nmap as "tcpwrapped".

A global cap (MAX_TOTAL_CONNECTIONS) bounds concurrent handler threads.  When
it is hit, the optional ``on_global_cap`` callback is invoked (rate-limited)
so the refusal is recorded as an event rather than only logged.

Blocks are persisted to the ``throttle_blocks`` SQLite table so they survive
backend restarts.  The in-memory dict remains the hot-path for is_blocked()
checks (no DB queries on every connection).
"""

import logging
import threading
import time
from typing import Callable
from datetime import datetime, timedelta, timezone

from config import Config

logger = logging.getLogger(__name__)


class ConnectionThrottler:
    """Thread-safe in-memory connection throttler with DB persistence."""

    GLOBAL_CAP_NOTIFY_SECONDS = 60
    REFUSAL_LOG_SECONDS = 60

    def __init__(self, app=None) -> None:
        self._lock = threading.Lock()
        # (ip, protocol) -> [window_start_monotonic, event_count]
        self._counts: dict[tuple[str, str], list[float]] = {}
        self._last_evict = time.monotonic()
        # (ip, protocol) -> monotonic timestamp when the block expires
        self._blocked_until: dict[tuple[str, str], float] = {}
        # ip -> number of active (in-flight) connections
        self._active: dict[str, int] = {}
        # Global cap on total concurrent handler threads
        self._global_semaphore = threading.Semaphore(Config.MAX_TOTAL_CONNECTIONS)
        self._global_active = 0
        # Called as on_global_cap(ip, protocol, limit) when the global cap
        # refuses a connection; at most once per GLOBAL_CAP_NOTIFY_SECONDS.
        self.on_global_cap: Callable[[str, str, int], None] | None = None
        self.global_cap_refusals = 0
        # Connections refused by the per-IP limit (no block is created).
        self.per_ip_refusals = 0
        self._last_refusal_log: dict[str, float] = {}
        self._last_cap_notify = float("-inf")
        self._app = app
        if app is not None:
            self._load_from_db()

    # -----------------------------------------------------------------
    # DB persistence helpers
    # -----------------------------------------------------------------

    def _load_from_db(self) -> None:
        """On startup, restore active blocks from the database and create
        blocks for any (IP, protocol) pairs whose recent event volume already
        exceeds the threshold."""
        with self._app.app_context():
            from models import Event, ThrottleBlock, db

            # Use naive UTC for DB queries — SQLite stores naive datetimes
            # and SQLAlchemy's ORM evaluator will compare them in Python.
            now_naive = datetime.utcnow()
            now_mono = time.monotonic()

            # --- 1. Restore persisted blocks that haven't expired ----------
            blocks = ThrottleBlock.query.filter(
                ThrottleBlock.expires_at > now_naive
            ).all()
            for b in blocks:
                remaining = (b.expires_at - now_naive).total_seconds()
                self._blocked_until[(b.ip, b.protocol)] = now_mono + remaining

            # Clean up expired rows
            ThrottleBlock.query.filter(
                ThrottleBlock.expires_at <= now_naive
            ).delete()
            db.session.commit()

            if blocks:
                logger.info(
                    "Restored %d active throttle blocks from database",
                    len(blocks),
                )

            # --- 2. Scan recent events for IPs already over threshold ------
            # This catches attackers whose blocks were lost before DB
            # persistence was in place (e.g. first deployment, or blocks
            # created by the old in-memory-only code).
            threshold = Config.THROTTLE_EVENT_THRESHOLD
            duration = Config.THROTTLE_BLOCK_SECONDS
            cutoff = now_naive - timedelta(seconds=duration)

            high_volume = (
                db.session.query(
                    Event.source_ip,
                    Event.protocol,
                    db.func.count(Event.id),
                )
                .filter(Event.timestamp >= cutoff)
                .group_by(Event.source_ip, Event.protocol)
                .having(db.func.count(Event.id) >= threshold)
                .all()
            )

            new_blocks = 0
            newly_blocked: list[tuple[str, str]] = []
            for ip, protocol, _count in high_volume:
                key = (ip, protocol)
                if key not in self._blocked_until:
                    self._blocked_until[key] = now_mono + duration
                    expires_at = now_naive + timedelta(seconds=duration)
                    db.session.add(
                        ThrottleBlock(
                            ip=ip, protocol=protocol, expires_at=expires_at
                        )
                    )
                    newly_blocked.append((ip, protocol))
                    new_blocks += 1

            if new_blocks:
                db.session.commit()
                logger.info(
                    "Created %d throttle blocks from recent event history",
                    new_blocks,
                )

            db.session.commit()

    def _persist_block(self, ip: str, protocol: str, duration: int) -> None:
        """Upsert a throttle block row in the database."""
        if self._app is None:
            return
        try:
            with self._app.app_context():
                from models import ThrottleBlock, db

                expires_at = datetime.utcnow() + timedelta(seconds=duration)
                existing = ThrottleBlock.query.filter_by(
                    ip=ip, protocol=protocol
                ).first()
                if existing:
                    existing.expires_at = expires_at
                else:
                    db.session.add(
                        ThrottleBlock(
                            ip=ip, protocol=protocol, expires_at=expires_at
                        )
                    )
                db.session.commit()
        except Exception:
            logger.debug(
                "Failed to persist throttle block for %s/%s",
                ip,
                protocol,
                exc_info=True,
            )

    def _remove_block(self, ip: str, protocol: str) -> None:
        """Delete an expired throttle block row from the database."""
        if self._app is None:
            return
        try:
            with self._app.app_context():
                from models import ThrottleBlock, db

                ThrottleBlock.query.filter_by(ip=ip, protocol=protocol).delete()
                db.session.commit()
        except Exception:
            logger.debug(
                "Failed to remove throttle block for %s/%s",
                ip,
                protocol,
                exc_info=True,
            )

    # -----------------------------------------------------------------
    # Event-based throttle
    # -----------------------------------------------------------------

    def record_event(self, ip: str, protocol: str) -> None:
        """Count an event in the current window; block at the threshold."""
        key = (ip, protocol)
        persist = False
        duration = 0
        now = time.monotonic()
        window = Config.THROTTLE_BLOCK_SECONDS

        with self._lock:
            # If currently blocked, nothing to count
            if key in self._blocked_until:
                return

            entry = self._counts.get(key)
            if entry is None or now - entry[0] >= window:
                entry = [now, 0]
                self._counts[key] = entry
            entry[1] += 1
            count = int(entry[1])

            if count >= Config.THROTTLE_EVENT_THRESHOLD:
                duration = Config.THROTTLE_BLOCK_SECONDS
                self._blocked_until[key] = now + duration
                self._counts.pop(key, None)
                persist = True
                logger.warning(
                    "Throttle triggered: %s on %s after %d events — "
                    "blocked for %ds",
                    ip, protocol, count, duration,
                )

            self._evict_idle(now, window)

        if persist:
            self._persist_block(ip, protocol, duration)

    def _evict_idle(self, now: float, window: float) -> None:
        """Drop counters whose window has lapsed.  Caller holds the lock.
        Runs at most once a minute so the hot path stays O(1)."""
        if now - self._last_evict < 60:
            return
        self._last_evict = now
        stale = [k for k, (start, _) in self._counts.items()
                 if now - start >= window]
        for k in stale:
            del self._counts[k]

    def get_event_count(self, ip: str, protocol: str) -> int:
        """Events counted for (ip, protocol) in the current window."""
        with self._lock:
            entry = self._counts.get((ip, protocol))
            if entry is None:
                return 0
            if time.monotonic() - entry[0] >= Config.THROTTLE_BLOCK_SECONDS:
                return 0
            return int(entry[1])

    def is_blocked(self, ip: str, protocol: str) -> bool:
        """Return True if the IP is currently blocked on this protocol."""
        key = (ip, protocol)
        expired = False

        with self._lock:
            expires = self._blocked_until.get(key)
            if expires is None:
                return False

            if time.monotonic() >= expires:
                # Block expired — clean up and grant a fresh budget
                del self._blocked_until[key]
                self._counts.pop(key, None)
                expired = True
                logger.info(
                    "Throttle expired: %s on %s — connections allowed again",
                    ip, protocol,
                )

        if expired:
            self._remove_block(ip, protocol)
            return False

        return True

    # -----------------------------------------------------------------
    # Concurrent connection limiting
    # -----------------------------------------------------------------

    def track_connect(self, ip: str, protocol: str) -> bool:
        """Register a new connection.  Returns True if allowed, False if
        the IP has reached MAX_CONNECTIONS_PER_IP or the global cap has
        been reached.  Only that connection is refused; nothing is blocked.
        """
        # Global cap — non-blocking acquire
        if not self._global_semaphore.acquire(blocking=False):
            self._global_cap_hit(ip, protocol)
            return False

        limit = Config.MAX_CONNECTIONS_PER_IP
        allowed = True
        log_refusal = False
        now = time.monotonic()

        with self._lock:
            current = self._active.get(ip, 0)
            if current >= limit:
                # Refuse only this connection.  No long block: a scanner's
                # parallel probes would otherwise get every port blocked for
                # an hour, which both blinds the honeypot and shows up as
                # "tcpwrapped" in nmap -- a tell.  Floods are still handled
                # by the event-volume throttle.
                allowed = False
                self.per_ip_refusals += 1
                last = self._last_refusal_log.get(ip, 0.0)
                if now - last >= self.REFUSAL_LOG_SECONDS:
                    self._last_refusal_log[ip] = now
                    log_refusal = True
                if len(self._last_refusal_log) > 10_000:
                    self._last_refusal_log.clear()
            else:
                self._active[ip] = current + 1
                self._global_active += 1

        if not allowed:
            # Release the semaphore slot we acquired above
            self._global_semaphore.release()
            if log_refusal:
                logger.info(
                    "Connection limit: %s already has %d connections; "
                    "refusing an extra %s connection", ip, limit, protocol,
                )

        return allowed

    def _global_cap_hit(self, ip: str, protocol: str) -> None:
        """Record a refusal caused by the global cap and notify, rate-limited.

        A full global cap blinds every TCP honeypot, so it must be visible as
        more than a log line: the callback lets the owner record an event.
        """
        limit = Config.MAX_TOTAL_CONNECTIONS
        now = time.monotonic()
        with self._lock:
            self.global_cap_refusals += 1
            notify = now - self._last_cap_notify >= self.GLOBAL_CAP_NOTIFY_SECONDS
            if notify:
                self._last_cap_notify = now
        if not notify:
            return
        logger.warning(
            "Global connection limit (%d) reached — refusing %s on %s "
            "(%d refusals so far)",
            limit, ip, protocol, self.global_cap_refusals,
        )
        callback = self.on_global_cap
        if callback is not None:
            try:
                callback(ip, protocol, limit)
            except Exception:
                logger.exception("Global-cap callback failed")

    def track_disconnect(self, ip: str) -> None:
        """Unregister a connection when it closes."""
        with self._lock:
            current = self._active.get(ip, 0)
            if current <= 1:
                self._active.pop(ip, None)
            else:
                self._active[ip] = current - 1
            if current > 0:
                self._global_active -= 1
        if current > 0:
            self._global_semaphore.release()

    # -----------------------------------------------------------------
    # Query
    # -----------------------------------------------------------------

    def get_all_blocked(self) -> list[dict]:
        """Return all currently active blocks (pruning any that have expired).

        Each entry: ``{"ip": str, "protocol": str, "expires_in": int}``
        where ``expires_in`` is seconds remaining.
        """
        now = time.monotonic()
        result: list[dict] = []
        expired_keys: list[tuple[str, str]] = []

        with self._lock:
            for key, expires in self._blocked_until.items():
                if now >= expires:
                    expired_keys.append(key)
                else:
                    ip, protocol = key
                    result.append({
                        "ip": ip,
                        "protocol": protocol,
                        "expires_in": int(expires - now),
                    })

            for key in expired_keys:
                del self._blocked_until[key]
                self._counts.pop(key, None)

        for ip, protocol in expired_keys:
            self._remove_block(ip, protocol)

        return result

    def get_active_connections(self) -> dict[str, int]:
        """Return a snapshot of active connection counts per IP."""
        with self._lock:
            return dict(self._active)

    def get_global_active(self) -> int:
        """Return total active connections across all IPs."""
        with self._lock:
            return self._global_active
