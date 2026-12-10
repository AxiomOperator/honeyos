"""
GeoIP lookup service using ip-api.com (free, no API key required).

Caches results in the ``ip_geo_cache`` table to avoid redundant lookups.

Honeypot handler threads never wait on the network: the event pipeline
reads the cache (:meth:`GeoIPService.lookup_cached`) and, on a miss, queues
the address (:meth:`GeoIPService.enqueue`).  One background worker does
the HTTP lookup, caches the result and fills in ``geolocation`` on the
events from that address still waiting for it.  Failed lookups are
remembered for ``NEGATIVE_TTL_SECONDS`` and a rate-limit reply (HTTP 429)
pauses the worker until ip-api's window resets.

Transport: ip-api.com's free tier is served over plain HTTP only; HTTPS
requires a paid key (``pro.ip-api.com``).  Set ``GEOIP_API_URL`` to an
HTTPS endpoint with a ``{ip}`` placeholder to use one.  Over plain HTTP the
attacker IPs being looked up are visible on the path to ip-api.com, and
results could be spoofed by an on-path attacker; they are display-only.
"""

import ipaddress
import json
import logging
import os
import queue
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from models import Event, IPGeoCache, db

logger = logging.getLogger(__name__)

_IP_API_URL = os.environ.get(
    "GEOIP_API_URL",
    "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as",
)

REQUEST_TIMEOUT_SECONDS = 3
NEGATIVE_TTL_SECONDS = 600
RATE_LIMIT_DEFAULT_BACKOFF = 60
_NEGATIVE_CACHE_MAX = 10_000
# Cached results older than this are dropped by prune_cache().
CACHE_MAX_AGE_DAYS = 90
# Addresses waiting for the background worker; more are dropped.
ASYNC_QUEUE_SIZE = 1000
# Events older than this are not back-filled when a lookup completes.
BACKFILL_WINDOW_HOURS = 24


def _is_private(ip: str) -> bool:
    """Return True if *ip* is not a globally routable address."""
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return True


class GeoIPService:
    """Look up geographic information for IP addresses."""

    # Shared across instances: failures and rate limits apply process-wide.
    _negative: dict[str, float] = {}
    _blocked_until: float = 0.0
    _lock = threading.Lock()

    # Background lookups (process-wide).
    _queue: queue.Queue = queue.Queue(maxsize=ASYNC_QUEUE_SIZE)
    _pending: set[str] = set()
    _worker: threading.Thread | None = None
    dropped = 0

    @classmethod
    def _reset_state(cls) -> None:
        """Clear in-memory failure state (tests)."""
        with cls._lock:
            cls._negative.clear()
            cls._blocked_until = 0.0
            cls._pending.clear()

    # ------------------------------------------------------------------
    # Non-blocking API for the event pipeline
    # ------------------------------------------------------------------

    def lookup_cached(self, ip: str) -> dict | None:
        """Return the cached geo dict for *ip* without any network I/O."""
        if _is_private(ip):
            return None
        cached = db.session.get(IPGeoCache, ip)
        return cached.to_dict() if cached is not None else None

    def enqueue(self, ip: str) -> bool:
        """Queue *ip* for a background lookup.  Returns False when skipped
        (private, recently failed, already pending, or queue full)."""
        if _is_private(ip) or self._should_skip_negative(ip):
            return False
        from flask import current_app

        try:
            app = current_app._get_current_object()
        except RuntimeError:
            return False
        cls = type(self)
        with cls._lock:
            if ip in cls._pending:
                return False
            try:
                cls._queue.put_nowait((app, ip))
            except queue.Full:
                cls.dropped += 1
                return False
            cls._pending.add(ip)
            if cls._worker is None or not cls._worker.is_alive():
                cls._worker = threading.Thread(target=cls._worker_loop, daemon=True,
                                               name="geoip-lookup")
                cls._worker.start()
        return True

    @classmethod
    def _should_skip_negative(cls, ip: str) -> bool:
        now = time.monotonic()
        with cls._lock:
            exp = cls._negative.get(ip)
            return exp is not None and exp > now

    @classmethod
    def wait_for_idle(cls, timeout: float = 5.0) -> bool:
        """Block until queued lookups are done (tests, shutdown)."""
        deadline = time.monotonic() + timeout
        while cls._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        return True

    @classmethod
    def _worker_loop(cls) -> None:
        service = cls()
        while True:
            app, ip = cls._queue.get()
            try:
                # Wait out a rate-limit pause instead of dropping the lookup.
                while True:
                    with cls._lock:
                        remaining = cls._blocked_until - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(remaining, 60))
                with app.app_context():
                    try:
                        geo = service.lookup(ip)
                        if geo:
                            backfill_events(ip, geo)
                    finally:
                        db.session.remove()
            except Exception:
                logger.exception("Background GeoIP lookup failed for %s", ip)
            finally:
                with cls._lock:
                    cls._pending.discard(ip)
                cls._queue.task_done()

    @classmethod
    def _remember_failure(cls, ip: str) -> None:
        with cls._lock:
            if len(cls._negative) >= _NEGATIVE_CACHE_MAX:
                now = time.monotonic()
                for key in [k for k, exp in cls._negative.items() if exp <= now]:
                    del cls._negative[key]
                if len(cls._negative) >= _NEGATIVE_CACHE_MAX:
                    cls._negative.clear()
            cls._negative[ip] = time.monotonic() + NEGATIVE_TTL_SECONDS

    @classmethod
    def _should_skip(cls, ip: str) -> bool:
        now = time.monotonic()
        with cls._lock:
            if now < cls._blocked_until:
                return True
            exp = cls._negative.get(ip)
            if exp is not None:
                if exp > now:
                    return True
                del cls._negative[ip]
        return False

    @classmethod
    def _rate_limited(cls, resp) -> None:
        try:
            backoff = int(resp.headers.get("X-Ttl", RATE_LIMIT_DEFAULT_BACKOFF))
        except (TypeError, ValueError):
            backoff = RATE_LIMIT_DEFAULT_BACKOFF
        backoff = max(1, min(backoff, 3600))
        with cls._lock:
            cls._blocked_until = time.monotonic() + backoff
        logger.warning("GeoIP rate-limited; pausing lookups for %ds", backoff)

    def lookup(self, ip: str) -> dict | None:
        """Return geo dict for *ip*, or ``None`` for private/failed lookups."""
        if _is_private(ip):
            return None

        # Check cache first
        cached = db.session.get(IPGeoCache, ip)
        if cached is not None:
            return cached.to_dict()

        if self._should_skip(ip):
            return None

        try:
            resp = requests.get(_IP_API_URL.format(ip=ip), timeout=REQUEST_TIMEOUT_SECONDS)
        except requests.RequestException:
            logger.warning("GeoIP request failed for %s", ip)
            self._remember_failure(ip)
            return None

        if resp.status_code == 429:
            self._rate_limited(resp)
            return None

        if resp.status_code != 200:
            logger.warning("GeoIP unexpected status %d for %s", resp.status_code, ip)
            self._remember_failure(ip)
            return None

        try:
            data = resp.json()
        except ValueError:
            logger.warning("GeoIP returned invalid JSON for %s", ip)
            self._remember_failure(ip)
            return None
        if not isinstance(data, dict) or data.get("status") != "success":
            logger.debug("GeoIP lookup failed for %s: %s", ip,
                         data.get("message") if isinstance(data, dict) else data)
            self._remember_failure(ip)
            return None

        # ip-api signals the remaining quota in X-Rl; stop before a 429.
        if resp.headers.get("X-Rl") == "0":
            self._rate_limited(resp)

        result = {
            "country": data.get("country"),
            "country_code": data.get("countryCode"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "isp": data.get("isp"),
            "org": data.get("org"),
            "asn": data.get("as"),
        }

        # Persist to cache.  merge() is an upsert, so two threads looking up
        # the same new IP do not collide; any failure is rolled back so the
        # caller's session stays usable.
        entry = IPGeoCache(ip=ip, looked_up_at=datetime.now(timezone.utc), **result)
        try:
            db.session.merge(entry)
            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.warning("GeoIP cache write failed for %s", ip, exc_info=True)

        return result


def backfill_events(ip: str, geo: dict) -> int:
    """Set ``geolocation`` on recent events from *ip* that have none."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=BACKFILL_WINDOW_HOURS)).replace(tzinfo=None)
    try:
        result = db.session.execute(
            db.update(Event)
            .where(Event.source_ip == ip, Event.geolocation.is_(None), Event.timestamp >= cutoff)
            .values(geolocation=json.dumps(geo))
            .execution_options(synchronize_session=False)
        )
        db.session.commit()
        return result.rowcount or 0
    except Exception:
        db.session.rollback()
        logger.warning("GeoIP back-fill failed for %s", ip, exc_info=True)
        return 0


def prune_cache(max_age_days: int = CACHE_MAX_AGE_DAYS, chunk: int = 500) -> int:
    """Delete cached lookups older than *max_age_days*.  Returns rows deleted.

    Rows are found with a read first and deleted by key in small chunks, so
    a run with nothing to prune takes no write lock (see retention).
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
    deleted = 0
    try:
        while True:
            ips = [row[0] for row in
                   db.session.query(IPGeoCache.ip)
                   .filter(IPGeoCache.looked_up_at < cutoff)
                   .limit(chunk)
                   .all()]
            db.session.commit()
            if not ips:
                break
            deleted += (
                IPGeoCache.query
                .filter(IPGeoCache.ip.in_(ips))
                .delete(synchronize_session=False)
            ) or 0
            db.session.commit()
            if len(ips) < chunk:
                break
    except Exception:
        db.session.rollback()
        logger.warning("GeoIP cache prune failed", exc_info=True)
    return deleted
