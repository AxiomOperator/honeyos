"""
GeoIP lookup service using ip-api.com (free, no API key required).

Caches results in the ``ip_geo_cache`` table to avoid redundant lookups.

Lookups run on honeypot handler threads, so failure handling keeps them
cheap: failed lookups are remembered for ``NEGATIVE_TTL_SECONDS`` and a
rate-limit reply (HTTP 429) pauses all lookups until ip-api's window
resets, instead of every event from an uncached IP paying a network
timeout.

Transport: ip-api.com's free tier is served over plain HTTP only; HTTPS
requires a paid key (``pro.ip-api.com``).  Set ``GEOIP_API_URL`` to an
HTTPS endpoint with a ``{ip}`` placeholder to use one.  Over plain HTTP the
attacker IPs being looked up are visible on the path to ip-api.com, and
results could be spoofed by an on-path attacker; they are display-only.
"""

import ipaddress
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from models import IPGeoCache, db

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

    @classmethod
    def _reset_state(cls) -> None:
        """Clear in-memory failure state (tests)."""
        with cls._lock:
            cls._negative.clear()
            cls._blocked_until = 0.0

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
