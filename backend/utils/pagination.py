"""
Request-argument validation shared by list endpoints.
"""

from datetime import datetime, timezone

from flask import jsonify

MAX_PER_PAGE = 200


class BadRequest(ValueError):
    """A query parameter failed validation; the message is client-facing."""

    def response(self):
        return jsonify({"error": "bad_request", "message": str(self)}), 400


def parse_int(args, name: str, default: int, *, minimum: int | None = None,
              maximum: int | None = None, clamp: bool = False) -> int:
    """Parse an integer query parameter.

    Non-integers raise :class:`BadRequest`.  Values below *minimum* raise;
    values above *maximum* raise, or are clamped when *clamp* is True.
    """
    raw = args.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise BadRequest(f"{name} must be an integer") from None
    if minimum is not None and value < minimum:
        raise BadRequest(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        if clamp:
            return maximum
        raise BadRequest(f"{name} must be <= {maximum}")
    return value


def parse_pagination(args, default_per_page: int = 50,
                     max_per_page: int = MAX_PER_PAGE) -> tuple[int, int]:
    """Return ``(page, per_page)`` from ``page`` and ``per_page``/``limit``.

    ``page`` must be >= 1 and ``per_page`` >= 1; ``per_page`` above
    *max_per_page* is clamped to it.
    """
    page = parse_int(args, "page", 1, minimum=1, maximum=1_000_000)
    name = "per_page" if args.get("per_page") not in (None, "") else "limit"
    per_page = parse_int(args, name, default_per_page, minimum=1,
                         maximum=max_per_page, clamp=True)
    return page, per_page


def page_count(total: int, per_page: int) -> int:
    return max((total + per_page - 1) // per_page, 1)


def parse_utc_datetime(value: str, name: str) -> datetime:
    """Parse an ISO-8601 timestamp into a naive UTC datetime.

    The database stores naive UTC, so an offset like ``+02:00`` is converted
    to UTC first instead of being silently dropped.  A trailing ``Z`` is
    accepted.
    """
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise BadRequest(f"{name} must be an ISO-8601 timestamp") from None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt
