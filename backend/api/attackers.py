"""
Attackers API blueprint -- paginated list of unique attacker IPs with
aggregated data.
"""

from flask import Blueprint, current_app, jsonify, request

from models import Event, IPGeoCache, db, _iso_utc
from utils.pagination import BadRequest, page_count, parse_pagination

attackers_bp = Blueprint("attackers", __name__)

# Blocked IPs considered when sorting by blocked status.  Blocks are held in
# memory by the throttler; this bounds the size of the SQL IN list.
MAX_BLOCKED_SORT_IPS = 500


def _blocked_by_ip() -> dict[str, list[dict]]:
    throttle_by_ip: dict[str, list[dict]] = {}
    throttler = getattr(current_app, "connection_throttler", None)
    if throttler is not None:
        for entry in throttler.get_all_blocked():
            throttle_by_ip.setdefault(entry["ip"], []).append({
                "protocol": entry["protocol"],
                "expires_in": entry["expires_in"],
            })
    return throttle_by_ip


def _geo_fields(geo: IPGeoCache | None) -> dict:
    return {
        "country": geo.country if geo else None,
        "country_code": geo.country_code if geo else None,
        "city": geo.city if geo else None,
        "org": geo.org if geo else None,
        "isp": geo.isp if geo else None,
        "lat": geo.lat if geo else None,
        "lon": geo.lon if geo else None,
    }


@attackers_bp.route("/api/attackers", methods=["GET"])
def list_attackers():
    """
    Paginated list of unique attacker IPs with aggregated data.

    Filtering, sorting and paging all happen in SQL; geo, protocol and
    throttle details are then fetched for the returned page only.

    Query params:
        page         (int)  default 1
        per_page     (int)  default 25, max 100
        protocol     (str)  filter by protocol
        country_code (str)  filter by country code
        search       (str)  IP substring match
        sort_by      (str)  'last_seen' (default) | 'count' | 'blocked'
    """
    try:
        page, per_page = parse_pagination(request.args, default_per_page=25, max_per_page=100)
    except BadRequest as exc:
        return exc.response()
    protocol = request.args.get("protocol")
    country_code = request.args.get("country_code")
    search = request.args.get("search")
    sort_by = request.args.get("sort_by", "last_seen")

    event_count = db.func.count(Event.id).label("event_count")
    last_seen = db.func.max(Event.timestamp).label("last_seen")
    first_seen = db.func.min(Event.timestamp).label("first_seen")

    grouped = db.session.query(Event.source_ip, event_count, last_seen, first_seen)
    if protocol:
        grouped = grouped.filter(Event.protocol == protocol)
    if search:
        grouped = grouped.filter(Event.source_ip.contains(search, autoescape=True))
    sensor_id = request.args.get("sensor_id")
    if sensor_id:
        # "local" = seen by this instance (sensor_id NULL)
        grouped = grouped.filter(Event.sensor_id.is_(None) if sensor_id == "local"
                                 else Event.sensor_id == sensor_id)
    if country_code:
        grouped = (
            grouped.join(IPGeoCache, IPGeoCache.ip == Event.source_ip)
            .filter(db.func.upper(IPGeoCache.country_code) == country_code.upper())
        )
    grouped = grouped.group_by(Event.source_ip)

    total = db.session.query(db.func.count()).select_from(grouped.subquery()).scalar() or 0

    throttle_by_ip = _blocked_by_ip()

    if sort_by == "blocked":
        blocked_ips = list(throttle_by_ip)[:MAX_BLOCKED_SORT_IPS]
        if blocked_ips:
            is_blocked = db.case((Event.source_ip.in_(blocked_ips), 1), else_=0)
            ordering = [is_blocked.desc(), last_seen.desc()]
        else:
            ordering = [last_seen.desc()]
    elif sort_by == "count":
        ordering = [event_count.desc(), Event.source_ip]
    else:
        ordering = [last_seen.desc(), Event.source_ip]

    rows = (
        grouped.order_by(*ordering)
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )

    page_ips = [row.source_ip for row in rows]
    geo_cache: dict[str, IPGeoCache] = {}
    ip_protocols: dict[str, list[str]] = {}
    if page_ips:
        geo_cache = {g.ip: g for g in IPGeoCache.query.filter(IPGeoCache.ip.in_(page_ips)).all()}
        protocol_query = (
            db.session.query(Event.source_ip, Event.protocol)
            .filter(Event.source_ip.in_(page_ips))
            .distinct()
        )
        if protocol:
            protocol_query = protocol_query.filter(Event.protocol == protocol)
        for ip, proto in protocol_query.all():
            ip_protocols.setdefault(ip, []).append(proto)

    items = []
    for row in rows:
        items.append({
            "ip": row.source_ip,
            "event_count": row.event_count,
            "first_seen": _iso_utc(row.first_seen),
            "last_seen": _iso_utc(row.last_seen),
            "protocols": sorted(ip_protocols.get(row.source_ip, [])),
            **_geo_fields(geo_cache.get(row.source_ip)),
            "throttled": throttle_by_ip.get(row.source_ip, []),
        })

    return jsonify({
        "items": items,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": page_count(total, per_page),
    })


@attackers_bp.route("/api/attackers/<path:ip>", methods=["GET"])
def get_attacker(ip: str):
    """Return aggregated data for a single attacker IP."""
    row = (
        db.session.query(
            Event.source_ip,
            db.func.count(Event.id).label("event_count"),
            db.func.max(Event.timestamp).label("last_seen"),
            db.func.min(Event.timestamp).label("first_seen"),
        )
        .filter(Event.source_ip == ip)
        .group_by(Event.source_ip)
        .first()
    )

    if row is None:
        return jsonify({"error": "not_found", "message": f"No events for IP {ip}"}), 404

    protocols = sorted(
        p
        for (p,) in db.session.query(Event.protocol)
        .filter(Event.source_ip == ip)
        .distinct()
        .all()
    )

    return jsonify({
        "ip": row.source_ip,
        "event_count": row.event_count,
        "first_seen": _iso_utc(row.first_seen),
        "last_seen": _iso_utc(row.last_seen),
        "protocols": protocols,
        **_geo_fields(db.session.get(IPGeoCache, ip)),
        "throttled": _blocked_by_ip().get(ip, []),
    })
