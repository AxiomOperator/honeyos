"""
Incident grouping and internal-contact detection.

On a LAN deployment the strongest signal HoneyOS has is *any* contact from
an internal address: nothing legitimate talks to a honeypot.  This module

* classifies source addresses as internal (RFC 1918, CGNAT, link-local, ULA
  and ``INTERNAL_NETWORKS``, minus ``INTERNAL_IGNORE``),
* records when each internal source was first seen and decides when a
  "first internal contact" alert is due, and
* groups events from one source into incidents, escalating an incident's
  severity as the attack broadens.

Both trackers are keyed by (sensor, source IP): the same private address at
two sites is two different hosts.  The caller (``EventProcessor``) holds
:func:`lock_for` for the source while it attaches the event and commits, so
concurrent handler threads cannot open duplicate incidents or send the same
notification twice.  Nothing here commits.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from config import Config
from models import SEVERITY_ORDER, Incident, InternalContact, db
from utils.helpers import generate_id

logger = logging.getLogger(__name__)

# Event types that make an incident critical on their own.
CRITICAL_EVENT_TYPES = frozenset({
    "canarytoken_triggered",
    "honeytoken_used",
    "breadcrumb_used",
    "port_scan",
})

OPEN_STATUSES = ("open", "acknowledged")

_BUILTIN_INTERNAL = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",   # CGNAT
    "169.254.0.0/16",  # IPv4 link-local
    "fe80::/10",       # IPv6 link-local
    "fc00::/7",        # IPv6 unique local
))


def _setting(name: str, default):
    """Read a setting from Config, falling back when it is missing or of
    the wrong type (tests replace Config with mocks)."""
    value = getattr(Config, name, default)
    if isinstance(default, bool):
        return value if isinstance(value, bool) else default
    if isinstance(default, (int, float)) and not isinstance(default, bool):
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) else default
    if isinstance(default, str):
        return value if isinstance(value, str) else default
    return value


def severity_rank(severity: str | None) -> int:
    return SEVERITY_ORDER.get((severity or "").lower(), -1)


def max_severity(*severities: str | None) -> str:
    best = "low"
    for sev in severities:
        if sev and severity_rank(sev) > severity_rank(best):
            best = sev.lower()
    return best


def to_naive_utc(dt: datetime | None) -> datetime:
    """The database stores naive UTC; normalise for comparisons."""
    if dt is None:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


# ---------------------------------------------------------------------------
# Internal address classification
# ---------------------------------------------------------------------------

def _parse_networks(text: str) -> list:
    networks = []
    for item in (text or "").replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid network %r in internal-network settings", item)
    return networks


def docker_default_gateway(route_file: str = "/proc/net/route",
                           marker: str = "/.dockerenv") -> str | None:
    """Return the container's default gateway when running in Docker.

    Traffic from the Docker host itself (and anything the userland proxy
    relays) arrives from this address.
    """
    if not os.path.exists(marker):
        return None
    try:
        with open(route_file, encoding="ascii") as fh:
            next(fh, None)  # header
            for line in fh:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == "00000000":
                    raw = int(fields[2], 16)
                    return str(ipaddress.IPv4Address(raw.to_bytes(4, "little")))
    except (OSError, ValueError):
        return None
    return None


class InternalClassifier:
    """Decide whether a source address is on an internal network."""

    def __init__(self, extra_networks: str = "", ignore: str = "",
                 ignore_addresses: tuple[str, ...] = ()):
        self.internal = list(_BUILTIN_INTERNAL) + _parse_networks(extra_networks)
        self.ignore = _parse_networks(ignore) + _parse_networks(",".join(ignore_addresses))

    @staticmethod
    def _address(ip: str):
        try:
            addr = ipaddress.ip_address((ip or "").strip())
        except ValueError:
            return None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr

    def is_internal(self, ip: str) -> bool:
        addr = self._address(ip)
        if addr is None or addr.is_loopback or addr.is_unspecified:
            return False
        if any(addr.version == net.version and addr in net for net in self.ignore):
            return False
        return any(addr.version == net.version and addr in net for net in self.internal)


_classifier: InternalClassifier | None = None
_classifier_lock = threading.Lock()


def get_classifier() -> InternalClassifier:
    global _classifier
    with _classifier_lock:
        if _classifier is None:
            ignore_addresses: tuple[str, ...] = ()
            if _setting("INTERNAL_IGNORE_DOCKER_GATEWAY", True):
                gateway = docker_default_gateway()
                if gateway:
                    ignore_addresses = (gateway,)
                    logger.info("Ignoring Docker gateway %s for internal-contact alerts", gateway)
            _classifier = InternalClassifier(
                extra_networks=_setting("INTERNAL_NETWORKS", ""),
                ignore=_setting("INTERNAL_IGNORE", ""),
                ignore_addresses=ignore_addresses,
            )
        return _classifier


def reset_classifier() -> None:
    """Rebuild the classifier from settings on next use (tests, reconfig)."""
    global _classifier
    with _classifier_lock:
        _classifier = None


def is_internal(ip: str) -> bool:
    try:
        return get_classifier().is_internal(ip)
    except Exception:
        logger.exception("Internal-address check failed for %s", ip)
        return False


# ---------------------------------------------------------------------------
# Per-source locking
# ---------------------------------------------------------------------------

_STRIPES = tuple(threading.Lock() for _ in range(64))


def lock_for(sensor_id: str | None, ip: str) -> threading.Lock:
    """Lock serialising incident/contact updates for one source."""
    key = f"{sensor_id or 'local'}|{ip}".encode("utf-8", "replace")
    return _STRIPES[zlib.crc32(key) % len(_STRIPES)]


# ---------------------------------------------------------------------------
# Internal contact
# ---------------------------------------------------------------------------

@dataclass
class ContactResult:
    first_contact: bool
    alert_due: bool


def record_internal_contact(sensor_id: str | None, ip: str,
                            when: datetime | None = None) -> ContactResult:
    """Record contact from an internal source; decide whether to alert.

    Must be called with :func:`lock_for` held.  Claims the alert slot (sets
    ``last_alerted_at``) when one is due, so the caller must send it.
    """
    now = to_naive_utc(when)
    key = f"{sensor_id or 'local'}|{ip}"
    contact = db.session.get(InternalContact, key)
    first = contact is None
    if first:
        contact = InternalContact(key=key, source_ip=ip, sensor_id=sensor_id,
                                  first_seen=now, last_seen=now)
        db.session.add(contact)
    else:
        contact.last_seen = max(to_naive_utc(contact.last_seen), now)

    alert_due = False
    if _setting("INTERNAL_CONTACT_ALERTS", True):
        realert = timedelta(hours=_setting("INTERNAL_CONTACT_REALERT_HOURS", 24.0))
        last = contact.last_alerted_at
        if last is None or to_naive_utc(last) <= now - realert:
            contact.last_alerted_at = now
            alert_due = True
    return ContactResult(first_contact=first, alert_due=alert_due)


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

@dataclass
class IncidentChange:
    incident: Incident
    created: bool
    previous_severity: str | None
    # "incident_opened" / "incident_escalated" when a notification is due
    # (and already claimed via alerted_severity), else None.
    notify: str | None = None


def _event_floor(event) -> str:
    details = event.details
    if isinstance(details, str):
        try:
            details = json.loads(details)
        except (TypeError, ValueError):
            details = None
    honeytoken = isinstance(details, dict) and bool(details.get("honeytoken"))
    if honeytoken or event.event_type in CRITICAL_EVENT_TYPES:
        return "critical"
    return event.severity or "medium"


def _summary(incident: Incident, protocols: list[str], flags: set[str]) -> str:
    proto_text = ", ".join(p.upper() for p in protocols) or "unknown"
    n = incident.event_count or 0
    where = "internal host" if incident.is_internal else "source"
    text = f"{where.capitalize()} {incident.source_ip} touched {proto_text} ({n} event{'s' if n != 1 else ''})"
    if flags:
        text += " - " + ", ".join(sorted(flags))
    return text


def _flags_for(event) -> set[str]:
    flags: set[str] = set()
    details = event.details
    if isinstance(details, str):
        try:
            details = json.loads(details)
        except (TypeError, ValueError):
            details = None
    if isinstance(details, dict) and details.get("honeytoken"):
        flags.add("planted credentials used")
    if event.event_type == "canarytoken_triggered":
        flags.add("canary token triggered")
    if event.event_type == "port_scan":
        flags.add("port scan")
    if event.event_type == "authentication":
        flags.add("credentials tried")
    return flags


def attach_event(event, *, is_internal_source: bool = False) -> IncidentChange:
    """Attach *event* to its source's open incident, or open a new one.

    Must be called with :func:`lock_for` held and *event* added to the
    session.  Sets ``event.incident_id``; does not commit.
    """
    ts = to_naive_utc(event.timestamp)
    gap = timedelta(minutes=_setting("INCIDENT_GAP_MINUTES", 30))
    sensor_filter = (Incident.sensor_id.is_(None) if event.sensor_id is None
                     else Incident.sensor_id == event.sensor_id)

    incident = (
        Incident.query
        .filter(
            sensor_filter,
            Incident.source_ip == event.source_ip,
            Incident.status.in_(OPEN_STATUSES),
            Incident.last_seen >= ts - gap,
        )
        .order_by(Incident.last_seen.desc())
        .first()
    )

    created = incident is None
    previous = None if created else incident.severity
    if created:
        incident = Incident(
            id=generate_id(),
            source_ip=event.source_ip,
            sensor_id=event.sensor_id,
            status="open",
            severity=event.severity or "medium",
            first_seen=ts,
            last_seen=ts,
            event_count=0,
            protocols=json.dumps([]),
            is_internal=bool(is_internal_source),
        )
        db.session.add(incident)

    protocols = json.loads(incident.protocols or "[]")
    if event.protocol and event.protocol not in protocols:
        protocols.append(event.protocol)
    incident.protocols = json.dumps(protocols)
    incident.event_count = (incident.event_count or 0) + 1
    incident.last_seen = max(to_naive_utc(incident.last_seen), ts)
    incident.first_seen = min(to_naive_utc(incident.first_seen), ts)
    incident.is_internal = bool(incident.is_internal or is_internal_source)

    severity = max_severity(incident.severity, _event_floor(event))
    if len(protocols) >= 2:
        severity = max_severity(severity, "high")
    incident.severity = severity

    # Flags accumulate in the summary; recompute from the stored summary's
    # flags is unreliable, so keep them in the summary suffix by merging.
    existing_flags: set[str] = set()
    if incident.summary and " - " in incident.summary:
        existing_flags = {f.strip() for f in incident.summary.split(" - ", 1)[1].split(",") if f.strip()}
    incident.summary = _summary(incident, protocols, existing_flags | _flags_for(event))

    event.incident_id = incident.id

    change = IncidentChange(incident=incident, created=created, previous_severity=previous)

    if _setting("INCIDENT_ALERTS", True):
        threshold = severity_rank(_setting("INCIDENT_ALERT_MIN_SEVERITY", "low"))
        if severity_rank(severity) >= threshold and severity_rank(severity) > severity_rank(incident.alerted_severity):
            change.notify = "incident_opened" if incident.alerted_severity is None else "incident_escalated"
            incident.alerted_severity = severity
            if incident.status == "acknowledged" and change.notify == "incident_escalated":
                # An acknowledged incident that gets worse needs a fresh look.
                incident.status = "open"
                incident.acknowledged_at = None
                incident.acknowledged_by = None
    return change


def incident_notification(change: IncidentChange, event) -> dict:
    """Build the notification payload for an incident change."""
    inc = change.incident
    protocols = json.loads(inc.protocols or "[]")
    if change.notify == "incident_escalated":
        subject = (f"[HoneyOS] Incident escalated to {inc.severity}: {inc.source_ip}")
    else:
        subject = f"[HoneyOS] New incident ({inc.severity}): {inc.source_ip}"
    body = (
        f"{inc.summary}\n"
        f"Severity: {inc.severity}"
        + (f" (was {change.previous_severity})" if change.notify == "incident_escalated" and change.previous_severity else "")
        + "\n"
        f"Protocols: {', '.join(protocols)}\n"
        f"Events so far: {inc.event_count}\n"
        f"Latest event: {event.event_type} on {event.protocol}\n"
        f"First seen: {inc.first_seen}\n"
    )
    return {
        "kind": change.notify,
        "subject": subject,
        "body": body,
        "severity": inc.severity,
        "source_ip": inc.source_ip,
        "incident_id": inc.id,
        "event_id": event.id,
        "event_type": event.event_type,
        "protocol": event.protocol,
        "sensor_id": inc.sensor_id,
        "timestamp": to_naive_utc(event.timestamp).isoformat() + "Z",
    }


def internal_contact_notification(event, change: IncidentChange | None,
                                  result: ContactResult) -> dict:
    """Payload for a "first internal contact" alert."""
    first = "First contact" if result.first_contact else "Renewed contact"
    subject = f"[HoneyOS] {first} from internal host {event.source_ip}"
    body = (
        f"An internal address touched a honeypot. Nothing legitimate should.\n"
        f"Source: {event.source_ip}\n"
        f"Protocol: {event.protocol} (port {event.destination_port})\n"
        f"Event: {event.event_type}\n"
        f"Time: {to_naive_utc(event.timestamp).isoformat()}Z\n"
    )
    return {
        "kind": "internal_contact",
        "subject": subject,
        "body": body,
        "severity": "critical",
        "source_ip": event.source_ip,
        "incident_id": change.incident.id if change else None,
        "event_id": event.id,
        "event_type": event.event_type,
        "protocol": event.protocol,
        "sensor_id": event.sensor_id,
        "timestamp": to_naive_utc(event.timestamp).isoformat() + "Z",
    }
