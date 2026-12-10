"""
EventProcessor -- validates, enriches, persists events and triggers alerts.
"""

import json
import logging
from datetime import datetime, timedelta, timezone

from config import Config
from models import DailyStat, Event, Honeypot, Incident, Session, db
from services import deception, forwarder, incidents
from services.geoip import GeoIPService
from utils.helpers import generate_id, sanitize_input

logger = logging.getLogger(__name__)


class EventProcessor:
    """Central event ingestion pipeline."""

    def __init__(self, alert_service=None, connection_throttler=None):
        self.alert_service = alert_service
        self.connection_throttler = connection_throttler
        self.geoip_service = GeoIPService()

    # -----------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------

    def process_event(self, event_data: dict, *, sensor_id: str | None = None) -> Event | None:
        """
        Validate, enrich, persist an event and fire alert checks.

        Parameters
        ----------
        event_data : dict
            Raw event payload (must include at least event_type, protocol,
            source_ip, and destination_port).
        sensor_id : str | None
            Set for events received from a remote sensor (central mode).
            They skip the local throttle, honeypot counters and session
            correlation, which describe this instance only.

        Returns
        -------
        Event | None  The persisted ORM instance, or None if the IP is blocked.
        """
        # Honeytoken replay: planted credentials arriving on ANY protocol
        # means this source read the HTTP bait files -- the highest-confidence
        # signal the system can produce.  Checked before the throttle so an
        # attacker cannot get themselves blocked first and then use the
        # planted credentials unseen.
        details = event_data.get("details")
        honeytoken = False
        try:
            honeytoken = deception.check_event_for_honeytoken(
                details, event_data.get("raw_payload"))
        except Exception:
            logger.exception("Honeytoken check failed")
        if honeytoken:
            details = details if isinstance(details, dict) else {}
            details["honeytoken"] = True
            event_data["details"] = details
            event_data["severity"] = "critical"
            logger.warning(
                "HONEYTOKEN: planted credentials used by %s via %s",
                event_data.get("source_ip"), event_data.get("protocol"),
            )

        # Skip persistence for already-blocked IPs -- we have enough
        # evidence.  Still count them in daily stats so volume is tracked.
        # Honeytoken and canary hits are always persisted and alerted on.
        always_keep = honeytoken or event_data.get("event_type") == "canarytoken_triggered"
        if self.connection_throttler and not always_keep and sensor_id is None:
            ip = event_data.get("source_ip", "")
            protocol = event_data.get("protocol", "")
            if ip and protocol and self.connection_throttler.is_blocked(ip, protocol):
                self._increment_daily_stat(protocol, blocked=True)
                return None

        event = Event(
            id=event_data.get("id") or generate_id(),
            event_type=sanitize_input(event_data.get("event_type", "unknown")),
            protocol=sanitize_input(event_data.get("protocol", "unknown")),
            source_ip=event_data.get("source_ip", "0.0.0.0"),
            source_port=event_data.get("source_port"),
            destination_port=event_data.get("destination_port"),
            timestamp=event_data.get("timestamp") or datetime.now(timezone.utc),
            severity=event_data.get("severity", "medium"),
            details=json.dumps(event_data.get("details")) if event_data.get("details") else None,
            session_id=event_data.get("session_id"),
            user_agent=event_data.get("user_agent"),
            raw_payload=event_data.get("raw_payload"),
            geolocation=json.dumps(event_data.get("geolocation")) if event_data.get("geolocation") else None,
            sensor_id=sensor_id,
        )
        event.is_internal = incidents.is_internal(event.source_ip)

        # GeoIP enrichment: cache only on this thread; a miss is looked up in
        # the background (queued after the commit below, so the worker's
        # back-fill finds the stored row).
        geo_pending = False
        if Config.GEOIP_ENABLED and not event.geolocation:
            try:
                geo = self.geoip_service.lookup_cached(event.source_ip)
                if isinstance(geo, dict):
                    event.geolocation = json.dumps(geo)
                else:
                    geo_pending = True
            except Exception:
                db.session.rollback()
                logger.exception("GeoIP lookup failed for %s", event.source_ip)

        # Try to correlate with an existing session (local events only)
        if not event.session_id and sensor_id is None:
            session = self.correlate_session(event)
            if session:
                event.session_id = session.id

        # Group into an incident and record internal contact in the same
        # transaction as the event, under a per-source lock so concurrent
        # threads neither open duplicate incidents nor double-notify.
        change = None
        contact = None
        with incidents.lock_for(sensor_id, event.source_ip):
            try:
                db.session.add(event)
                try:
                    change = incidents.attach_event(event, is_internal_source=event.is_internal)
                    if event.is_internal:
                        contact = incidents.record_internal_contact(
                            sensor_id, event.source_ip, event.timestamp)
                except Exception:
                    # Incident bookkeeping must never cost the event itself:
                    # drop whatever it half-built and store the event alone.
                    logger.exception("Incident tracking failed for event %s", event.id)
                    db.session.rollback()
                    event.incident_id = None
                    db.session.add(event)
                    change = contact = None

                if sensor_id is None:
                    # Update honeypot interaction stats with a single UPDATE so
                    # concurrent handler threads cannot lose increments.
                    db.session.execute(
                        db.update(Honeypot)
                        .where(Honeypot.protocol == event.protocol)
                        .values(
                            total_interactions=db.func.coalesce(Honeypot.total_interactions, 0) + 1,
                            last_activity=event.timestamp,
                        )
                        .execution_options(synchronize_session=False)
                    )
                db.session.commit()
            except Exception:
                db.session.rollback()
                logger.exception("Failed to persist event %s", event.id)
                raise

        # Increment real-time daily stats
        self._increment_daily_stat(
            event.protocol,
            event_type=event.event_type,
            severity=event.severity,
        )

        # Record for connection throttling (after successful commit)
        if self.connection_throttler and sensor_id is None:
            self.connection_throttler.record_event(event.source_ip, event.protocol)

        logger.info(
            "Event %s persisted  type=%s  src=%s  port=%s",
            event.id,
            event.event_type,
            event.source_ip,
            event.destination_port,
        )

        # Trigger alert evaluation asynchronously-safe (we are still in
        # request context so this is fine for the SQLite case).
        if self.alert_service:
            try:
                self.alert_service.check_conditions(event)
            except Exception:
                logger.exception("Alert check failed for event %s", event.id)
            self._send_builtin_notifications(event, change, contact)

        # Hand the stored event to forwarding outputs / the sensor link.
        if forwarder.has_sinks():
            try:
                forwarder.publish(event.to_dict())
            except Exception:
                logger.exception("Publishing event %s failed", event.id)

        if geo_pending:
            try:
                self.geoip_service.enqueue(event.source_ip)
            except Exception:
                logger.exception("Could not queue GeoIP lookup for %s", event.source_ip)

        return event

    def _send_builtin_notifications(self, event: Event, change, contact) -> None:
        """First-internal-contact and incident notifications.

        Both were claimed inside the event's transaction, so exactly one
        thread gets here for each.  When one event both opens an incident
        and is a first internal contact, a single (internal contact)
        notification covers both.
        """
        notify = getattr(self.alert_service, "notify", None)
        if notify is None:
            return
        try:
            sent_contact = False
            if contact is not None and contact.alert_due:
                notify(incidents.internal_contact_notification(event, change, contact))
                sent_contact = True
            if change is not None and change.notify:
                # The contact alert already announces a brand-new incident;
                # an escalation is news either way.
                if not (sent_contact and change.notify == "incident_opened"):
                    notify(incidents.incident_notification(change, event))
        except Exception:
            logger.exception("Built-in notification failed for event %s", event.id)

    # -----------------------------------------------------------------
    # Session correlation
    # -----------------------------------------------------------------

    def correlate_session(self, event: Event) -> Session | None:
        """
        Look for an active session that matches the event's source_ip and
        protocol.  If found, return it so the event can be linked.
        """
        session = (
            Session.query.filter_by(
                source_ip=event.source_ip,
                protocol=event.protocol,
                status="active",
            )
            .order_by(Session.start_time.desc())
            .first()
        )
        return session

    # -----------------------------------------------------------------
    # Threat level
    # -----------------------------------------------------------------

    def get_threat_level(self) -> dict:
        """
        Calculate a threat-level indicator based on recent activity.

        The score prioritises *breadth* and *intent* over raw volume:
        - Multiple unique source IPs (breadth of attack)
        - IPs probing 2+ distinct protocols (reconnaissance)
        - High-severity events capped per-IP (one bot can't dominate)
        - Total event volume with logarithmic scaling (diminishing returns)

        Returns a dict with ``level`` (low / medium / high / critical) and
        ``score`` (0-100).
        """
        import math

        now = datetime.now(timezone.utc)
        one_hour_ago = now - timedelta(hours=1)

        # Single scan for volume and unique IPs
        stats = db.session.query(
            db.func.count(Event.id),
            db.func.count(db.distinct(Event.source_ip)),
        ).filter(Event.timestamp >= one_hour_ago).first()

        recent_count = stats[0] or 0
        unique_ips = stats[1] or 0

        # Recon signal: count IPs that probed 2+ distinct protocols.
        # A single IP scanning SSH, FTP, and MySQL is reconnaissance;
        # nine different IPs each hitting one protocol is not.
        recon_ips = (
            db.session.query(db.func.count())
            .select_from(
                db.session.query(Event.source_ip)
                .filter(Event.timestamp >= one_hour_ago)
                .group_by(Event.source_ip)
                .having(db.func.count(db.distinct(Event.protocol)) >= 2)
                .subquery()
            )
            .scalar()
        ) or 0

        # High-severity events capped at 5 per source IP so a single bot
        # brute-forcing one service can't push us to critical on its own.
        high_sev_by_ip = (
            db.session.query(
                db.func.min(db.func.count(), 5).label("capped"),
            )
            .filter(
                Event.timestamp >= one_hour_ago,
                Event.severity.in_(["high", "critical"]),
            )
            .group_by(Event.source_ip)
            .all()
        )
        capped_high_sev = sum(row.capped for row in high_sev_by_ip)

        # Scoring components:
        #   volume  : log2(events+1) * 2       — 100 events ≈ 13 pts, 1000 ≈ 20
        #   breadth : sqrt(unique_ips) * 4     — diminishing returns per IP
        #   recon   : sqrt(recon_ips) * 5      — IPs scanning 2+ protocols
        #   severity: sqrt(capped_high_sev) * 3 — diminishing returns on severity
        volume_score = math.log2(recent_count + 1) * 2
        breadth_score = math.sqrt(unique_ips) * 4
        recon_score = math.sqrt(recon_ips) * 5
        severity_score = math.sqrt(capped_high_sev) * 3

        score = min(100, int(volume_score + breadth_score + recon_score + severity_score))

        # Thresholds:
        #   2 IPs, 0 recon, low sev, 5 events          → ~14 (low)
        #   8 IPs, 3 recon, 27 events, some sev         → ~42 (medium)
        #   30 IPs, 10 recon, 500 events, high sev      → ~70 (high)
        #   50+ IPs, 20+ recon, 1000+ events             → ~90 (critical)
        if score >= 80:
            level = "critical"
        elif score >= 50:
            level = "high"
        elif score >= 20:
            level = "medium"
        else:
            level = "low"

        # An unacknowledged open incident active in the last 24 hours sets a
        # floor: one LAN machine walking through the honeypots is the case
        # that matters most, and it is too little traffic for the score.
        # Acknowledging the incident removes the floor.
        order = ["low", "medium", "high", "critical"]
        open_severities = {
            row[0] for row in db.session.query(Incident.severity)
            .filter(Incident.status == "open",
                    Incident.last_seen >= now - timedelta(hours=24))
            .distinct()
        }
        incident_level = max((s for s in open_severities if s in order),
                             key=order.index, default="low")
        if order.index(incident_level) > order.index(level):
            level = incident_level

        return {
            "level": level,
            "score": score,
            "incident_level": incident_level,
            "recent_events": recent_count,
            "high_severity_events": capped_high_sev,
            "unique_attackers": unique_ips,
            "recon_ips": recon_ips,
        }

    # -----------------------------------------------------------------
    # Real-time daily stats
    # -----------------------------------------------------------------

    @staticmethod
    def _increment_daily_stat(
        protocol: str,
        *,
        event_type: str | None = None,
        severity: str | None = None,
        blocked: bool = False,
    ) -> None:
        """Atomically increment today's DailyStat counters for a protocol.

        Uses INSERT ... ON CONFLICT DO UPDATE so concurrent threads are safe
        under SQLite WAL mode.
        """
        today = datetime.now(timezone.utc).date()

        # Determine which counters to bump
        total_inc = 0 if blocked else 1
        conn_inc = 1 if (not blocked and event_type == "connection") else 0
        auth_inc = 1 if (not blocked and event_type == "authentication") else 0
        high_inc = 1 if (not blocked and severity in ("high", "critical")) else 0
        blocked_inc = 1 if blocked else 0

        upsert = db.text("""
            INSERT INTO daily_stats (id, date, protocol, total_events, connection_events,
                                     auth_events, high_severity_events, blocked_events)
            VALUES (:id, :date, :protocol, :total, :conn, :auth, :high_sev, :blocked)
            ON CONFLICT (date, protocol) DO UPDATE SET
                total_events = daily_stats.total_events + excluded.total_events,
                connection_events = daily_stats.connection_events + excluded.connection_events,
                auth_events = daily_stats.auth_events + excluded.auth_events,
                high_severity_events = daily_stats.high_severity_events + excluded.high_severity_events,
                blocked_events = daily_stats.blocked_events + excluded.blocked_events
        """)

        try:
            db.session.execute(upsert, {
                "id": generate_id(),
                "date": today.isoformat(),
                "protocol": protocol,
                "total": total_inc,
                "conn": conn_inc,
                "auth": auth_inc,
                "high_sev": high_inc,
                "blocked": blocked_inc,
            })
            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.debug("Failed to increment daily stat", exc_info=True)
