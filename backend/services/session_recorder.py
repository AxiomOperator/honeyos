"""
SessionRecorder -- manages interactive session lifecycle and replay data.

Recording is attacker-driven, so it is bounded and batched:

* Keystrokes are buffered in memory and written in batches (every
  ``KEYSTROKE_FLUSH_COUNT`` keystrokes, every ``KEYSTROKE_FLUSH_SECONDS``,
  before each command and when the session ends) instead of one
  read-modify-write commit per byte.
* Each session keeps at most ``MAX_KEYSTROKES_PER_SESSION`` keystrokes,
  ``MAX_COMMANDS_PER_SESSION`` commands and ``MAX_FILE_TRANSFERS_PER_SESSION``
  transfers; command and output text is truncated.  Anything past a cap is
  dropped (and counted in the log), never allowed to grow the row unbounded.
* All writes to one session go through a per-session lock, so concurrent
  handlers sharing a session (e.g. MySQL's per-IP session) cannot lose each
  other's appends.
* Sessions opened by a live handler in this process are tracked; the reaper
  never closes or deletes them, and measures idleness from
  ``last_activity`` rather than ``start_time``.
"""

import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from models import Session, db
from utils.helpers import generate_id, parse_json_field

logger = logging.getLogger(__name__)

# Per-session caps -- attacker input must not grow a row without bound.
MAX_KEYSTROKES_PER_SESSION = 20_000
MAX_COMMANDS_PER_SESSION = 2_000
MAX_FILE_TRANSFERS_PER_SESSION = 500
MAX_COMMAND_CHARS = 4_096
MAX_OUTPUT_CHARS = 16_384
MAX_KEY_CHARS = 64

# Keystroke batching.
KEYSTROKE_FLUSH_COUNT = 256
KEYSTROKE_FLUSH_SECONDS = 5.0

# A live session whose handler has shown no activity for this long is
# treated as leaked (e.g. a handler thread that died without cleanup) and
# becomes eligible for reaping even though it is still registered.
LEAKED_HANDLER_SECONDS = 6 * 3600


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Callbacks run with ``Session.to_dict()`` after a session is completed
# (ended by its handler or reaped).  Used by sensor mode to send finished
# recordings to the central instance.  A failing sink never affects recording.
_session_sinks: list = []


def register_session_sink(callback) -> None:
    if callback not in _session_sinks:
        _session_sinks.append(callback)


def unregister_session_sink(callback) -> None:
    if callback in _session_sinks:
        _session_sinks.remove(callback)


def _notify_session_ended(session: Session) -> None:
    if not _session_sinks:
        return
    try:
        data = session.to_dict()
    except Exception:
        logger.exception("Could not serialise session %s for sinks", session.id)
        return
    for callback in list(_session_sinks):
        try:
            callback(data)
        except Exception:
            logger.exception("Session sink failed")


def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _iso(ts) -> str:
    return ts.isoformat() if isinstance(ts, datetime) else str(ts)


class _LiveSession:
    """In-memory state for a session with a live handler in this process."""

    __slots__ = ("lock", "pending_keys", "last_flush", "last_activity",
                 "keystrokes_stored", "dropped")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.pending_keys: list[dict] = []
        self.last_flush = time.monotonic()
        self.last_activity = time.monotonic()
        # Number of keystrokes already persisted; -1 means "not loaded yet".
        self.keystrokes_stored = -1
        self.dropped = 0


class SessionRecorder:
    """Create, update, and query interactive attacker sessions."""

    def __init__(self) -> None:
        self._live: dict[str, _LiveSession] = {}
        self._live_lock = threading.Lock()
        # Serialises get_or_start_session so two connections from the same
        # IP cannot both create a session.
        self._start_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Live-session bookkeeping
    # ------------------------------------------------------------------

    def _state(self, session_id: str, create: bool = True) -> _LiveSession | None:
        with self._live_lock:
            state = self._live.get(session_id)
            if state is None and create:
                state = _LiveSession()
                self._live[session_id] = state
            return state

    def _forget(self, session_id: str) -> None:
        with self._live_lock:
            self._live.pop(session_id, None)

    def is_live(self, session_id: str) -> bool:
        """Return True if a handler in this process has the session open."""
        with self._live_lock:
            return session_id in self._live

    def _live_ids_for_reaping(self) -> set[str]:
        """Live session ids that must not be reaped (not leaked)."""
        now = time.monotonic()
        with self._live_lock:
            return {
                sid for sid, st in self._live.items()
                if now - st.last_activity < LEAKED_HANDLER_SECONDS
            }

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def get_or_start_session(
        self, source_ip: str, protocol: str, max_idle_seconds: float = 300,
    ) -> tuple[Session, bool]:
        """Return an existing active session or create a new one.

        Returns ``(session, created)`` where *created* is True when a fresh
        session was started.  Active sessions idle for longer than
        *max_idle_seconds* (measured from their last activity) are ended
        before a new one is created.
        """
        with self._start_lock:
            cutoff = _utcnow() - timedelta(seconds=max_idle_seconds)
            session = (
                Session.query.filter(
                    Session.source_ip == source_ip,
                    Session.protocol == protocol,
                    Session.status == "active",
                )
                .order_by(Session.start_time.desc())
                .first()
            )
            if session:
                last = _aware(session.last_activity or session.start_time)
                if last and last >= cutoff:
                    self._state(session.id)
                    return session, False
                # Stale -- close it out and fall through to create a new one
                self.end_session(session.id)

            return self.start_session(source_ip, protocol), True

    def start_session(self, source_ip: str, protocol: str) -> Session:
        """Create and persist a new active session."""
        now = _utcnow()
        session = Session(
            id=generate_id(),
            source_ip=source_ip,
            protocol=protocol,
            start_time=now,
            last_activity=now,
            status="active",
            commands_count=0,
            keystrokes=json.dumps([]),
            commands=json.dumps([]),
            file_transfers=json.dumps([]),
        )
        db.session.add(session)
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.exception("Failed to start session for %s/%s", source_ip, protocol)
            raise
        state = self._state(session.id)
        state.keystrokes_stored = 0
        logger.info("Session %s started  ip=%s  proto=%s", session.id, source_ip, protocol)
        return session

    def end_session(self, session_id: str) -> Session | None:
        """Flush pending data, mark a session completed and set its duration.

        If the session recorded zero commands it is deleted instead --
        bare connections without meaningful interaction are noise.
        """
        state = self._state(session_id, create=False)
        try:
            if state is not None:
                with state.lock:
                    self._flush_keystrokes(session_id, state)
            session = db.session.get(Session, session_id)
        except Exception:
            db.session.rollback()
            logger.exception("end_session: failed to query session %s", session_id)
            self._forget(session_id)
            return None

        self._forget(session_id)

        if session is None:
            logger.warning("end_session called for unknown id %s", session_id)
            return None

        try:
            if (session.commands_count or 0) == 0:
                db.session.delete(session)
                db.session.commit()
                logger.debug("Session %s discarded (0 commands)", session_id)
                return None

            now = _utcnow()
            session.end_time = now
            session.last_activity = now
            session.status = "completed"
            start = _aware(session.start_time)
            session.duration_seconds = (now - start).total_seconds() if start else 0

            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.exception("end_session: failed to finalize session %s", session_id)
            return None

        if state is not None and state.dropped:
            logger.warning("Session %s: %d recording entries dropped at caps",
                           session_id, state.dropped)
        logger.info("Session %s ended  duration=%.1fs", session_id, session.duration_seconds)
        _notify_session_ended(session)
        return session

    # ------------------------------------------------------------------
    # Stale session cleanup
    # ------------------------------------------------------------------

    def reap_stale_sessions(self, max_age_seconds: int = 300) -> int:
        """Close 'active' sessions idle for more than *max_age_seconds*.

        Idleness is measured from ``last_activity`` (falling back to
        ``start_time`` for rows written before that column existed).
        Sessions with a live handler in this process are skipped.  Sessions
        with 0 commands are deleted; others are marked completed, with
        ``end_time`` set to their last activity.  Returns the number reaped.
        """
        cutoff = _utcnow() - timedelta(seconds=max_age_seconds)
        live = self._live_ids_for_reaping()
        stale = Session.query.filter(
            Session.status == "active",
            db.func.coalesce(Session.last_activity, Session.start_time) < cutoff,
        ).all()

        count = 0
        completed: list[Session] = []
        for session in stale:
            if session.id in live:
                continue
            if (session.commands_count or 0) == 0:
                db.session.delete(session)
            else:
                completed.append(session)
                start = _aware(session.start_time)
                end = _aware(session.last_activity) or start or cutoff
                session.status = "completed"
                session.end_time = end
                session.duration_seconds = (end - start).total_seconds() if start else 0
            self._forget(session.id)
            count += 1

        if count:
            try:
                db.session.commit()
            except Exception:
                db.session.rollback()
                logger.exception("Failed to reap stale sessions")
                return 0
            logger.info("Reaped %d stale active sessions (idle > %ds)", count, max_age_seconds)
            for session in completed:
                _notify_session_ended(session)

        return count

    # ------------------------------------------------------------------
    # Recording
    # ------------------------------------------------------------------

    def _flush_keystrokes(self, session_id: str, state: _LiveSession) -> bool:
        """Write buffered keystrokes.  Caller holds ``state.lock``.

        Commits only when there is something to write; returns False if the
        session no longer exists.
        """
        if not state.pending_keys:
            state.last_flush = time.monotonic()
            return True
        session = db.session.get(Session, session_id)
        if session is None:
            state.pending_keys.clear()
            return False
        keystrokes = parse_json_field(session.keystrokes) or []
        room = max(MAX_KEYSTROKES_PER_SESSION - len(keystrokes), 0)
        accepted = state.pending_keys[:room]
        state.dropped += len(state.pending_keys) - len(accepted)
        if accepted:
            keystrokes.extend(accepted)
            session.keystrokes = json.dumps(keystrokes)
            session.last_activity = _utcnow()
        state.keystrokes_stored = len(keystrokes)
        state.pending_keys.clear()
        state.last_flush = time.monotonic()
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        return True

    def record_keystroke(self, session_id: str, keystroke: str, timestamp: datetime | None = None) -> bool:
        """Buffer a keystroke entry; it is persisted in the next batch.

        Returns False if the session is unknown or the keystroke was dropped
        because the per-session cap was reached.
        """
        state = self._state(session_id)
        try:
            with state.lock:
                state.last_activity = time.monotonic()
                if state.keystrokes_stored < 0:
                    session = db.session.get(Session, session_id)
                    if session is None:
                        self._forget(session_id)
                        return False
                    state.keystrokes_stored = len(parse_json_field(session.keystrokes) or [])
                if state.keystrokes_stored + len(state.pending_keys) >= MAX_KEYSTROKES_PER_SESSION:
                    state.dropped += 1
                    return False
                state.pending_keys.append({
                    "key": str(keystroke)[:MAX_KEY_CHARS],
                    "timestamp": _iso(timestamp or _utcnow()),
                })
                if (len(state.pending_keys) >= KEYSTROKE_FLUSH_COUNT
                        or time.monotonic() - state.last_flush >= KEYSTROKE_FLUSH_SECONDS):
                    return self._flush_keystrokes(session_id, state)
                return True
        except Exception:
            db.session.rollback()
            logger.exception("Failed to record keystroke for session %s", session_id)
            return False

    def flush(self, session_id: str) -> bool:
        """Persist any buffered keystrokes for *session_id* now."""
        state = self._state(session_id, create=False)
        if state is None:
            return True
        try:
            with state.lock:
                return self._flush_keystrokes(session_id, state)
        except Exception:
            logger.exception("Failed to flush session %s", session_id)
            return False

    def record_command(self, session_id: str, command: str, timestamp: datetime | None = None, output: str | None = None) -> bool:
        """Append a command entry (with optional output) and bump the counter."""
        state = self._state(session_id)
        try:
            with state.lock:
                state.last_activity = time.monotonic()
                # Keep keystrokes and commands in order on disk.
                if not self._flush_keystrokes(session_id, state):
                    self._forget(session_id)
                    return False
                session = db.session.get(Session, session_id)
                if session is None:
                    self._forget(session_id)
                    return False

                commands = parse_json_field(session.commands) or []
                if len(commands) >= MAX_COMMANDS_PER_SESSION:
                    state.dropped += 1
                    return False
                entry: dict = {
                    "command": str(command)[:MAX_COMMAND_CHARS],
                    "timestamp": _iso(timestamp or _utcnow()),
                }
                if output is not None:
                    entry["output"] = str(output)[:MAX_OUTPUT_CHARS]
                commands.append(entry)
                session.commands = json.dumps(commands)
                session.commands_count = len(commands)
                session.last_activity = _utcnow()
                db.session.commit()
                return True
        except Exception:
            db.session.rollback()
            logger.exception("Failed to record command for session %s", session_id)
            return False

    def record_file_transfer(self, session_id: str, filename: str, direction: str, size: int = 0) -> bool:
        """Record a file transfer attempt."""
        state = self._state(session_id)
        try:
            with state.lock:
                state.last_activity = time.monotonic()
                session = db.session.get(Session, session_id)
                if session is None:
                    self._forget(session_id)
                    return False

                transfers = parse_json_field(session.file_transfers) or []
                if len(transfers) >= MAX_FILE_TRANSFERS_PER_SESSION:
                    state.dropped += 1
                    return False
                transfers.append({
                    "filename": str(filename)[:MAX_COMMAND_CHARS],
                    "direction": direction,
                    "size": size,
                    "timestamp": _utcnow().isoformat(),
                })
                session.file_transfers = json.dumps(transfers)
                session.last_activity = _utcnow()
                db.session.commit()
                return True
        except Exception:
            db.session.rollback()
            logger.exception("Failed to record file transfer for session %s", session_id)
            return False

    # ------------------------------------------------------------------
    # Replay
    # ------------------------------------------------------------------

    def get_replay_data(self, session_id: str) -> dict | None:
        """
        Build a replay-friendly structure for the frontend player.

        Returns a dict with metadata and a unified, time-sorted list of
        entries (keystrokes and commands interleaved).
        """
        session = db.session.get(Session, session_id)
        if session is None:
            return None

        keystrokes = parse_json_field(session.keystrokes) or []
        commands = parse_json_field(session.commands) or []

        # Build a unified timeline
        entries: list[dict] = []
        for ks in keystrokes:
            entries.append({
                "type": "keystroke",
                "data": ks.get("key", ""),
                "timestamp": ks.get("timestamp", ""),
            })
        for cmd in commands:
            entries.append({
                "type": "command",
                "data": cmd.get("command", ""),
                "timestamp": cmd.get("timestamp", ""),
            })

        # Sort by timestamp string (ISO-8601 sorts lexicographically)
        entries.sort(key=lambda e: e["timestamp"])

        return {
            "session_id": session.id,
            "source_ip": session.source_ip,
            "protocol": session.protocol,
            "start_time": session.start_time.isoformat() if session.start_time else None,
            "end_time": session.end_time.isoformat() if session.end_time else None,
            "duration_seconds": session.duration_seconds,
            "status": session.status,
            "entries": entries,
        }
