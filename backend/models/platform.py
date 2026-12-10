"""
Platform tables: breadcrumbs (plantable lures).

Kept out of ``models/__init__.py`` so the platform features can be added
without touching the core schema.  ``api/breadcrumbs.py`` imports this
module, which registers the table on ``db.metadata`` before ``create_app``
calls ``db.create_all()``; new installs and upgrades both get the table.
"""

import json
from datetime import datetime, timezone

from models import db
from utils.helpers import generate_id


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


class Breadcrumb(db.Model):
    """A lure file planted on a real machine, pointing at this honeypot.

    ``username`` and ``secret`` are random and unique to this breadcrumb, so
    seeing either one arrive on a honeypot says which planted copy leaked.
    """

    __tablename__ = "breadcrumbs"

    id = db.Column(db.String(36), primary_key=True, default=generate_id)
    type = db.Column(db.String(32), nullable=False)
    label = db.Column(db.String(200), nullable=False, default="")
    host = db.Column(db.String(255), nullable=False)
    username = db.Column(db.String(64), nullable=False, index=True)
    # Password, secret key, ... -- whatever the lure hands the attacker.
    secret = db.Column(db.String(128), nullable=False)
    # Extra strings that also identify this breadcrumb (e.g. an access key id).
    match_tokens = db.Column(db.Text, nullable=True)
    # JSON list of {"filename", "content"}; the first is the primary file.
    files = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=_utcnow)
    last_triggered_at = db.Column(db.DateTime, nullable=True)
    trigger_count = db.Column(db.Integer, nullable=False, default=0)

    def file_list(self) -> list[dict]:
        try:
            files = json.loads(self.files or "[]")
        except ValueError:
            return []
        return [f for f in files if isinstance(f, dict)]

    def tokens(self) -> list[str]:
        try:
            extra = json.loads(self.match_tokens or "[]")
        except ValueError:
            extra = []
        return [t for t in extra if isinstance(t, str) and t]

    def to_dict(self, include_content: bool = True) -> dict:
        files = self.file_list()
        data = {
            "id": self.id,
            "type": self.type,
            "label": self.label,
            "host": self.host,
            "username": self.username,
            "filename": files[0]["filename"] if files else None,
            "filenames": [f.get("filename") for f in files],
            "created_at": _iso(self.created_at),
            "last_triggered_at": _iso(self.last_triggered_at),
            "trigger_count": self.trigger_count or 0,
        }
        if include_content:
            data["content"] = files[0].get("content") if files else None
            data["files"] = files
        return data
