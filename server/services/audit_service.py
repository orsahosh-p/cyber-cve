from sqlalchemy import select

from server.core.logging import request_id
from server.db.database import Database, iso, utcnow
from server.db.models import AuditEntry, User


class AuditService:
    """Append-only security log: entries are added, never changed."""

    def __init__(self, db: Database):
        self.db = db

    def log(self, action: str, user: str | None = None, ip: str | None = None, **details):
        with self.db.session() as s:
            user_id = s.scalar(select(User.id).where(User.username == user)) if user else None
            rid = request_id.get()
            s.add(AuditEntry(at=utcnow(), action=action, user_id=user_id, username=user, ip=ip,
                             request_id=None if rid == "-" else rid, details=details or None))

    def recent(self, limit: int = 200, user: str | None = None, action: str | None = None) -> list[dict]:
        query = select(AuditEntry).order_by(AuditEntry.at.desc(), AuditEntry.id.desc()).limit(limit)
        if user is not None:
            query = query.where(AuditEntry.username == user)
        if action is not None:
            query = query.where(AuditEntry.action == action)
        with self.db.session() as s:
            return [
                {"at": iso(e.at), "action": e.action, "user": e.username, "ip": e.ip,
                 **({"details": e.details} if e.details else {})}
                for e in s.scalars(query)
            ]

    def actions(self) -> list[str]:
        with self.db.session() as s:
            return sorted(s.scalars(select(AuditEntry.action).distinct()))
