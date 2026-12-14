import secrets

from sqlalchemy import delete, select
from sqlalchemy.orm import aliased

from engine.exceptions import CVENotFoundError
from server.exceptions import ConflictError
from server.db.database import Database, iso, utcnow
from server.db.models import Feedback, User

STATUSES = ("pending", "approved", "rejected")

Author = aliased(User)
Reviewer = aliased(User)


class FeedbackService:

    def __init__(self, db: Database):
        self.db = db

    def _query(self):
        return (select(Feedback, Author.username, Reviewer.username)
                .outerjoin(Author, Feedback.user_id == Author.id)
                .outerjoin(Reviewer, Feedback.reviewed_by == Reviewer.id))

    @staticmethod
    def _as_dict(item: Feedback, author: str | None, reviewer: str | None) -> dict:
        return {
            "id": item.id,
            "username": author or "deleted",
            "extraction_id": item.extraction_id,
            "description": item.description,
            "answer": item.answer,
            "original": item.original,
            "changed": item.changed,
            "status": item.status,
            "created_at": iso(item.created_at),
            "reviewed_by": reviewer,
            "reviewed_at": iso(item.reviewed_at),
        }

    def submit(self, username: str, description: str, answer: dict, original: dict | None,
               extraction_id: int | None = None) -> dict:
        changed = sorted(key for key in answer if original is None or answer[key] != original.get(key))
        with self.db.session() as s:
            user_id = s.scalar(select(User.id).where(User.username == username))
            item = Feedback(id=secrets.token_hex(6), user_id=user_id, extraction_id=extraction_id,
                            description=description, answer=answer, original=original, changed=changed,
                            status="pending", created_at=utcnow())
            s.add(item)
        return self.get(item.id)

    def list(self, status: str | None = None, username: str | None = None) -> list[dict]:
        query = self._query().order_by(Feedback.created_at.desc())
        if status is not None:
            query = query.where(Feedback.status == status)
        if username is not None:
            query = query.where(Author.username == username)
        with self.db.session() as s:
            return [self._as_dict(*row) for row in s.execute(query)]

    def get(self, item_id: str) -> dict:
        with self.db.session() as s:
            row = s.execute(self._query().where(Feedback.id == item_id)).first()
        if not row:
            raise CVENotFoundError("Feedback not found")
        return self._as_dict(*row)

    def review(self, item_id: str, status: str, reviewer: str) -> dict:
        with self.db.session() as s:
            item = s.get(Feedback, item_id, with_for_update=True)
            if not item:
                raise CVENotFoundError("Feedback not found")
            if item.status != "pending":
                raise ConflictError(f"Feedback is already {item.status}")
            item.status = status
            item.reviewed_by = s.scalar(select(User.id).where(User.username == reviewer))
            item.reviewed_at = utcnow()
        return self.get(item_id)

    def forget(self, username: str):
        """Before an account is deleted: pending corrections go, reviewed ones stay without an author."""
        with self.db.session() as s:
            user_id = s.scalar(select(User.id).where(User.username == username))
            if user_id is None:
                return
            s.execute(delete(Feedback).where(Feedback.user_id == user_id, Feedback.status == "pending"))

    @staticmethod
    def example(item: dict) -> dict:
        return {"cve_id": f"FEEDBACK-{item['id']}", "description": item["description"], "answer": item["answer"]}
