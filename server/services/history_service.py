from sqlalchemy import exists, func, select

from server.config import APP_VERSION
from engine.exceptions import CVENotFoundError
from server.db.database import Database, iso, utcnow
from server.db.models import Chat, Extraction, Feedback, User
from engine.report_service import cvss

TITLE_LENGTH = 120


class HistoryService:
    """Chats and the extractions made in them, kept until the user deletes them."""

    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def _user_id(session, username: str) -> int:
        user_id = session.scalar(select(User.id).where(User.username == username))
        if user_id is None:
            raise CVENotFoundError("User not found")
        return user_id

    @staticmethod
    def _own_chat(session, user_id: int, chat_id: int) -> Chat:
        chat = session.get(Chat, chat_id)
        if not chat or chat.user_id != user_id:
            raise CVENotFoundError("Chat not found")
        return chat

    @staticmethod
    def _chat(chat: Chat, count: int | None = None) -> dict:
        data = {"id": chat.id, "title": chat.title, "created_at": iso(chat.created_at), "updated_at": iso(chat.updated_at)}
        if count is not None:
            data["count"] = count
        return data

    def record(self, username: str, description: str, result: dict, seconds: float, model: str,
               source: str, chat_id: int | None = None, new_chat: bool = False, title: str | None = None) -> dict:
        """Store an extraction; with new_chat a chat titled after the description is started for it."""
        score = cvss(result)
        with self.db.session() as s:
            user_id = self._user_id(s, username)
            now = utcnow()
            chat = None
            if chat_id is not None:
                chat = self._own_chat(s, user_id, chat_id)
            elif new_chat:
                chat = Chat(user_id=user_id, title=" ".join((title or description).split())[:TITLE_LENGTH], created_at=now,
                            updated_at=now)
                s.add(chat)
                s.flush()
            if chat is not None:
                chat.updated_at = now
            context = result.get("context") or {}
            row = Extraction(
                user_id=user_id, chat_id=chat.id if chat else None, source=source, description=description,
                result={k: v for k, v in result.items() if k != "description"}, cwe=result.get("cwe") or [],
                score=score[0] if score else None, severity=score[1] if score else None,
                confidence=context.get("confidence"), model=model, app_version=APP_VERSION,
                seconds=round(seconds, 2), created_at=now,
            )
            s.add(row)
            s.flush()
            return {"extraction_id": row.id, "chat_id": row.chat_id}

    def chats(self, username: str, limit: int = 100) -> list[dict]:
        with self.db.session() as s:
            user_id = self._user_id(s, username)
            counts = (select(Extraction.chat_id, func.count().label("n")).where(Extraction.user_id == user_id)
                      .group_by(Extraction.chat_id).subquery())
            rows = s.execute(select(Chat, counts.c.n).outerjoin(counts, counts.c.chat_id == Chat.id)
                             .where(Chat.user_id == user_id).order_by(Chat.updated_at.desc()).limit(limit))
            return [self._chat(chat, n or 0) for chat, n in rows]

    def chat(self, username: str, chat_id: int) -> dict:
        with self.db.session() as s:
            user_id = self._user_id(s, username)
            chat = self._own_chat(s, user_id, chat_id)
            corrected = exists().where(Feedback.extraction_id == Extraction.id)
            rows = s.execute(select(Extraction, corrected).where(Extraction.chat_id == chat_id)
                             .order_by(Extraction.created_at, Extraction.id))
            messages = [
                {"id": e.id, "description": e.description, "data": {"description": e.description, **e.result},
                 "seconds": e.seconds, "created_at": iso(e.created_at), "feedback": bool(sent)}
                for e, sent in rows
            ]
            return {**self._chat(chat), "messages": messages}

    def rename(self, username: str, chat_id: int, title: str) -> dict:
        with self.db.session() as s:
            chat = self._own_chat(s, self._user_id(s, username), chat_id)
            chat.title = " ".join(title.split())[:TITLE_LENGTH] or chat.title
            return self._chat(chat)

    def delete_chat(self, username: str, chat_id: int):
        with self.db.session() as s:
            s.delete(self._own_chat(s, self._user_id(s, username), chat_id))

    def owns_extraction(self, username: str, extraction_id: int) -> bool:
        with self.db.session() as s:
            return s.scalar(select(Extraction.id).join(User, Extraction.user_id == User.id)
                            .where(Extraction.id == extraction_id, User.username == username)) is not None

    def export(self, username: str) -> list[dict]:
        with self.db.session() as s:
            user_id = self._user_id(s, username)
            rows = s.scalars(select(Extraction).where(Extraction.user_id == user_id).order_by(Extraction.created_at))
            return [{"id": e.id, "chat_id": e.chat_id, "source": e.source, "description": e.description,
                     "result": e.result, "created_at": iso(e.created_at)} for e in rows]

    def chat_exists(self, username: str, chat_id: int) -> bool:
        with self.db.session() as s:
            return s.scalar(select(Chat.id).join(User, Chat.user_id == User.id)
                            .where(Chat.id == chat_id, User.username == username)) is not None
