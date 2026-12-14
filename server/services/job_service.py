from __future__ import annotations

import csv
import io
import logging
import queue
import secrets
import threading
import time
from typing import Callable

from sqlalchemy import func, select, update

from engine.exceptions import AppError, CVENotFoundError
from server.exceptions import ConflictError
from server.db.database import Database, iso, utcnow
from server.db.models import Job, JobItem, User

logger = logging.getLogger(__name__)

FIELDS = (
    "attack_vector", "attack_complexity", "privileges_required", "user_interaction", "scope",
    "confidentiality_impact", "integrity_impact", "availability_impact",
)


class JobService:
    """Batches of descriptions, processed one at a time by a background worker.

    The database is the source of truth; the in-memory queue only wakes the worker up. Jobs and items left
    queued or running by a stopped process are picked up again on start (one API process is assumed).
    """

    def __init__(self, db: Database, process: Callable[[str, str], dict], start: bool = True):
        self.db = db
        self.process = process
        self.queue = queue.Queue()
        self.worker = None

        with self.db.session() as s:
            s.execute(update(Job).where(Job.status == "running").values(status="queued"))
            s.execute(update(JobItem).where(JobItem.status == "running").values(status="queued", started_at=None))
            for job_id in s.scalars(select(Job.id).where(Job.status == "queued").order_by(Job.created_at)):
                self.queue.put(job_id)

        if start:
            self.start()

    def start(self):
        if self.worker is None or not self.worker.is_alive():
            self.worker = threading.Thread(target=self._run, name="jobs", daemon=True)
            self.worker.start()

    # ------------------------------------------------------------ reading

    @staticmethod
    def _items(session, job_id: str) -> list[dict]:
        rows = session.scalars(select(JobItem).where(JobItem.job_id == job_id).order_by(JobItem.position))
        return [{"description": i.description, "status": i.status, "result": i.result, "error": i.error,
                 "seconds": i.seconds} for i in rows]

    @staticmethod
    def _as_dict(job: Job, username: str, items: list[dict]) -> dict:
        return {"id": job.id, "username": username, "status": job.status, "created_at": iso(job.created_at),
                "finished_at": iso(job.finished_at), "items": items}

    def get(self, job_id: str) -> dict:
        with self.db.session() as s:
            row = s.execute(select(Job, User.username).join(User, Job.user_id == User.id)
                            .where(Job.id == job_id)).first()
            if not row:
                raise CVENotFoundError("Job not found")
            return self._as_dict(row[0], row[1], self._items(s, job_id))

    def for_user(self, username: str) -> list[dict]:
        with self.db.session() as s:
            rows = s.execute(select(Job, User.username).join(User, Job.user_id == User.id)
                             .where(User.username == username).order_by(Job.created_at.desc())).all()
            return [self._as_dict(job, name, self._items(s, job.id)) for job, name in rows]

    def list(self, username: str | None = None) -> list[dict]:
        query = (select(Job, User.username).join(User, Job.user_id == User.id).order_by(Job.created_at.desc()))
        if username is not None:
            query = query.where(User.username == username)
        with self.db.session() as s:
            rows = s.execute(query).all()
            counts = {}
            if rows:
                for job_id, status, n in s.execute(
                        select(JobItem.job_id, JobItem.status, func.count())
                        .where(JobItem.job_id.in_([job.id for job, _ in rows]))
                        .group_by(JobItem.job_id, JobItem.status)):
                    counts.setdefault(job_id, {})[status] = n
        return [self._summary(job.id, name, job.status, iso(job.created_at), iso(job.finished_at), counts.get(job.id, {}))
                for job, name in rows]

    @staticmethod
    def _summary(job_id, username, status, created_at, finished_at, counts: dict) -> dict:
        total = sum(counts.values())
        return {
            "id": job_id,
            "username": username,
            "status": status,
            "created_at": created_at,
            "finished_at": finished_at,
            "total": total,
            "done": counts.get("done", 0),
            "errors": counts.get("error", 0),
            "progress": round((counts.get("done", 0) + counts.get("error", 0)) / total, 3) if total else 1,
        }

    @classmethod
    def summary(cls, job: dict) -> dict:
        counts = {}
        for item in job["items"]:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return cls._summary(job["id"], job["username"], job["status"], job["created_at"], job["finished_at"], counts)

    # ------------------------------------------------------------ changing

    def create(self, username: str, descriptions: list[str]) -> dict:
        job_id = secrets.token_hex(8)
        with self.db.session() as s:
            user_id = s.scalar(select(User.id).where(User.username == username))
            if user_id is None:
                raise CVENotFoundError("User not found")
            s.add(Job(id=job_id, user_id=user_id, status="queued", created_at=utcnow()))
            s.flush()
            s.add_all(JobItem(job_id=job_id, position=i, description=d, status="queued")
                      for i, d in enumerate(descriptions))
        self.queue.put(job_id)
        return self.get(job_id)

    def cancel(self, job_id: str) -> dict:
        with self.db.session() as s:
            job = s.get(Job, job_id, with_for_update=True)
            if not job:
                raise CVENotFoundError("Job not found")
            if job.status in ("done", "cancelled"):
                raise ConflictError(f"Job is already {job.status}")
            job.status = "cancelled"
            job.finished_at = utcnow()
            s.execute(update(JobItem).where(JobItem.job_id == job_id, JobItem.status == "queued")
                      .values(status="cancelled"))
        return self.get(job_id)

    def forget(self, username: str) -> int:
        with self.db.session() as s:
            jobs = s.scalars(select(Job).join(User, Job.user_id == User.id).where(User.username == username)).all()
            for job in jobs:
                s.delete(job)
            return len(jobs)

    # ------------------------------------------------------------ worker

    def _run(self):
        while True:
            job_id = self.queue.get()
            try:
                self._process(job_id)
            except Exception:
                logger.exception("Job %s failed", job_id)
            finally:
                self.queue.task_done()

    def _claim(self, job_id: str) -> str | None:
        """Mark the job running if it is still queued; returns the owner's username."""
        with self.db.session() as s:
            claimed = s.execute(update(Job).where(Job.id == job_id, Job.status == "queued")
                                .values(status="running", started_at=func.coalesce(Job.started_at, utcnow())))
            if claimed.rowcount != 1:
                return None
            return s.scalar(select(User.username).join(Job, Job.user_id == User.id).where(Job.id == job_id))

    def _next_item(self, job_id: str) -> JobItem | None:
        with self.db.session() as s:
            if s.scalar(select(Job.status).where(Job.id == job_id)) != "running":
                return None
            item = s.scalar(select(JobItem).where(JobItem.job_id == job_id, JobItem.status == "queued")
                            .order_by(JobItem.position).limit(1).with_for_update(skip_locked=True))
            if item:
                item.status = "running"
                item.started_at = utcnow()
            return item

    def _process(self, job_id: str):
        username = self._claim(job_id)
        if username is None:
            return
        logger.info("Job %s started", job_id)

        while (item := self._next_item(job_id)) is not None:
            started = time.perf_counter()
            result, error, status = None, None, "done"
            try:
                result = self.process(item.description, username)
                result.pop("description", None)
            except AppError as e:
                error, status = str(e), "error"
            except Exception:
                logger.exception("Job %s item failed", job_id)
                error, status = "Internal error", "error"
            with self.db.session() as s:
                s.execute(update(JobItem).where(JobItem.job_id == job_id, JobItem.position == item.position)
                          .values(status=status, result=result, error=error,
                                  seconds=round(time.perf_counter() - started, 2)))

        with self.db.session() as s:
            s.execute(update(Job).where(Job.id == job_id, Job.status == "running")
                      .values(status="done", finished_at=utcnow()))
        logger.info("Job %s finished", job_id)

    def load(self) -> dict:
        with self.db.session() as s:
            counts = dict(s.execute(select(JobItem.status, func.count())
                                    .where(JobItem.status.in_(("queued", "running"))).group_by(JobItem.status)).all())
        return {"queued_items": counts.get("queued", 0), "running_items": counts.get("running", 0)}

    def wait(self, timeout: float = 10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.queue.unfinished_tasks == 0:
                return
            time.sleep(0.02)

    @staticmethod
    def to_csv(job: dict) -> str:
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["description", "cwe", "products", *FIELDS, "error"])
        for item in job["items"]:
            r = item["result"] or {}
            products = "; ".join(
                f"{p['vendor']}/{p['product']}" + (f" <= {p['version_end']}" if p.get("version_end") else "")
                for p in r.get("products", [])
            )
            writer.writerow([item["description"], " ".join(r.get("cwe", [])), products,
                             *(r.get(f) or "" for f in FIELDS), item["error"] or ""])
        return out.getvalue()
