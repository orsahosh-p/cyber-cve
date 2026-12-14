"""Move accounts, corrections, jobs and the audit log from the old JSON files into the database.

    python -m scripts.import_json            # data/users/users.json and data/state/*
    python -m scripts.import_json --dry-run

Running it again skips what is already there. The JSON files are left in place; remove them once the
service works with the database.
"""
import argparse
import json
from datetime import date, datetime, timezone
from pathlib import Path

from sqlalchemy import select

from server.config import DATABASE_URL
from server.db.database import Database, utcnow
from server.db.models import ApiKey, AuditEntry, Feedback, Job, JobItem, UsageDaily, User


def parse_args():
    parser = argparse.ArgumentParser(description="Import the old JSON state into the database")
    parser.add_argument("--users", default="data/users/users.json")
    parser.add_argument("--state", default="data/state")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def when(value) -> datetime | None:
    """ISO strings and epoch seconds from the JSON files."""
    if value in (None, "", 0):
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def read(path: Path, default):
    if not path.exists():
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def import_users(s, users: dict) -> dict:
    ids, added = {}, 0
    for name, u in users.items():
        existing = s.scalar(select(User).where(User.username == name))
        if existing:
            ids[name] = existing.id
            continue
        user = User(username=name, role=u.get("role", "user"), password_hash=u["password"],
                    session_stamp=u.get("stamp") or "imported", disabled=bool(u.get("disabled")),
                    totp_secret=u.get("totp_secret"), totp_pending=u.get("totp_pending"),
                    failed_logins=u.get("failed_logins", 0), locked_until=when(u.get("locked_until")),
                    created_at=when(u.get("created_at")) or utcnow())
        s.add(user)
        s.flush()
        ids[name] = user.id
        added += 1
        if u.get("api_key"):
            s.add(ApiKey(user_id=user.id, key_hash=u["api_key"], created_at=when(u.get("api_key_created")) or utcnow(),
                         last_used_at=when(u.get("api_key_used"))))
        usage = u.get("usage") or {}
        if usage.get("requests"):
            last = when(usage.get("last_at"))
            day = date.fromisoformat(usage["day"]) if usage.get("day") else (last or user.created_at).date()
            s.add(UsageDaily(user_id=user.id, day=day, extractions=max(usage["requests"], usage.get("today", 0)),
                             seconds=usage.get("seconds", 0.0)))
    print(f"users: {added} added, {len(users) - added} already there")
    return ids


def import_feedback(s, items: dict, ids: dict):
    added = 0
    for item in items.values():
        if s.get(Feedback, item["id"]):
            continue
        s.add(Feedback(id=item["id"], user_id=ids.get(item["username"]), description=item["description"],
                       answer=item["answer"], original=item.get("original"), changed=item.get("changed") or [],
                       status=item["status"], reviewed_by=ids.get(item.get("reviewed_by")),
                       created_at=when(item["created_at"]), reviewed_at=when(item.get("reviewed_at"))))
        added += 1
    print(f"feedback: {added} added")


def import_jobs(s, directory: Path, ids: dict):
    added = skipped = 0
    for path in sorted(directory.glob("*.json")):
        job = read(path, None)
        if not job or s.get(Job, job["id"]):
            continue
        if job["username"] not in ids:
            skipped += 1
            continue
        status = "queued" if job["status"] == "running" else job["status"]
        s.add(Job(id=job["id"], user_id=ids[job["username"]], status=status, created_at=when(job["created_at"]),
                  finished_at=when(job.get("finished_at"))))
        s.flush()
        for position, item in enumerate(job["items"]):
            s.add(JobItem(job_id=job["id"], position=position, description=item["description"],
                          status="queued" if item["status"] == "running" else item["status"], result=item.get("result"),
                          error=item.get("error"), seconds=item.get("seconds")))
        added += 1
    print(f"jobs: {added} added, {skipped} without an owner skipped")


def import_audit(s, path: Path, ids: dict):
    if not path.exists():
        print("audit: no file")
        return
    if s.scalar(select(AuditEntry.id).limit(1)) is not None:
        print("audit: the database already has entries, skipped")
        return
    added = 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line)
            s.add(AuditEntry(at=when(e["at"]), action=e["action"], user_id=ids.get(e.get("user")),
                             username=e.get("user"), ip=e.get("ip"), details=e.get("details")))
            added += 1
    print(f"audit: {added} entries added")


def main():
    args = parse_args()
    db = Database(DATABASE_URL)
    db.migrate()
    state = Path(args.state)

    session = db.factory()
    try:
        ids = import_users(session, read(Path(args.users), {}))
        import_feedback(session, read(state / "feedback.json", {}), ids)
        import_jobs(session, state / "jobs", ids)
        import_audit(session, state / "audit.jsonl", ids)
        if args.dry_run:
            session.rollback()
            print("dry run: nothing saved")
        else:
            session.commit()
            print(f"saved to {db.url.render_as_string(hide_password=True)}")
    finally:
        session.close()


if __name__ == "__main__":
    main()
