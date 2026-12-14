"""Site analytics for admins, computed from the database (UTC days)."""
from collections import Counter
from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy import func, select

from server.db.database import Database
from server.db.models import AuditEntry, Extraction, Feedback, Job, JobItem, UsageDaily, User

PERIODS = (7, 30, 90)
SEVERITIES = ("Critical", "High", "Medium", "Low", "None")
# actions that show a person using the site, as opposed to failed sign-ins or admin changes to someone
ACTIVE_ACTIONS = ("login", "register", "report_created", "job_created", "api_key_created", "password_changed",
                  "two_factor_enabled", "two_factor_disabled", "feedback_approved", "feedback_rejected")


def start_of(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=timezone.utc)


def as_day(value) -> str:
    return value.isoformat() if isinstance(value, date) else str(value)[:10]


class AnalyticsService:

    def __init__(self, db: Database):
        self.db = db

    def report(self, days: int = 30) -> dict:
        days = days if days in PERIODS else 30
        today = datetime.now(timezone.utc).date()
        first = today - timedelta(days=days - 1)
        since = start_of(first)
        dates = [(first + timedelta(days=i)).isoformat() for i in range(days)]

        with self.db.session() as s:
            day_of = func.date(AuditEntry.at)

            extractions = {as_day(d): (int(n), float(sec)) for d, n, sec in s.execute(
                select(UsageDaily.day, func.sum(UsageDaily.extractions), func.sum(UsageDaily.seconds))
                .where(UsageDaily.day >= first).group_by(UsageDaily.day))}

            # a user is active on a day with an extraction or with an action of their own
            active = {}
            for d, user_id in s.execute(select(UsageDaily.day, UsageDaily.user_id)
                                        .where(UsageDaily.day >= first, UsageDaily.extractions > 0)):
                active.setdefault(as_day(d), set()).add(f"id:{user_id}")
            id_of = dict(s.execute(select(User.username, User.id)).all())
            for d, name in s.execute(select(day_of, AuditEntry.username).where(
                    AuditEntry.at >= since, AuditEntry.action.in_(ACTIVE_ACTIONS), AuditEntry.username.is_not(None))):
                active.setdefault(as_day(d), set()).add(f"id:{id_of[name]}" if name in id_of else f"name:{name}")

            per_action_day = {}
            for d, action, n in s.execute(select(day_of, AuditEntry.action, func.count())
                                          .where(AuditEntry.at >= since, AuditEntry.action.in_(("login", "login_failed", "register")))
                                          .group_by(day_of, AuditEntry.action)):
                per_action_day.setdefault(action, {})[as_day(d)] = n

            actions = [{"action": a, "count": n} for a, n in s.execute(
                select(AuditEntry.action, func.count()).where(AuditEntry.at >= since)
                .group_by(AuditEntry.action).order_by(func.count().desc()).limit(12))]

            top_users = []
            for name, n, sec, last in s.execute(
                    select(User.username, func.sum(UsageDaily.extractions), func.sum(UsageDaily.seconds), func.max(UsageDaily.day))
                    .join(UsageDaily, UsageDaily.user_id == User.id).where(UsageDaily.day >= first)
                    .group_by(User.username).order_by(func.sum(UsageDaily.extractions).desc()).limit(10)):
                top_users.append({"username": name, "extractions": int(n), "avg_seconds": round(sec / n, 2) if n else None,
                                  "last_day": as_day(last)})

            severity = dict(s.execute(select(Extraction.severity, func.count()).where(Extraction.created_at >= since)
                                      .group_by(Extraction.severity)).all())
            cwe = Counter(c for row in s.scalars(select(Extraction.cwe).where(Extraction.created_at >= since)) for c in row or [])
            sources = dict(s.execute(select(Extraction.source, func.count()).where(Extraction.created_at >= since)
                                     .group_by(Extraction.source)).all())

            users_total = s.scalar(select(func.count()).select_from(User))
            users_new = s.scalar(select(func.count()).select_from(User).where(User.created_at >= since))
            failed_24h = s.scalar(select(func.count()).select_from(AuditEntry).where(
                AuditEntry.action == "login_failed", AuditEntry.at >= datetime.now(timezone.utc) - timedelta(hours=24)))
            jobs = s.scalar(select(func.count()).select_from(Job).where(Job.created_at >= since))
            job_items = s.scalar(select(func.count()).select_from(JobItem).join(Job, JobItem.job_id == Job.id)
                                 .where(Job.created_at >= since))
            pending = s.scalar(select(func.count()).select_from(Feedback).where(Feedback.status == "pending"))

        def active_in(n: int) -> int:
            keys = set()
            for d in dates[-n:]:
                keys |= active.get(d, set())
            return len(keys)

        total_x = sum(n for n, _ in extractions.values())
        total_sec = sum(sec for _, sec in extractions.values())
        daily = [{
            "day": d,
            "extractions": extractions.get(d, (0, 0))[0],
            "active_users": len(active.get(d, ())),
            "logins": per_action_day.get("login", {}).get(d, 0),
            "failed_logins": per_action_day.get("login_failed", {}).get(d, 0),
            "registrations": per_action_day.get("register", {}).get(d, 0),
        } for d in dates]

        return {
            "days": days,
            "from": dates[0],
            "to": dates[-1],
            "totals": {
                "users": users_total,
                "new_users": users_new,
                "active_today": active_in(1),
                "active_7d": active_in(min(7, days)),
                "active_period": active_in(days),
                "extractions_today": daily[-1]["extractions"],
                "extractions": total_x,
                "avg_seconds": round(total_sec / total_x, 2) if total_x else None,
                "failed_logins_24h": failed_24h,
                "jobs": jobs,
                "job_items": job_items,
                "pending_reviews": pending,
            },
            "daily": daily,
            "actions": actions,
            "top_users": top_users,
            "severity": [{"severity": k, "count": severity.get(k, 0)} for k in SEVERITIES],
            "top_cwe": [{"cwe": k, "count": n} for k, n in cwe.most_common(8)],
            "sources": [{"source": k, "count": n} for k, n in sorted(sources.items(), key=lambda x: -x[1])],
        }
