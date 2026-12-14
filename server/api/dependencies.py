import time

from fastapi import Depends, Request

from engine.config import MODELS_NAME
from server.config import (
    ADMIN_PASSWORD,
    ADMIN_USERNAME,
    DATABASE_URL,
    LOGIN_LIMIT_PER_MINUTE,
    PUBLIC_URL,
    RATE_LIMIT_PER_MINUTE,
    REQUIRE_EMAIL_VERIFICATION,
    SECRET_KEY,
)
from server.exceptions import AuthError, ForbiddenError
from server.core.metrics import Metrics
from server.core.rate_limit import RateLimiter
from server.core.security import read_token
from server.services.audit_service import AuditService
from engine.cve_service import CVEService
from server.core.system import SystemMonitor
from server.db.database import Database
from server.services.analytics_service import AnalyticsService
from server.services.billing_service import BillingService
from server.services.email_service import EmailService
from server.services.feedback_service import FeedbackService
from server.services.history_service import HistoryService
from server.services.job_service import JobService
from engine.llm_service import LLMService
from engine.report_service import ReportService
from server.services.user_service import UserService

SESSION_COOKIE = "session"

db = Database(DATABASE_URL)
db.migrate()

llm_service = LLMService()
cve_service = CVEService()
user_service = UserService(db)
audit = AuditService(db)
feedback_service = FeedbackService(db)
history_service = HistoryService(db)
email_service = EmailService()
billing_service = BillingService(user_service)
report_service = ReportService(llm_service.knowledge)
metrics = Metrics()
extract_limiter = RateLimiter(RATE_LIMIT_PER_MINUTE)
login_limiter = RateLimiter(LOGIN_LIMIT_PER_MINUTE)

user_service.ensure_admin(ADMIN_USERNAME, ADMIN_PASSWORD)


def timed_extraction(description: str, username: str) -> tuple[dict, float]:
    started = time.perf_counter()
    result = llm_service.process(description)
    seconds = time.perf_counter() - started
    metrics.record_extraction(seconds)
    user_service.record_usage(username, seconds)
    return result, seconds


def run_extraction(description: str, username: str) -> dict:
    return timed_extraction(description, username)[0]


def extract_and_record(description: str, username: str, source: str, chat_id: int | None = None,
                       extra: dict | None = None) -> dict:
    """One extraction, kept in the history: a chat message or an API call."""
    result, seconds = timed_extraction(description, username)
    result.update(extra or {})
    ids = history_service.record(username, description, result, seconds, MODELS_NAME[-1], source,
                                 chat_id=chat_id, new_chat=source == "chat" and chat_id is None,
                                 title=(extra or {}).get("cve_id"))
    return {**result, **ids}


job_service = JobService(db, run_extraction)
analytics_service = AnalyticsService(db)
system_monitor = SystemMonitor(metrics, job_service)


def current_user(request: Request) -> dict:
    key = request.headers.get("X-API-Key")
    if key:
        user = user_service.by_api_key(key)
        if not user or user.get("disabled"):
            raise AuthError("Invalid API key")
        return user

    token = request.cookies.get(SESSION_COOKIE)
    data = read_token(token, SECRET_KEY) if token else None
    user = user_service.get(data["u"]) if data else None
    if not user or user["stamp"] != data.get("s") or user.get("disabled"):
        raise AuthError("Sign in first")
    return user


def require_admin(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise ForbiddenError("Admins only")
    return user


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def active_user(user: dict = Depends(current_user)) -> dict:
    """A signed-in user allowed to use the model: no temporary password, confirmed e-mail."""
    if user.get("must_change_password"):
        raise ForbiddenError("Change the temporary password on the Account page first")
    if REQUIRE_EMAIL_VERIFICATION and user["role"] != "admin":
        if not user.get("email"):
            raise ForbiddenError("Add an e-mail address on the Account page first")
        if not user.get("email_verified"):
            raise ForbiddenError("Confirm your e-mail address first: open the link we sent you")
    return user


def send_verification(username: str):
    email, token = user_service.verification_token(username)
    email_service.send(email, "Confirm your e-mail for cyber/cve",
                       f"Hi {username},\n\nconfirm your e-mail address to start using cyber/cve:\n"
                       f"{PUBLIC_URL}/auth/verify-email?token={token}\n\n"
                       "The link works once and expires in 48 hours. If you did not sign up, ignore this e-mail.\n")
