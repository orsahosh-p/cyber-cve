import hashlib
import logging
import math
import re
import secrets
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from server.config import (
    DAILY_QUOTA,
    LOCKOUT_MINUTES,
    LOGIN_ATTEMPTS,
    MIN_PASSWORD_LENGTH,
    PRO_DAILY_QUOTA,
    PRO_PRICE,
    RESET_MINUTES,
    VERIFY_HOURS,
)
from engine.exceptions import CVENotFoundError, InvalidInputError
from server.exceptions import (
    AuthError,
    ConflictError,
    ForbiddenError,
    QuotaExceededError,
    RateLimitError,
    TwoFactorRequired,
)
from server.core.security import (
    hash_key,
    hash_password,
    new_api_key,
    new_totp_secret,
    totp_step,
    totp_uri,
    verify_password,
)
from server.db.database import Database, aware, iso, utcnow
from server.db.models import ApiKey, EmailToken, UsageDaily, User

logger = logging.getLogger(__name__)

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s.]{2,}$")
ROLES = ("user", "admin")
PLANS = ("free", "pro")
KEY_TOUCH_SECONDS = 60
# a short list of the most used passwords; length and the username check do the rest
COMMON_PASSWORDS = {
    "password", "password1", "password12", "password123", "1234567890", "12345678910", "qwertyuiop", "qwerty1234",
    "1q2w3e4r5t", "iloveyou12", "admin12345", "welcome123", "letmein123", "abc1234567", "passw0rd12", "football12",
    "monkey1234", "dragon1234", "sunshine12", "princess12", "qwerty123456", "1qaz2wsx3edc", "zaq12wsxcde",
}


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise InvalidInputError("Enter a valid e-mail address")
    return email


def is_pro(user: User) -> bool:
    if user.role == "admin":
        return True
    until = aware(user.plan_until)
    return user.plan == "pro" and (until is None or until > utcnow())


def today() -> date:
    return datetime.now(timezone.utc).date()


def as_dict(user: User) -> dict:
    """The account as the API layer sees it."""
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "stamp": user.session_stamp,
        "disabled": user.disabled,
        "totp_secret": user.totp_secret,
        "must_change_password": user.must_change_password,
        "failed_logins": user.failed_logins,
        "email": user.email,
        "email_verified": user.email_verified_at is not None,
        "plan": user.plan,
        "pro": is_pro(user),
        "created_at": iso(user.created_at),
    }


class UserService:

    def __init__(self, db: Database, quota: int = DAILY_QUOTA, pro_quota: int = PRO_DAILY_QUOTA):
        self.db = db
        self.quota = quota
        self.pro_quota = pro_quota

    # ------------------------------------------------------------ lookups

    @staticmethod
    def _find(session, username: str) -> User | None:
        return session.scalar(select(User).where(User.username == username.strip().lower()))

    def _require(self, session, username: str) -> User:
        user = self._find(session, username)
        if not user:
            raise CVENotFoundError("User not found")
        return user

    def get(self, username: str) -> dict | None:
        with self.db.session() as s:
            user = self._find(s, username)
            return as_dict(user) if user else None

    def require(self, username: str) -> dict:
        with self.db.session() as s:
            return as_dict(self._require(s, username))

    def all(self) -> list[dict]:
        with self.db.session() as s:
            return [as_dict(u) for u in s.scalars(select(User).order_by(User.created_at))]

    # ------------------------------------------------------------ accounts

    @staticmethod
    def _check_password(password: str, username: str | None = None):
        if len(password) < MIN_PASSWORD_LENGTH:
            raise InvalidInputError(f"Password must have at least {MIN_PASSWORD_LENGTH} characters")
        if password.lower() in COMMON_PASSWORDS or len(set(password)) < 4:
            raise InvalidInputError("This password is too easy to guess, choose another one")
        if username and len(username) >= 3 and username.lower() in password.lower():
            raise InvalidInputError("The password must not contain the username")

    def register(self, username: str, password: str, role: str = "user", email: str | None = None) -> dict:
        username = username.strip().lower()
        if not USERNAME_RE.match(username):
            raise InvalidInputError("Username: 3-32 characters, letters, digits, '.', '_' or '-'")
        email = normalize_email(email) if email is not None else None
        self._check_password(password, username)
        if role not in ROLES:
            raise InvalidInputError(f"Unknown role {role!r}")

        try:
            with self.db.session() as s:
                if self._find(s, username):
                    raise ConflictError("Username is taken")
                if email and s.scalar(select(User.id).where(User.email == email)):
                    raise ConflictError("This e-mail is already registered")
                user = User(username=username, email=email, role=role, password_hash=hash_password(password),
                            session_stamp=secrets.token_hex(8), created_at=utcnow())
                s.add(user)
                s.flush()
                result = as_dict(user)
        except IntegrityError as e:
            raise ConflictError("Username is taken") from e
        logger.info("Registered %s (%s)", username, role)
        return result

    def ensure_admin(self, username: str | None, password: str | None):
        if username and password and not self.get(username):
            self.register(username, password, "admin")

    @classmethod
    def _find_login(cls, session, login: str) -> User | None:
        login = (login or "").strip().lower()
        if "@" in login:
            return session.scalar(select(User).where(User.email == login))
        return cls._find(session, login)

    def authenticate(self, username: str, password: str, code: str | None = None, check_code: bool = True) -> dict:
        """Check the password of a user given by username or e-mail."""
        with self.db.session() as s:
            user = self._find_login(s, username)
            locked = aware(user.locked_until) if user else None
            if locked and locked > utcnow():
                raise RateLimitError(math.ceil((locked - utcnow()).total_seconds()))
            if not user or not verify_password(password, user.password_hash):
                if user:
                    self._failed(user)
                    s.commit()
                raise AuthError("Wrong username or password")
            user.failed_logins = 0
            if user.disabled:
                raise AuthError("Account is disabled")
            if check_code and user.totp_secret:
                if not code:
                    raise TwoFactorRequired("Two-factor code required")
                self._use_code(user, user.totp_secret, code, TwoFactorRequired("Wrong two-factor code"))
            return as_dict(user)

    @staticmethod
    def _failed(user: User):
        user.failed_logins += 1
        if user.failed_logins >= LOGIN_ATTEMPTS:
            user.locked_until = utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
            user.failed_logins = 0
            logger.warning("Locked %s after %d failed sign-ins", user.username, LOGIN_ATTEMPTS)

    @staticmethod
    def _use_code(user: User, secret: str, code: str, error: Exception):
        """Accept a two-factor code once: a step already used cannot sign in again."""
        step = totp_step(secret, code)
        if step is None or (user.totp_last_step is not None and step <= user.totp_last_step):
            raise error
        user.totp_last_step = step

    def change_password(self, username: str, old: str, new: str):
        self.authenticate(username, old, check_code=False)
        self._check_password(new, username)
        if old == new:
            raise InvalidInputError("Choose a password different from the current one")
        with self.db.session() as s:
            user = self._require(s, username)
            user.password_hash = hash_password(new)
            user.session_stamp = secrets.token_hex(8)
            user.must_change_password = False

    def reset_password(self, username: str) -> str:
        password = secrets.token_urlsafe(9)
        with self.db.session() as s:
            user = self._require(s, username)
            user.password_hash = hash_password(password)
            user.session_stamp = secrets.token_hex(8)
            user.must_change_password = True
        return password

    def set_role(self, username: str, role: str):
        if role not in ROLES:
            raise InvalidInputError(f"Unknown role {role!r}")
        with self.db.session() as s:
            self._require(s, username).role = role

    def end_sessions(self, username: str):
        """Sign out everywhere: every cookie issued before stops working."""
        with self.db.session() as s:
            self._require(s, username).session_stamp = secrets.token_hex(8)

    def set_disabled(self, username: str, disabled: bool):
        with self.db.session() as s:
            user = self._require(s, username)
            user.disabled = disabled
            user.session_stamp = secrets.token_hex(8)

    def delete(self, username: str):
        with self.db.session() as s:
            s.delete(self._require(s, username))

    def delete_own(self, username: str, password: str, before=None):
        """Delete the account after checking the password; `before` runs once the deletion is allowed."""
        user = self.authenticate(username, password, check_code=False)
        with self.db.session() as s:
            admins = s.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.disabled.is_(False)))
        if user["role"] == "admin" and admins == 1:
            raise ConflictError("The last admin cannot delete the account")
        if before:
            before()
        self.delete(username)

    @staticmethod
    def protect_self(actor: dict, username: str):
        if actor["username"] == username:
            raise ForbiddenError("You cannot change your own account here")

    # ------------------------------------------------------------ API keys

    def by_api_key(self, key: str) -> dict | None:
        with self.db.session() as s:
            row = s.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(key)))
            if not row:
                return None
            used = aware(row.last_used_at)
            if used is None or (utcnow() - used).total_seconds() > KEY_TOUCH_SECONDS:
                row.last_used_at = utcnow()
            return as_dict(s.get(User, row.user_id))

    def new_api_key(self, username: str) -> str:
        key = new_api_key()
        with self.db.session() as s:
            user = self._require(s, username)
            s.execute(delete(ApiKey).where(ApiKey.user_id == user.id))
            s.add(ApiKey(user_id=user.id, key_hash=hash_key(key), created_at=utcnow()))
        return key

    def revoke_api_key(self, username: str):
        with self.db.session() as s:
            user = self._require(s, username)
            s.execute(delete(ApiKey).where(ApiKey.user_id == user.id))

    # ------------------------------------------------------------ two-factor sign-in

    def setup_totp(self, username: str) -> dict:
        secret = new_totp_secret()
        with self.db.session() as s:
            user = self._require(s, username)
            if user.totp_secret:
                raise ConflictError("Two-factor sign-in is already on")
            user.totp_pending = secret
        return {"secret": secret, "uri": totp_uri(secret, username)}

    def enable_totp(self, username: str, code: str):
        with self.db.session() as s:
            user = self._require(s, username)
            if not user.totp_pending:
                raise InvalidInputError("Start the two-factor setup first")
            self._use_code(user, user.totp_pending, code, InvalidInputError("Wrong code"))
            user.totp_secret = user.totp_pending
            user.totp_pending = None

    def disable_totp(self, username: str, password: str, code: str):
        self.authenticate(username, password, check_code=False)
        with self.db.session() as s:
            user = self._require(s, username)
            if not user.totp_secret:
                raise InvalidInputError("Wrong code")
            self._use_code(user, user.totp_secret, code, InvalidInputError("Wrong code"))
            user.totp_secret = None

    # ------------------------------------------------------------ usage and quota

    def limit(self, user: dict) -> int:
        if user["role"] == "admin":
            return 0
        return self.pro_quota if user.get("pro") else self.quota

    @staticmethod
    def _today_row(session, user_id: int, lock: bool = False) -> UsageDaily:
        query = select(UsageDaily).where(UsageDaily.user_id == user_id, UsageDaily.day == today())
        row = session.scalar(query.with_for_update() if lock else query)
        if row is None:
            row = UsageDaily(user_id=user_id, day=today(), extractions=0, seconds=0.0)
            session.add(row)
            try:
                session.flush()
            except IntegrityError:  # another request created it first
                session.rollback()
                row = session.scalar(query.with_for_update() if lock else query)
        return row

    def reserve(self, username: str, count: int = 1):
        with self.db.session() as s:
            user = self._require(s, username)
            row = self._today_row(s, user.id, lock=True)
            limit = self.limit({"role": user.role, "pro": is_pro(user)})
            if limit and row.extractions + count > limit:
                raise QuotaExceededError(
                    f"Daily limit of {limit} extractions reached, {max(0, limit - row.extractions)} left")
            row.extractions += count

    def record_usage(self, username: str, seconds: float):
        with self.db.session() as s:
            user = self._find(s, username)
            if user:
                row = self._today_row(s, user.id, lock=True)
                row.seconds = round(row.seconds + seconds, 2)

    def public(self, user: dict) -> dict:
        with self.db.session() as s:
            row = s.get(User, user["id"])
            key = s.scalar(select(ApiKey).where(ApiKey.user_id == row.id))
            total, seconds = s.execute(
                select(func.coalesce(func.sum(UsageDaily.extractions), 0), func.coalesce(func.sum(UsageDaily.seconds), 0.0))
                .where(UsageDaily.user_id == row.id)).one()
            used = s.scalar(select(UsageDaily.extractions).where(UsageDaily.user_id == row.id, UsageDaily.day == today())) or 0
            last = s.scalar(select(func.max(UsageDaily.day)).where(UsageDaily.user_id == row.id))
            return {
                "username": row.username,
                "role": row.role,
                "created_at": iso(row.created_at),
                "has_api_key": key is not None,
                "api_key": {"created_at": iso(key.created_at), "last_used_at": iso(key.last_used_at)} if key else None,
                "email": row.email,
                "email_verified": row.email_verified_at is not None,
                "two_factor": bool(row.totp_secret),
                "disabled": row.disabled,
                "must_change_password": row.must_change_password,
                "plan": {"name": "pro" if is_pro(row) else "free", "until": iso(row.plan_until),
                         "subscribed": bool(row.stripe_subscription_id), "price": PRO_PRICE},
                "usage": {
                    "requests": int(total),
                    "avg_seconds": round(float(seconds) / total, 2) if total else None,
                    "last_at": last.isoformat() if last else None,
                },
                "quota": {"used": used, "limit": self.limit({"role": row.role, "pro": is_pro(row)})},
            }

    # ------------------------------------------------------------ e-mail

    def _issue(self, session, user: User, purpose: str, lifetime: timedelta) -> str:
        """A new one-time link token; earlier unused ones of the same purpose stop working."""
        now = utcnow()
        for old in session.scalars(select(EmailToken).where(EmailToken.user_id == user.id, EmailToken.purpose == purpose,
                                                            EmailToken.used_at.is_(None))):
            old.used_at = now
        token = secrets.token_urlsafe(32)
        session.add(EmailToken(user_id=user.id, purpose=purpose, token_hash=hash_token(token), email=user.email,
                               expires_at=now + lifetime, created_at=now))
        return token

    def _consume(self, session, token: str, purpose: str) -> tuple[EmailToken, User]:
        row = session.scalar(select(EmailToken).where(EmailToken.token_hash == hash_token(token or ""),
                                                      EmailToken.purpose == purpose).with_for_update())
        if not row or row.used_at is not None or aware(row.expires_at) < utcnow():
            raise InvalidInputError("This link is invalid or has expired")
        user = session.get(User, row.user_id)
        if not user or user.email != row.email:
            raise InvalidInputError("This link is invalid or has expired")
        row.used_at = utcnow()
        return row, user

    def verification_token(self, username: str) -> tuple[str, str]:
        """(e-mail, token) for confirming the address of the account."""
        with self.db.session() as s:
            user = self._require(s, username)
            if not user.email:
                raise InvalidInputError("Add an e-mail address first")
            if user.email_verified_at:
                raise ConflictError("The e-mail address is already confirmed")
            return user.email, self._issue(s, user, "verify", timedelta(hours=VERIFY_HOURS))

    def verify_email(self, token: str) -> str:
        with self.db.session() as s:
            _, user = self._consume(s, token, "verify")
            user.email_verified_at = utcnow()
            return user.username

    def set_email(self, username: str, password: str, email: str) -> dict:
        self.authenticate(username, password, check_code=False)
        email = normalize_email(email)
        try:
            with self.db.session() as s:
                user = self._require(s, username)
                if email != user.email:
                    if s.scalar(select(User.id).where(User.email == email, User.id != user.id)):
                        raise ConflictError("This e-mail is already registered")
                    user.email = email
                    user.email_verified_at = None
                return as_dict(user)
        except IntegrityError as e:
            raise ConflictError("This e-mail is already registered") from e

    def reset_token(self, email: str) -> tuple[str, str, str] | None:
        """(username, e-mail, token) to reset the password, or None when no account has this address."""
        try:
            email = normalize_email(email)
        except InvalidInputError:
            return None
        with self.db.session() as s:
            user = s.scalar(select(User).where(User.email == email))
            if not user or user.disabled:
                return None
            return user.username, user.email, self._issue(s, user, "reset", timedelta(minutes=RESET_MINUTES))

    def reset_with_token(self, token: str, password: str) -> str:
        with self.db.session() as s:
            _, user = self._consume(s, token, "reset")
            self._check_password(password, user.username)
            user.password_hash = hash_password(password)
            user.session_stamp = secrets.token_hex(8)
            user.must_change_password = False
            user.failed_logins = 0
            user.locked_until = None
            user.email_verified_at = user.email_verified_at or utcnow()  # the link proves the address
            return user.username

    # ------------------------------------------------------------ plans

    def set_plan(self, username: str, plan: str, until: datetime | None = None):
        if plan not in PLANS:
            raise InvalidInputError(f"Unknown plan {plan!r}")
        with self.db.session() as s:
            user = self._require(s, username)
            user.plan = plan
            user.plan_until = until if plan == "pro" else None

    def billing_info(self, username: str) -> dict:
        with self.db.session() as s:
            user = self._require(s, username)
            return {"user_id": user.id, "email": user.email, "customer": user.stripe_customer_id,
                    "subscription": user.stripe_subscription_id}

    def link_customer(self, user_id: int, customer: str | None, subscription: str | None):
        with self.db.session() as s:
            user = s.get(User, user_id)
            if user:
                user.stripe_customer_id = customer or user.stripe_customer_id
                user.stripe_subscription_id = subscription or user.stripe_subscription_id

    def apply_subscription(self, customer: str, subscription: str, active: bool, until: datetime | None) -> str | None:
        """Mirror a Stripe subscription; returns the username it belongs to."""
        with self.db.session() as s:
            user = s.scalar(select(User).where(User.stripe_customer_id == customer))
            if not user:
                return None
            user.stripe_subscription_id = subscription
            user.plan = "pro" if active else "free"
            user.plan_until = until if active else None
            return user.username
