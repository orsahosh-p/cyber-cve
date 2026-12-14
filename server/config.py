import os
import secrets
from pathlib import Path

from engine.config import ROOT_DIR  # noqa: F401

# settings of the web service; the extraction pipeline has its own in engine/config.py

SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
USERS_FILE = Path(os.getenv("USERS_FILE", ROOT_DIR / "data" / "users" / "users.json"))
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
SESSION_HOURS = 12
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "20"))
LOGIN_LIMIT_PER_MINUTE = 10
MIN_PASSWORD_LENGTH = 10
MAX_PROMPT_LENGTH = 20000
STATE_DIR = Path(os.getenv("STATE_DIR", ROOT_DIR / "data" / "state"))
# the Mac app (desktop/build.sh): cyber-cve-<version>.dmg and its .sha256, downloadable without an account
DOWNLOADS_DIR = Path(os.getenv("DOWNLOADS_DIR", ROOT_DIR / "data" / "downloads"))
# PostgreSQL in Docker; without it a SQLite file, enough for local runs and tests
DATABASE_URL = os.getenv("DATABASE_URL") or f"sqlite:///{STATE_DIR / 'cyber-cve.db'}"
DAILY_QUOTA = int(os.getenv("DAILY_QUOTA", "50"))            # free plan
PRO_DAILY_QUOTA = int(os.getenv("PRO_DAILY_QUOTA", "1000"))

# Pro plan: $10 a month through Stripe; without keys an admin grants it by hand
PRO_PRICE = "$10 / month"
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY")
STRIPE_PRICE_ID = os.getenv("STRIPE_PRICE_ID")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET")

# e-mail: without SMTP the links are written to the log, enough for local runs
PUBLIC_URL = os.getenv("PUBLIC_URL", "http://localhost:8000").rstrip("/")
SMTP_HOST = os.getenv("SMTP_HOST")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")
SMTP_FROM = os.getenv("SMTP_FROM", "cyber/cve <no-reply@localhost>")
SMTP_SSL = os.getenv("SMTP_SSL", "false").lower() == "true"
REQUIRE_EMAIL_VERIFICATION = os.getenv("REQUIRE_EMAIL_VERIFICATION", "true").lower() == "true"
VERIFY_HOURS = 48
RESET_MINUTES = 60
MAX_BATCH = 1000
LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
LOG_FORMAT = os.getenv("LOG_FORMAT", "text")
APP_VERSION = "1.2.0"
