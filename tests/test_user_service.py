import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from engine.exceptions import InvalidInputError
from server.exceptions import AuthError, ConflictError, QuotaExceededError, RateLimitError, TwoFactorRequired
from server.core.security import totp
from server.db.models import ApiKey, User
from server.services.user_service import UserService

PASSWORD = "correct-horse-1"


@pytest.fixture
def users(db):
    return UserService(db)


def test_register_is_saved(users):
    users.register("Alice", PASSWORD)

    reloaded = UserService(users.db)
    assert reloaded.get("alice")["role"] == "user"
    with users.db.session() as s:
        assert s.scalar(select(User.password_hash)) != PASSWORD


@pytest.mark.parametrize("username, password, role, error", [
    ("ab", PASSWORD, "user", InvalidInputError),
    ("alice", "short", "user", InvalidInputError),
    ("alice", PASSWORD, "root", InvalidInputError),
])
def test_register_validation(users, username, password, role, error):
    with pytest.raises(error):
        users.register(username, password, role)


def test_duplicate_username(users):
    users.register("alice", PASSWORD)

    with pytest.raises(ConflictError):
        users.register("ALICE", PASSWORD)


def test_authenticate(users):
    users.register("alice", PASSWORD)

    assert users.authenticate(" Alice ", PASSWORD)["username"] == "alice"
    with pytest.raises(AuthError):
        users.authenticate("alice", "wrong-password")
    with pytest.raises(AuthError):
        users.authenticate("nobody", PASSWORD)


def test_api_key_is_stored_hashed(users):
    users.register("alice", PASSWORD)
    key = users.new_api_key("alice")

    with users.db.session() as s:
        assert s.scalar(select(ApiKey.key_hash)) != key
    assert users.by_api_key(key)["username"] == "alice"
    assert users.by_api_key("cve_other") is None

    users.revoke_api_key("alice")
    assert users.by_api_key(key) is None


def test_change_password_changes_stamp(users):
    stamp = users.register("alice", PASSWORD)["stamp"]

    users.change_password("alice", PASSWORD, "new-password-2")

    assert users.get("alice")["stamp"] != stamp
    assert users.authenticate("alice", "new-password-2")
    with pytest.raises(InvalidInputError):
        users.change_password("alice", "new-password-2", "short")


def test_usage(users):
    users.register("alice", PASSWORD)
    users.reserve("alice", 2)
    users.record_usage("alice", 2.0)
    users.record_usage("alice", 4.0)

    usage = users.public(users.get("alice"))["usage"]
    assert usage["requests"] == 2
    assert usage["avg_seconds"] == 3.0
    assert usage["last_at"]


def test_public_hides_secrets(users):
    data = users.public(users.register("alice", PASSWORD))

    assert set(data) == {"username", "role", "created_at", "email", "email_verified", "has_api_key", "api_key",
                         "two_factor", "disabled", "must_change_password", "plan", "usage", "quota"}
    with users.db.session() as s:
        stored_hash = s.scalar(select(User.password_hash))
    assert stored_hash not in str(data)
    assert not any(key.startswith("password") or key.startswith("totp") for key in data)


def test_ensure_admin_is_idempotent(users):
    users.ensure_admin("root", PASSWORD)
    users.ensure_admin("root", "other-password")
    users.ensure_admin(None, None)

    assert users.get("root")["role"] == "admin"
    assert users.authenticate("root", PASSWORD)
    with users.db.session() as s:
        assert s.scalar(select(func.count()).select_from(User)) == 1


def test_quota(db):
    users = UserService(db, quota=3)
    users.register("alice", PASSWORD)
    users.register("root", PASSWORD, "admin")

    users.reserve("alice", 2)
    users.reserve("alice")
    with pytest.raises(QuotaExceededError):
        users.reserve("alice")
    users.reserve("root", 100)

    assert users.public(users.get("alice"))["quota"] == {"used": 3, "limit": 3}
    assert users.public(users.get("root"))["quota"]["limit"] == 0


def test_two_factor_flow(users):
    users.register("alice", PASSWORD)
    secret = users.setup_totp("alice")["secret"]

    with pytest.raises(InvalidInputError):
        users.enable_totp("alice", "000000")
    users.enable_totp("alice", totp(secret, time.time() - 30))

    with pytest.raises(TwoFactorRequired):
        users.authenticate("alice", PASSWORD)
    with pytest.raises(TwoFactorRequired):
        users.authenticate("alice", PASSWORD, "000000")
    assert users.authenticate("alice", PASSWORD, totp(secret))
    with pytest.raises(ConflictError):
        users.setup_totp("alice")

    users.disable_totp("alice", PASSWORD, totp(secret, time.time() + 30))
    assert users.authenticate("alice", PASSWORD)


def test_enable_needs_setup(users):
    users.register("alice", PASSWORD)

    with pytest.raises(InvalidInputError):
        users.enable_totp("alice", "123456")


def test_admin_actions(users):
    users.register("alice", PASSWORD)
    stamp = users.get("alice")["stamp"]

    users.set_role("alice", "admin")
    users.set_disabled("alice", True)
    assert users.get("alice")["role"] == "admin"
    assert users.get("alice")["stamp"] != stamp
    with pytest.raises(AuthError):
        users.authenticate("alice", PASSWORD)

    users.set_disabled("alice", False)
    temporary = users.reset_password("alice")
    assert users.authenticate("alice", temporary)

    users.delete("alice")
    assert users.get("alice") is None
    with pytest.raises(InvalidInputError):
        users.set_role("root", "boss")


def test_lockout_after_failed_sign_ins(users, monkeypatch):
    from server.services import user_service as module

    clock = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    monkeypatch.setattr(module, "utcnow", lambda: clock[0])
    users.register("alice", PASSWORD)

    for _ in range(5):
        with pytest.raises(AuthError):
            users.authenticate("alice", "wrong-password")
    with pytest.raises(RateLimitError) as locked:
        users.authenticate("alice", PASSWORD)
    assert locked.value.retry_after == 15 * 60

    clock[0] += timedelta(minutes=15, seconds=1)
    assert users.authenticate("alice", PASSWORD)


def test_success_resets_failed_count(users):
    users.register("alice", PASSWORD)
    for _ in range(4):
        with pytest.raises(AuthError):
            users.authenticate("alice", "wrong-password")
    users.authenticate("alice", PASSWORD)

    assert users.get("alice")["failed_logins"] == 0


def test_api_key_metadata(users):
    users.register("alice", PASSWORD)
    assert users.public(users.get("alice"))["api_key"] is None

    key = users.new_api_key("alice")
    meta = users.public(users.get("alice"))["api_key"]
    assert meta["created_at"] and meta["last_used_at"] is None

    users.by_api_key(key)
    assert users.public(users.get("alice"))["api_key"]["last_used_at"]


def test_delete_own_account(users):
    users.register("alice", PASSWORD)
    users.register("root", PASSWORD, "admin")

    with pytest.raises(AuthError):
        users.delete_own("alice", "wrong-password")
    with pytest.raises(ConflictError):
        users.delete_own("root", PASSWORD)
    users.delete_own("alice", PASSWORD)
    assert users.get("alice") is None


def test_two_factor_code_works_once(users):
    users.register("alice", PASSWORD)
    secret = users.setup_totp("alice")["secret"]
    users.enable_totp("alice", totp(secret, time.time() - 30))

    code = totp(secret)
    assert users.authenticate("alice", PASSWORD, code)
    with pytest.raises(TwoFactorRequired):
        users.authenticate("alice", PASSWORD, code)


def test_reset_password_asks_for_a_new_one(users):
    users.register("alice", PASSWORD)
    temporary = users.reset_password("alice")
    assert users.get("alice")["must_change_password"] is True

    users.change_password("alice", temporary, "new-password-2")
    assert users.get("alice")["must_change_password"] is False


def test_deleting_a_user_removes_keys_and_usage(users):
    users.register("alice", PASSWORD)
    users.new_api_key("alice")
    users.reserve("alice")
    users.delete("alice")

    with users.db.session() as s:
        assert s.scalar(select(func.count()).select_from(ApiKey)) == 0
