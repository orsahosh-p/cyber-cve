import time

from server.core.security import create_token, hash_key, hash_password, new_api_key, read_token, verify_password

SECRET = "test-secret"


def test_password_hash():
    stored = hash_password("correct-horse")

    assert "correct-horse" not in stored
    assert verify_password("correct-horse", stored)
    assert not verify_password("wrong", stored)
    assert hash_password("correct-horse") != stored


def test_api_key():
    key = new_api_key()

    assert key.startswith("cve_")
    assert hash_key(key) == hash_key(key)
    assert hash_key(key) != key


def test_token_roundtrip():
    data = read_token(create_token("alice", "stamp", SECRET, 1), SECRET)

    assert data["u"] == "alice"
    assert data["s"] == "stamp"


def test_token_with_other_secret_is_rejected():
    assert read_token(create_token("alice", "stamp", SECRET, 1), "other") is None


def test_tampered_token_is_rejected():
    payload, signature = create_token("alice", "stamp", SECRET, 1).split(".")

    assert read_token(f"{payload}x.{signature}", SECRET) is None
    assert read_token("garbage", SECRET) is None


def test_expired_token_is_rejected(monkeypatch):
    token = create_token("alice", "stamp", SECRET, 1)
    monkeypatch.setattr(time, "time", lambda: 10**12)

    assert read_token(token, SECRET) is None
