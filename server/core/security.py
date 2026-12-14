import base64
import hashlib
import hmac
import json
import secrets
import time

ITERATIONS = 200_000


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    salt = stored.split("$", 1)[0]
    return hmac.compare_digest(hash_password(password, salt), stored)


def new_api_key() -> str:
    return "cve_" + secrets.token_urlsafe(24)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(payload: str, secret: str) -> str:
    return _b64(hmac.new(secret.encode(), payload.encode(), hashlib.sha256).digest())


def create_token(username: str, stamp: str, secret: str, hours: float) -> str:
    payload = _b64(json.dumps({"u": username, "s": stamp, "exp": int(time.time() + hours * 3600)}).encode())
    return f"{payload}.{_sign(payload, secret)}"


def read_token(token: str, secret: str) -> dict | None:
    try:
        payload, signature = token.split(".", 1)
        if not hmac.compare_digest(_sign(payload, secret), signature):
            return None
        data = json.loads(_unb64(payload))
    except (ValueError, json.JSONDecodeError):
        return None
    return data if data.get("exp", 0) > time.time() else None


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return str(code % 10 ** digits).zfill(digits)


def totp_step(secret: str, code: str, window: int = 1) -> int | None:
    """The 30-second step the code belongs to, or None if it is wrong."""
    code = (code or "").strip().replace(" ", "")
    now = time.time()
    for i in range(-window, window + 1):
        if hmac.compare_digest(totp(secret, now + i * 30), code):
            return int((now + i * 30) // 30)
    return None


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    return totp_step(secret, code, window) is not None


def totp_uri(secret: str, username: str, issuer: str = "cyber-cve") -> str:
    return f"otpauth://totp/{issuer}:{username}?secret={secret}&issuer={issuer}&digits=6&period=30"
