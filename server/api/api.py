import logging
import re
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import requests
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from engine.config import EMBED_MODEL, MODELS_NAME, OLLAMA_URL
from server.config import APP_VERSION, COOKIE_SECURE, LOG_FORMAT
from server.core.logging import request_id, setup_logging

setup_logging(LOG_FORMAT)

from server.api import admin, auth, billing, chats, downloads, jobs, tester, user
from server.api.dependencies import db, llm_service, metrics
from server.api.errors import is_api, register_error_handlers

logger = logging.getLogger("server.access")

REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

TAGS = [
    {"name": "user", "description": "Extraction of CWE, products and CVSS v3.1 metrics from one description."},
    {"name": "history", "description": "Chats with the extractions made in them, kept until deleted."},
    {"name": "jobs", "description": "Batches of up to 1000 descriptions processed in the background."},
    {"name": "feedback", "description": "Corrections sent by users; approved ones become new examples."},
    {"name": "auth", "description": "Accounts, sessions, API keys and two-factor sign-in."},
    {"name": "admin", "description": "Service metrics, users, audit log and review of corrections."},
    {"name": "tester", "description": "Model tester for comparing prompts on known CVEs."},
    {"name": "billing", "description": "The Pro plan: batches and a higher daily limit for $10 a month."},
    {"name": "downloads", "description": "The Mac app, free to download without an account."},
    {"name": "service", "description": "Health and readiness checks."},
]
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
UNSAFE = ("POST", "PUT", "PATCH", "DELETE")


def foreign_origin(request: Request) -> bool:
    """A cookie-authenticated change sent from another site (a CSRF attempt)."""
    if request.method not in UNSAFE or request.headers.get("X-API-Key") or request.url.path == "/billing/webhook":
        return False
    origin = request.headers.get("Origin") or request.headers.get("Referer")
    if not origin or "session" not in request.cookies:
        return False
    return urlsplit(origin).netloc != request.headers.get("Host", "")

app = FastAPI(
    title="cyber/cve",
    version=APP_VERSION,
    description="Extracts CWE, affected products and CVSS v3.1 metrics from vulnerability descriptions with a local model. "
                "Authenticate with a session cookie or the `X-API-Key` header. Errors always come as `{\"detail\": \"...\"}`.",
    openapi_tags=TAGS,
)

register_error_handlers(app)


@app.middleware("http")
async def observe(request: Request, call_next):
    incoming = request.headers.get("X-Request-ID", "")
    rid = incoming if REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex[:12]
    if foreign_origin(request):
        return JSONResponse({"detail": "Request from another site refused"}, status_code=403,
                            headers={**SECURITY_HEADERS, "X-Request-ID": rid})
    token = request_id.set(rid)
    started = time.perf_counter()
    try:
        response = await call_next(request)
    finally:
        request_id.reset(token)

    path = request.url.path
    ms = round((time.perf_counter() - started) * 1000, 1)
    if is_api(path):
        route = request.scope.get("route")
        template = getattr(route, "path", path)
        metrics.record_request(f"{request.method} {template}", response.status_code, ms)
        if path != "/health":
            logger.info("%s %s %s %.0f ms", request.method, path, response.status_code, ms,
                        extra={"method": request.method, "path": path, "status": response.status_code, "ms": ms,
                               "request_id": rid})

    response.headers.update(SECURITY_HEADERS)
    response.headers["X-Request-ID"] = rid
    if not path.startswith(DOCS_PATHS):
        response.headers["Content-Security-Policy"] = CSP
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/health", tags=["service"], summary="The process is up")
def health():
    return {"status": "ok", "version": APP_VERSION}


@app.get("/ready", tags=["service"], summary="Model, embeddings, example index and database are available")
def ready():
    checks = {}
    try:
        response = requests.get(OLLAMA_URL.rsplit("/api/", 1)[0] + "/api/tags", timeout=3)
        response.raise_for_status()
        names = {m["name"] for m in response.json().get("models", [])}
        for name in [*MODELS_NAME, EMBED_MODEL]:
            checks[name] = any(n == name or n.startswith(name + ":") for n in names)
    except requests.RequestException:
        checks["ollama"] = False

    checks["examples"] = llm_service.retrieval.ready
    checks["database"] = db.ping()

    ok = all(checks.values())
    body = {"status": "ready" if ok else "not ready", "version": APP_VERSION, "checks": checks,
            "examples": len(llm_service.retrieval.examples)}
    return JSONResponse(body, status_code=200 if ok else 503)


app.include_router(auth.router)
app.include_router(user.router)
app.include_router(chats.router)
app.include_router(billing.router)
app.include_router(jobs.router)
app.include_router(tester.router)
app.include_router(admin.router)
app.include_router(downloads.router)

FRONTEND = Path(__file__).resolve().parents[1] / "frontend"
app.mount("/", StaticFiles(directory=FRONTEND, html=True), name="frontend")
