import logging

import requests
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse

from engine.exceptions import AppError
from server.exceptions import RateLimitError

logger = logging.getLogger(__name__)

API_PREFIXES = ("/extract", "/report", "/model", "/test", "/auth", "/admin", "/feedback", "/jobs", "/chats", "/billing",
                "/health", "/ready")
ERROR_PAGE = Path(__file__).resolve().parents[1] / "frontend" / "500.html"


def is_api(path: str) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in API_PREFIXES)


def register_error_handlers(app: FastAPI):

    @app.exception_handler(AppError)
    async def app_error(request: Request, exc: AppError):
        if exc.status >= 500:
            logger.warning("%s %s: %s", request.method, request.url.path, exc)
        headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
        return JSONResponse({"detail": str(exc), **exc.extra}, status_code=exc.status, headers=headers)

    @app.exception_handler(requests.RequestException)
    async def upstream_error(request: Request, exc: requests.RequestException):
        logger.warning("%s %s: NVD request failed: %s", request.method, request.url.path, exc)
        return JSONResponse({"detail": "NVD is unavailable, try again later"}, status_code=502)

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        logger.exception("%s %s failed", request.method, request.url.path)
        if not is_api(request.url.path) and ERROR_PAGE.exists():
            return FileResponse(ERROR_PAGE, status_code=500)
        return JSONResponse({"detail": "Internal server error"}, status_code=500)
