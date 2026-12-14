FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY server/requirements.txt .
RUN pip install -r requirements.txt

COPY engine ./engine
COPY server ./server
COPY scripts ./scripts

RUN useradd --create-home appuser
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=4)"

ENV LOG_FORMAT=json

CMD ["uvicorn", "server.api.api:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
