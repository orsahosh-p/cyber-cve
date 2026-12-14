"""Everything the window needs, without FastAPI: one extraction at a time, local CVE lookup, recent results."""
import json
import os
import re
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

APP_NAME = "cyber-cve"
VERSION = "0.1.0"
MODEL = "qwen3:1.7b"
RECENT_LIMIT = 100
CVE_ID = re.compile(r"^\s*(CVE-\d{4}-\d{4,})\s*$", re.IGNORECASE)


def resources() -> Path:
    """Inside the .app: the PyInstaller folder; from the source tree: the project."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))


def data_dir() -> Path:
    path = Path.home() / "Library" / "Application Support" / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def models_dir() -> Path:
    bundled = resources() / "models"
    return bundled if bundled.exists() else Path(__file__).resolve().parent / "models"


# the shared code reads its paths from the environment when it is imported
os.environ.setdefault("RAG_DIR", str(resources() / "data" / "knowledge"))

from engine.config import MAX_DESCRIPTION_LENGTH  # noqa: E402
from engine.exceptions import AppError  # noqa: E402
from engine.llm_service import ENUM_FIELDS, LLMService  # noqa: E402
from engine.report_service import ReportService, cvss, vector  # noqa: E402
from desktop.backend import LlamaCppBackend  # noqa: E402
from desktop.local_session import LocalSession  # noqa: E402


class Busy(Exception):
    pass


class Engine:

    def __init__(self):
        self.backend = LlamaCppBackend(models_dir() / "qwen3-1.7b.gguf", models_dir() / "nomic-embed-text.gguf")
        self.llm = LLMService()
        # the shared code talks to "Ollama"; here that is the model inside the app, not HTTP
        self.llm.session = self.llm.retrieval.session = LocalSession(self.backend)
        self.retrieval = self.llm.retrieval
        self.reports = ReportService(self.llm.knowledge)
        self.by_id = {e["cve_id"]: e for e in self.retrieval.examples if e.get("cve_id")}
        self.lock = threading.Lock()
        self.recent_path = data_dir() / "recent.json"
        self.recent = self._read_recent()

    # ---------- model ----------

    def warm_up(self):
        self.backend.load()

    def status(self) -> dict:
        return {"ready": self.backend.loaded, "busy": self.lock.locked(), "examples": len(self.retrieval.examples),
                "version": VERSION, "model": MODEL, "max_length": MAX_DESCRIPTION_LENGTH}

    # ---------- extraction ----------

    def extract(self, text: str) -> dict:
        text = (text or "").strip()
        if not text:
            raise AppError("Paste a CVE description or a CVE ID first")

        cve_id, nvd = None, None
        match = CVE_ID.match(text)
        if match:
            cve_id = match.group(1).upper()
            example = self.by_id.get(cve_id)
            if not example:
                raise AppError(f"{cve_id} is not in the local base, paste its description instead")
            text, nvd = example["description"], example["answer"]

        if len(text) > MAX_DESCRIPTION_LENGTH:
            raise AppError(f"The text is {len(text)} characters, the limit is {MAX_DESCRIPTION_LENGTH}: "
                           "copy only the description")

        if not self.lock.acquire(blocking=False):
            raise Busy("One description at a time: wait for the running extraction")
        try:
            started = time.perf_counter()
            # a CVE from the base must not vote for itself
            options = None
            if cve_id:
                from engine.llm_service import Options
                options = Options(exclude=frozenset({cve_id}))
            result = self.llm.process(text, options=options)
            seconds = round(time.perf_counter() - started, 1)
        finally:
            self.lock.release()

        item = self._card(text, result, seconds, cve_id, nvd)
        self.recent = [item, *[r for r in self.recent if r["id"] != item["id"]]][:RECENT_LIMIT]
        self._write_recent()
        return item

    def _card(self, text: str, result: dict, seconds: float, cve_id: str | None, nvd: dict | None) -> dict:
        score = cvss(result)
        answer = {k: result.get(k) for k in ["cwe", "products", *ENUM_FIELDS]}
        compare = None
        if nvd:
            compare = {k: answer.get(k) == nvd.get(k) for k in ["cwe", *ENUM_FIELDS] if nvd.get(k)}
            compare["products"] = {(p["vendor"], p["product"]) for p in answer["products"]} == \
                                  {(p["vendor"], p["product"]) for p in nvd.get("products") or []}
        return {
            "id": uuid.uuid4().hex[:12],
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "title": cve_id or _title(text),
            "cve_id": cve_id,
            "description": text,
            "answer": answer,
            "score": score[0] if score else None,
            "severity": score[1] if score else None,
            "vector": "CVSS:3.1/" + vector(result),
            "cwe_names": {c["id"]: c["name"] for c in result["context"]["cwe"]},
            "confidence": result["context"].get("confidence"),
            "review": result["context"].get("review") or [],
            "nvd": nvd,
            "compare": compare,
            "seconds": seconds,
            "result": result,
        }

    # ---------- recent ----------

    def recent_list(self) -> list[dict]:
        return [{k: r[k] for k in ("id", "title", "score", "severity", "created")} for r in self.recent]

    def get(self, item_id: str) -> dict | None:
        return next((r for r in self.recent if r["id"] == item_id), None)

    def clear(self):
        self.recent = []
        self._write_recent()

    def pdf(self, item_id: str) -> bytes:
        item = self.get(item_id)
        if not item:
            raise AppError("This result is no longer in Recent")
        return self.reports.build(item["description"], item["result"], "local", MODEL, item["id"])

    def _read_recent(self) -> list[dict]:
        try:
            return json.loads(self.recent_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []

    def _write_recent(self):
        tmp = self.recent_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.recent, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.recent_path)


def _title(text: str) -> str:
    words = text.split()
    title = " ".join(words[:6])
    return title + ("…" if len(words) > 6 else "")
