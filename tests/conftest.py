import os
import tempfile
from pathlib import Path

TMP = Path(tempfile.mkdtemp())
os.environ["STATE_DIR"] = str(TMP / "state")
os.environ["DATABASE_URL"] = f"sqlite:///{TMP / 'test.db'}"
os.environ.pop("ADMIN_USERNAME", None)
os.environ.pop("ADMIN_PASSWORD", None)

import pytest

from server.db.database import Database
from server.db.models import Base
from engine import llm_service as llm_module
from engine.retrieval import RetrievalService


@pytest.fixture
def db(tmp_path):
    database = Database(f"sqlite:///{tmp_path / 'test.db'}")
    database.migrate()
    return database


def wipe(database: Database):
    with database.engine.begin() as connection:
        for table in reversed(Base.metadata.sorted_tables):
            connection.execute(table.delete())


def answer(cwe="CWE-79", **fields):
    base = {
        "cwe": [cwe],
        "products": [{"vendor": "acme", "product": "portal", "version_end": "1.0"}],
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "REQUIRED",
        "scope": "UNCHANGED",
        "confidentiality_impact": "LOW",
        "integrity_impact": "LOW",
        "availability_impact": "NONE",
    }
    return {**base, **fields}


def neighbour(cwe="CWE-79", **fields):
    return {"description": f"example {cwe}", "answer": answer(cwe, **fields), "score": 0.9}


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setattr(llm_module, "RetrievalService", lambda: RetrievalService(load=False))
    return llm_module.LLMService()
