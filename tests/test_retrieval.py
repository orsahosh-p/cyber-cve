import json

import numpy as np
import pytest

from engine import retrieval as retrieval_module
from engine.retrieval import RetrievalService


def vector(*values):
    v = np.array(values, dtype=np.float32)
    return v / np.linalg.norm(v)


@pytest.fixture
def index(tmp_path, monkeypatch):
    monkeypatch.setattr(retrieval_module, "RAG_DIR", tmp_path)
    examples = [
        {"cve_id": "CVE-1", "description": "SQL injection in Acme shop login", "answer": {"cwe": ["CWE-89"]}},
        {"cve_id": "CVE-2", "description": "Buffer overflow in kernel driver", "answer": {"cwe": ["CWE-787"]}},
        {"cve_id": "CVE-3", "description": "SQL injection in Foo forum search", "answer": {"cwe": ["CWE-89"]}},
    ]
    np.save(tmp_path / "embeddings.npy", np.vstack([vector(1, 0, 0), vector(0, 1, 0), vector(0.95, 0.05, 0)]).astype(np.float16))
    with open(tmp_path / "examples.jsonl", "w") as f:
        for e in examples:
            f.write(json.dumps(e) + "\n")

    service = RetrievalService()
    monkeypatch.setattr(service, "embed", lambda texts, query: np.vstack([vector(1, 0.1, 0)] * len(texts)))
    return service


def test_search_ranks_by_similarity(index):
    found = index.search("SQL injection in Foo forum", 2)

    assert [f["cve_id"] for f in found] == ["CVE-3", "CVE-1"]
    assert found[0]["score"] >= found[1]["score"]


def test_search_excludes_ids(index):
    found = index.search("SQL injection", 3, exclude=frozenset({"CVE-1"}))

    assert "CVE-1" not in [f["cve_id"] for f in found]


def test_add_appends_and_persists(index):
    added = index.add([
        {"cve_id": "CVE-4", "description": "Path traversal in Bar", "answer": {"cwe": ["CWE-22"]}},
        {"cve_id": "CVE-1", "description": "duplicate", "answer": {"cwe": ["CWE-89"]}},
    ])

    assert added == 1
    reloaded = RetrievalService()
    assert len(reloaded.examples) == 4
    assert reloaded.matrix.shape == (4, 3)


def test_missing_index_returns_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(retrieval_module, "RAG_DIR", tmp_path)

    assert RetrievalService().search("anything", 5) == []
