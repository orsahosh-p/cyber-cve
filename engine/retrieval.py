import json
import logging
import threading

import numpy as np

from engine.config import EMBED_MODEL, OLLAMA_URL, RAG_DIR
from engine.http import make_session

logger = logging.getLogger(__name__)

EMBED_URL = OLLAMA_URL.rsplit("/api/", 1)[0] + "/api/embed"

class RetrievalService:

    def __init__(self, load: bool = True, timeout: float = 120):
        self.timeout = timeout
        self.session = make_session()
        self.lock = threading.Lock()
        self.matrix = None
        self.examples = []
        self.ids = set()
        self.mtime = None

        if load:
            self._load()

    @property
    def ready(self) -> bool:
        return self.matrix is not None

    @property
    def matrix_path(self):
        return RAG_DIR / "embeddings.npy"

    @property
    def examples_path(self):
        return RAG_DIR / "examples.jsonl"

    def _load(self):
        if not self.matrix_path.exists() or not self.examples_path.exists():
            logger.warning("Example index not found in %s, similar examples are disabled", RAG_DIR)
            return

        matrix = np.load(self.matrix_path).astype(np.float32)
        with open(self.examples_path, encoding="utf-8") as f:
            examples = [json.loads(line) for line in f]

        self.matrix, self.examples = matrix, examples
        self.ids = {e.get("cve_id") for e in examples}
        self.mtime = self.matrix_path.stat().st_mtime
        logger.info("Loaded %d examples for retrieval", len(self.examples))

    def refresh(self):
        if self.matrix_path.exists() and self.matrix_path.stat().st_mtime != self.mtime:
            with self.lock:
                self._load()

    def embed(self, texts: list[str], query: bool) -> np.ndarray:
        prefix = "search_query: " if query else "search_document: "
        payload = {"model": EMBED_MODEL, "input": [prefix + t for t in texts]}

        response = self.session.post(EMBED_URL, json=payload, timeout=self.timeout)
        response.raise_for_status()

        vectors = np.array(response.json()["embeddings"], dtype=np.float32)
        return vectors / np.linalg.norm(vectors, axis=1, keepdims=True)

    def search(self, description: str, k: int, exclude: frozenset = frozenset()) -> list[dict]:
        self.refresh()
        if not self.ready or k <= 0:
            return []

        query = self.embed([description], query=True)[0]
        with np.errstate(all="ignore"):
            scores = self.matrix @ query

        size = min(len(scores), k + len(exclude))
        best = np.argpartition(-scores, size - 1)[:size]
        best = best[np.argsort(-scores[best])]

        found = [{**self.examples[i], "score": float(scores[i])} for i in best if self.examples[i].get("cve_id") not in exclude]
        return found[:k]

    def add(self, examples: list[dict]) -> int:
        new = [e for e in examples if e.get("cve_id") not in self.ids]
        if not new:
            return 0

        vectors = self.embed([e["description"] for e in new], query=False)
        RAG_DIR.mkdir(parents=True, exist_ok=True)

        with self.lock:
            matrix = vectors if self.matrix is None else np.vstack([self.matrix, vectors])
            with open(self.examples_path, "a", encoding="utf-8") as f:
                for e in new:
                    f.write(json.dumps({"cve_id": e["cve_id"], "description": e["description"], "answer": e["answer"]},
                                       ensure_ascii=False) + "\n")
            np.save(self.matrix_path, matrix.astype(np.float16))

            self.matrix = matrix
            self.examples.extend(new)
            self.ids.update(e["cve_id"] for e in new)
            self.mtime = self.matrix_path.stat().st_mtime

        logger.info("Added %d examples, %d in total", len(new), len(self.examples))
        return len(new)
