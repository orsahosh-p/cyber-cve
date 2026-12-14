"""Answers the two Ollama calls the shared code makes (/api/chat and /api/embed) from the model inside the app.

The server code stays exactly as it is: the app only swaps the HTTP session of LLMService and RetrievalService
for this object, so nothing goes over the network and no port is opened.
"""
from desktop.backend import LlamaCppBackend


class _Response:

    def __init__(self, data: dict):
        self._data = data

    def raise_for_status(self):
        return None

    def json(self) -> dict:
        return self._data


class LocalSession:

    def __init__(self, backend: LlamaCppBackend):
        self.backend = backend

    def post(self, url: str, json: dict, timeout=None) -> _Response:
        if url.endswith("/api/embed"):
            return _Response({"embeddings": self.backend.embed(json["input"])})
        if url.endswith("/api/chat"):
            content = self.backend.chat(json["messages"], json.get("format", "json"))
            return _Response({"message": {"role": "assistant", "content": content}})
        raise ValueError(f"The app makes no network calls ({url})")
