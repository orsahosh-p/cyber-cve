import copy
import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field

import requests

from engine.config import (
    EXTRACTION_PROMPT,
    INSTRUCTION,
    MODELS_NAME,
    NORMALIZE_PRODUCTS,
    OLLAMA_URL,
    RAG_EXAMPLES,
    USE_SCHEMA,
    VOTE_FIELDS,
    VOTE_NEIGHBOURS,
    CWE_CANDIDATES,
    CANDIDATE_POOL,
    VOTE_MIN,
    MIN_SIMILARITY,
    LOW_AGREEMENT,
    LLM_TIMEOUT,
)
from engine.exceptions import InvalidInputError, LLMInvalidResponseError, LLMUnavailableError
from engine.http import make_session
from engine.knowledge import Knowledge
from engine.retrieval import RetrievalService

logger = logging.getLogger(__name__)

ENUM_FIELDS = [
    "attack_vector", "attack_complexity", "privileges_required", "user_interaction", "scope",
    "confidentiality_impact", "integrity_impact", "availability_impact",
]

LEVELS = ["NONE", "LOW", "HIGH"]

VERSION_RE = re.compile(r"\d[\w.\-]*")

SCHEMA = {
    "type": "object",
    "properties": {
        "cwe": {"type": "array", "items": {"type": "string"}},
        "products": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "vendor": {"type": "string"},
                    "product": {"type": "string"},
                    "version_end": {"type": ["string", "null"]},
                },
                "required": ["vendor", "product", "version_end"],
            },
        },
        "attack_vector": {"enum": ["NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"]},
        "attack_complexity": {"enum": ["LOW", "HIGH"]},
        "privileges_required": {"enum": LEVELS},
        "user_interaction": {"enum": ["NONE", "REQUIRED"]},
        "scope": {"enum": ["UNCHANGED", "CHANGED"]},
        "confidentiality_impact": {"enum": LEVELS},
        "integrity_impact": {"enum": LEVELS},
        "availability_impact": {"enum": LEVELS},
    },
    "required": ["cwe", "products", *ENUM_FIELDS],
}


@dataclass
class Options:
    schema: bool = USE_SCHEMA
    instruction: str = INSTRUCTION
    examples: int = RAG_EXAMPLES
    normalize: bool = NORMALIZE_PRODUCTS
    vote_fields: tuple[str, ...] = VOTE_FIELDS
    neighbours: int = VOTE_NEIGHBOURS
    cwe_candidates: int = CWE_CANDIDATES
    vote_min: float = VOTE_MIN
    min_similarity: float = MIN_SIMILARITY
    exclude: frozenset = field(default_factory=frozenset)


class LLMService:

    def __init__(self, timeout: float = LLM_TIMEOUT, retries: int = 3):
        self.timeout = timeout
        self.retries = retries
        self.session = make_session(retries=2, read_retries=0)
        self.knowledge = Knowledge()
        self.retrieval = RetrievalService()

    def similar(self, description: str, options: Options) -> list[dict]:
        k = max(options.examples, options.neighbours if options.vote_fields else 0,
                CANDIDATE_POOL if options.cwe_candidates else 0)
        try:
            return self.retrieval.search(description, k, options.exclude)
        except requests.RequestException as e:
            logger.warning("Similar examples are unavailable: %s", e)
            return []

    @staticmethod
    def cwe_candidates(neighbours: list[dict], options: Options) -> list[str]:
        if not options.cwe_candidates:
            return []
        counts = Counter(c for n in neighbours[:CANDIDATE_POOL] for c in n["answer"]["cwe"])
        return [cwe for cwe, _ in counts.most_common(options.cwe_candidates)]

    def build_messages(self, description: str, prompt: str | None, options: Options,
                       neighbours: list[dict], candidates: list[str] | None = None) -> list[dict]:
        system = prompt or self.knowledge.prompts.get(options.instruction, EXTRACTION_PROMPT)
        messages = [{"role": "system", "content": system}]

        for example in neighbours[:options.examples]:
            messages.append({"role": "user", "content": example["description"]})
            messages.append({"role": "assistant", "content": json.dumps(example["answer"], ensure_ascii=False)})

        if candidates:
            lines = "\n".join(f"- {cwe}: {self.knowledge.cwe_names.get(cwe, '')}" for cwe in candidates)
            description = (f"{description}\n\nCWE candidates from similar CVEs, pick the one that matches"
                           f" the root cause of this bug:\n{lines}")

        messages.append({"role": "user", "content": description})
        return messages

    @staticmethod
    def build_schema(options: Options, candidates: list[str]):
        if not options.schema:
            return "json"
        if not candidates:
            return SCHEMA
        schema = copy.deepcopy(SCHEMA)
        schema["properties"]["cwe"] = {"type": "array", "items": {"enum": candidates}, "minItems": 1, "maxItems": 1}
        return schema

    def extract(self, description: str, model: str | None = None, prompt: str | None = None,
                options: Options | None = None, neighbours: list[dict] | None = None) -> dict:

        model = model or MODELS_NAME[-1]
        options = options or Options()
        neighbours = self.similar(description, options) if neighbours is None else neighbours
        candidates = self.cwe_candidates(neighbours, options)

        logger.info("Query %s in the LLM", model)

        payload = {
            "model": model,
            "messages": self.build_messages(description, prompt, options, neighbours, candidates),
            "think": False,
            "format": self.build_schema(options, candidates),
            "options": {"temperature": 0, "num_ctx": 8192},
            "stream": False,
        }

        for attempt in range(1, self.retries + 1):

            try:
                response = self.session.post(OLLAMA_URL, json=payload, timeout=self.timeout)
                response.raise_for_status()
                return json.loads(response.json()["message"]["content"])

            except requests.RequestException as e:
                raise LLMUnavailableError(f"{model}: {e}") from e

            except json.JSONDecodeError:
                logger.warning("Invalid JSON from %s (%d/%d)", model, attempt, self.retries)

        raise LLMInvalidResponseError(f"{model} returned invalid JSON {self.retries} times")

    def process(self, description: str, model: str | None = None, prompt: str | None = None,
                options: Options | None = None) -> dict:

        options = options or Options()
        neighbours = self.similar(description, options)
        if neighbours and max(n["score"] for n in neighbours) < options.min_similarity:
            raise InvalidInputError("This does not look like a vulnerability description")

        data = self.extract(description, model, prompt, options, neighbours)

        products = [self._get_product(p) for p in data.get("products") or [] if isinstance(p, dict)]
        if options.normalize:
            products = self.knowledge.normalize_products(products, description)

        result = {
            "description": description,
            "cwe": [self._get_cwe(c) for c in data.get("cwe") or [] if isinstance(c, str)],
            "products": products,
        }

        for name in ENUM_FIELDS:
            value = data.get(name)
            result[name] = value.upper() if isinstance(value, str) else None

        voters = [n["answer"] for n in neighbours[:options.neighbours]]
        sources = {}
        for name in options.vote_fields if voters else ():
            if name == "cwe":
                value, count = Counter(c for a in voters for c in a["cwe"]).most_common(1)[0]
                value, known = [value], len(voters)
            else:
                values = [a[name] for a in voters if a.get(name)]
                if not values:
                    continue
                (value, count), known = Counter(values).most_common(1)[0], len(values)
            if count / known >= options.vote_min or not result[name]:
                result[name] = value
                sources[name] = "vote"

        result["context"] = self.context(result, neighbours, voters, sources)
        return result

    def context(self, result: dict, neighbours: list[dict], voters: list[dict], sources: dict) -> dict:
        fields = {
            name: {
                "source": sources.get(name, "model"),
                "agree": sum(a.get(name) == result[name] for a in voters if a.get(name)),
                "of": sum(bool(a.get(name)) for a in voters),
            }
            for name in ENUM_FIELDS
        }
        shares = [f["agree"] / f["of"] for f in fields.values() if f["of"]]

        return {
            "cwe": [{"id": cwe, "name": self.knowledge.cwe_names.get(cwe)} for cwe in result["cwe"]],
            "fields": fields,
            "confidence": round(sum(shares) / len(shares), 2) if shares else None,
            "review": [name for name, f in fields.items() if f["of"] and f["agree"] / f["of"] < LOW_AGREEMENT],
            "similar": [
                {"cve_id": n.get("cve_id"), "similarity": round(n.get("score", 0), 3), "cwe": n["answer"]["cwe"]}
                for n in neighbours[:3]
            ],
        }

    @staticmethod
    def _get_cwe(cwe: str) -> str:
        cwe = cwe.strip()
        return cwe if cwe.startswith("NVD-") else cwe.upper()

    @staticmethod
    def _get_product(product: dict) -> dict:

        version = product.get("version_end")
        match = VERSION_RE.search(version) if isinstance(version, str) else None

        return {
            "vendor": (product.get("vendor") or "").lower().strip().replace(" ", "_"),
            "product": (product.get("product") or "").lower().strip().replace(" ", "_"),
            "version_end": match.group(0) if match else None,
        }
