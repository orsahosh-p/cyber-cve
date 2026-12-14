import re
import time

from fastapi import APIRouter, Depends

from server.api.dependencies import cve_service, llm_service, metrics, require_admin
from engine.config import FIELDS, INSTRUCTION, MODELS_NAME, TEST_CVE_IDS
from engine.exceptions import CVENotFoundError, InvalidInputError
from server.schemas.input import TestInput

router = APIRouter(prefix="/test", tags=["tester"], dependencies=[Depends(require_admin)])


@router.get("/config")
def config():
    return {"models": MODELS_NAME, "prompt": llm_service.knowledge.prompts[INSTRUCTION], "cve_ids": TEST_CVE_IDS}


@router.post("/run")
def test_run(body: TestInput):
    if body.model not in MODELS_NAME:
        raise InvalidInputError(f"Unknown model {body.model!r}")

    results = []

    for cve_id in body.cve_ids or TEST_CVE_IDS:
        cve_data = cve_service.process(cve_service.fetch_data(cve_id))

        if not cve_data.get("description"):
            raise CVENotFoundError(f"{cve_id}: no description in NVD")

        started = time.perf_counter()
        llm_data = llm_service.process(cve_data["description"], body.model, body.prompt)
        seconds = time.perf_counter() - started
        metrics.record_extraction(seconds)

        mismatches = [
            {"field": field, "expected": cve_data[field], "got": llm_data[field]}
            for field in FIELDS
            if not is_match(field, cve_data, llm_data)
        ]

        results.append({
            "cve_id": cve_id,
            "score": round((len(FIELDS) - len(mismatches)) / len(FIELDS) * 100),
            "mismatches": mismatches,
            "seconds": round(seconds, 2),
        })

    return results


def is_match(field: str, cve_data: dict, llm_data: dict) -> bool:

    if field == "cwe":
        return bool(set(cve_data["cwe"]) & set(llm_data["cwe"]))

    if field == "products":
        return any(same_product(a, b) for a in cve_data["products"] for b in llm_data["products"])

    return cve_data[field] == llm_data[field]


def same_product(a: dict, b: dict) -> bool:

    return any(x in y or y in x for x in product_forms(a) for y in product_forms(b))


def product_forms(product: dict) -> set:

    forms = (name_key(product["product"]), name_key(product["vendor"] + product["product"]))
    return {form for form in forms if len(form) >= 3}


def name_key(name: str) -> str:

    name = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    return re.sub(r"firmware$", "", name)
