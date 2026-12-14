import pytest

from engine.knowledge import Knowledge
from engine.report_service import ReportService, assumed, cvss, latin, summary, vector
from tests.conftest import answer

RESULT = {
    **answer("CWE-89", attack_vector="NETWORK", privileges_required="NONE", user_interaction="NONE",
             confidentiality_impact="HIGH", integrity_impact="HIGH", availability_impact="HIGH"),
    "context": {
        "confidence": 0.9,
        "review": ["privileges_required"],
        "fields": {"attack_vector": {"source": "vote", "agree": 10, "of": 10}},
        "similar": [{"cve_id": "CVE-2022-1234", "similarity": 0.87, "cwe": ["CWE-89"]}],
    },
}


@pytest.fixture(scope="module")
def service():
    return ReportService(Knowledge())


@pytest.mark.parametrize("fields, expected", [
    ({"attack_vector": "NETWORK", "privileges_required": "NONE", "user_interaction": "NONE",
      "confidentiality_impact": "HIGH", "integrity_impact": "HIGH", "availability_impact": "HIGH"}, (9.8, "Critical")),
    ({"attack_vector": "NETWORK", "privileges_required": "LOW", "user_interaction": "REQUIRED",
      "confidentiality_impact": "LOW", "integrity_impact": "LOW", "availability_impact": "NONE"}, (4.6, "Medium")),
    ({"attack_vector": "LOCAL", "privileges_required": "LOW", "user_interaction": "NONE",
      "confidentiality_impact": "HIGH", "integrity_impact": "HIGH", "availability_impact": "HIGH"}, (7.8, "High")),
    ({"attack_vector": "NETWORK", "privileges_required": "NONE", "user_interaction": "NONE",
      "confidentiality_impact": "NONE", "integrity_impact": "NONE", "availability_impact": "NONE"}, (0.0, "None")),
])
def test_cvss_score_assumes_usual_complexity_and_scope(fields, expected):
    assert cvss(fields) == expected
    assert assumed(fields) == ["attack_complexity", "scope"]


@pytest.mark.parametrize("vector_text, expected", [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", (9.8, "Critical")),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", (8.1, "High")),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", (6.1, "Medium")),
    ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", (5.4, "Medium")),
    ("AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", (8.8, "High")),
    ("AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", (9.1, "Critical")),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", (10.0, "Critical")),
    ("AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H", (7.0, "High")),
])
def test_cvss_score_with_all_metrics(vector_text, expected):
    fields = parse(vector_text)
    assert cvss(fields) == expected
    assert vector(fields) == vector_text
    assert assumed(fields) == []


def parse(vector_text: str) -> dict:
    names = {"AV": "attack_vector", "AC": "attack_complexity", "PR": "privileges_required", "UI": "user_interaction",
             "S": "scope", "C": "confidentiality_impact", "I": "integrity_impact", "A": "availability_impact"}
    values = {
        "AV": {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"},
        "UI": {"N": "NONE", "R": "REQUIRED"},
        "S": {"U": "UNCHANGED", "C": "CHANGED"},
    }
    levels = {"N": "NONE", "L": "LOW", "H": "HIGH"}
    return {names[k]: values.get(k, levels)[v] for k, v in (part.split(":") for part in vector_text.split("/"))}


def test_cvss_needs_all_metrics():
    assert cvss({"attack_vector": "NETWORK"}) is None


def test_vector_and_summary():
    assert vector(RESULT) == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    text = summary(RESULT, cvss(RESULT))
    assert text.startswith("A remote attacker without an account could read data, modify data and disrupt the service")
    assert "9.8 (Critical)" in text


def test_latin_replaces_unicode():
    assert latin("≤ 2.0 “quoted” – ok") == '<= 2.0 "quoted" - ok'
    assert latin(None) == ""


def test_build_pdf(service):
    pdf = service.build("SQL injection in Acme Shop ≤ 2.3.1 via “username”.", RESULT, "alice", "qwen3:1.7b", "abcd1234")

    assert pdf.startswith(b"%PDF")
    assert b"Vulnerability report abcd1234" in pdf


def test_build_pdf_with_empty_result(service):
    pdf = service.build("Something odd happens in a product.", {"cwe": [], "products": []}, "alice", "qwen3:1.7b", "x")

    assert pdf.startswith(b"%PDF")


def test_cwe_details_are_loaded(service):
    detail = service.knowledge.cwe_details["CWE-89"]

    assert detail["description"].startswith("The product constructs")
    assert detail["mitigations"]


def test_summary_mentions_complexity_and_scope():
    result = {**RESULT, "attack_complexity": "HIGH", "scope": "CHANGED"}
    text = summary(result, cvss(result))
    assert "conditions the attacker does not fully control" in text
    assert "beyond the vulnerable component" in text


def test_report_names_assumed_metrics_only_when_missing(service):
    old = {k: v for k, v in RESULT.items() if k not in ("attack_complexity", "scope")}
    assert "attack complexity Low and scope Unchanged" in service._assumption(old)
    assert service._assumption(RESULT) == ""
