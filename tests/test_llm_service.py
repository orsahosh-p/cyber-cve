import json
from json import dumps

import pytest
import requests

from engine.exceptions import InvalidInputError, LLMInvalidResponseError, LLMUnavailableError
from engine.llm_service import SCHEMA, LLMService, Options
from tests.conftest import answer, neighbour


class FakeResponse:

    def __init__(self, content: str):
        self.content = content

    def raise_for_status(self):
        pass

    def json(self):
        return {"message": {"content": self.content}}


def run(service, monkeypatch, model_answer: dict, neighbours: list[dict], options: Options | None = None):
    monkeypatch.setattr(service, "similar", lambda description, options: neighbours)
    monkeypatch.setattr(service, "extract", lambda *args, **kwargs: model_answer)
    return service.process("Stored XSS in Acme Portal before 1.0", options=options)


def test_get_product_normalizes_names_and_version():
    product = LLMService._get_product({"vendor": " Acme ", "product": "Web Portal", "version_end": "before 2.4.1"})

    assert product == {"vendor": "acme", "product": "web_portal", "version_end": "2.4.1"}


@pytest.mark.parametrize("version", [None, "all versions", ""])
def test_get_product_without_version(version):
    assert LLMService._get_product({"vendor": "a", "product": "b", "version_end": version})["version_end"] is None


def test_get_cwe_keeps_nvd_values():
    assert LLMService._get_cwe(" cwe-79 ") == "CWE-79"
    assert LLMService._get_cwe("NVD-CWE-noinfo") == "NVD-CWE-noinfo"


def test_cwe_candidates_are_most_common_first():
    neighbours = [neighbour("CWE-89")] * 3 + [neighbour("CWE-79")] * 5 + [neighbour("CWE-20")]

    assert LLMService.cwe_candidates(neighbours, Options(cwe_candidates=2)) == ["CWE-79", "CWE-89"]
    assert LLMService.cwe_candidates(neighbours, Options(cwe_candidates=0)) == []


def test_schema_limits_cwe_to_candidates():
    schema = LLMService.build_schema(Options(), ["CWE-79", "CWE-89"])

    assert schema["properties"]["cwe"]["items"]["enum"] == ["CWE-79", "CWE-89"]
    assert schema["properties"]["cwe"]["maxItems"] == 1
    assert SCHEMA["properties"]["cwe"] == {"type": "array", "items": {"type": "string"}}


def test_schema_options():
    assert LLMService.build_schema(Options(schema=False), ["CWE-79"]) == "json"
    assert LLMService.build_schema(Options(), []) is SCHEMA


def test_messages_contain_examples_and_candidates(service):
    neighbours = [neighbour("CWE-79"), neighbour("CWE-89")]
    messages = service.build_messages("New bug", None, Options(examples=1), neighbours, ["CWE-79"])

    assert [m["role"] for m in messages] == ["system", "user", "assistant", "user"]
    assert json.loads(messages[2]["content"]) == neighbours[0]["answer"]
    assert messages[-1]["content"].startswith("New bug")
    assert "- CWE-79:" in messages[-1]["content"]


def test_custom_prompt_replaces_instruction(service):
    messages = service.build_messages("New bug", "My prompt", Options(examples=0), [], [])

    assert messages[0] == {"role": "system", "content": "My prompt"}


def test_vote_overrides_model_when_neighbours_agree(service, monkeypatch):
    neighbours = [neighbour(attack_vector="LOCAL")] * 8 + [neighbour()] * 2

    result = run(service, monkeypatch, answer(), neighbours)

    assert result["attack_vector"] == "LOCAL"


def test_model_wins_when_neighbours_disagree(service, monkeypatch):
    neighbours = [neighbour(attack_vector="LOCAL")] * 6 + [neighbour(attack_vector="PHYSICAL")] * 4

    result = run(service, monkeypatch, answer(), neighbours)

    assert result["attack_vector"] == "NETWORK"


def test_vote_fills_missing_model_value(service, monkeypatch):
    neighbours = [neighbour(attack_vector="LOCAL")] * 6 + [neighbour(attack_vector="PHYSICAL")] * 4

    result = run(service, monkeypatch, answer(attack_vector=None), neighbours)

    assert result["attack_vector"] == "LOCAL"


def test_cwe_comes_from_model_by_default(service, monkeypatch):
    neighbours = [neighbour("CWE-89")] * 10

    result = run(service, monkeypatch, answer("CWE-79"), neighbours)

    assert result["cwe"] == ["CWE-79"]


def test_cwe_vote_when_enabled(service, monkeypatch):
    neighbours = [neighbour("CWE-89")] * 10

    result = run(service, monkeypatch, answer("CWE-79"), neighbours, Options(vote_fields=("cwe",)))

    assert result["cwe"] == ["CWE-89"]


def test_without_neighbours_model_answer_is_kept(service, monkeypatch):
    result = run(service, monkeypatch, answer(attack_vector="local"), [])

    assert result["attack_vector"] == "LOCAL"
    assert result["products"] == [{"vendor": "acme", "product": "portal", "version_end": "1.0"}]


def test_extract_retries_invalid_json(service, monkeypatch):
    calls = []

    def post(*args, **kwargs):
        calls.append(1)
        return FakeResponse("not json")

    monkeypatch.setattr(service.session, "post", post)

    with pytest.raises(LLMInvalidResponseError):
        service.extract("bug", neighbours=[])

    assert len(calls) == service.retries


def test_extract_reports_unavailable_model(service, monkeypatch):
    def post(*args, **kwargs):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(service.session, "post", post)

    with pytest.raises(LLMUnavailableError):
        service.extract("bug", neighbours=[])


def test_extract_sends_schema_and_candidates(service, monkeypatch):
    sent = {}

    def post(url, json, timeout):
        sent.update(json)
        return FakeResponse(dumps(answer()))

    monkeypatch.setattr(service.session, "post", post)

    service.extract("bug", neighbours=[neighbour("CWE-79")] * 3, options=Options(examples=2))

    assert sent["think"] is False
    assert sent["options"]["temperature"] == 0
    assert sent["format"]["properties"]["cwe"]["items"]["enum"] == ["CWE-79"]
    assert len(sent["messages"]) == 1 + 2 * 2 + 1


def test_session_retries_temporary_errors(service):
    retry = service.session.get_adapter("http://localhost").max_retries

    assert retry.total == 2
    assert retry.read == 0
    assert 503 in retry.status_forcelist
    assert "POST" in retry.allowed_methods


def test_context_explains_the_answer(service, monkeypatch):
    neighbours = [{**neighbour(attack_vector="LOCAL"), "cve_id": f"CVE-2020-{i}", "score": 0.9 - i / 100} for i in range(8)]
    neighbours += [{**neighbour(), "cve_id": "CVE-2020-8", "score": 0.5}] * 2

    context = run(service, monkeypatch, answer(), neighbours)["context"]

    assert context["fields"]["attack_vector"] == {"source": "vote", "agree": 8, "of": 10}
    assert context["fields"]["privileges_required"]["agree"] == 10
    assert context["cwe"][0]["id"] == "CWE-79"
    assert context["cwe"][0]["name"].startswith("Improper Neutralization")
    assert [s["cve_id"] for s in context["similar"]] == ["CVE-2020-0", "CVE-2020-1", "CVE-2020-2"]
    assert context["similar"][0]["similarity"] == 0.9


def test_context_without_neighbours(service, monkeypatch):
    context = run(service, monkeypatch, answer(), [])["context"]

    assert context["similar"] == []
    assert context["fields"]["attack_vector"] == {"source": "model", "agree": 0, "of": 0}


def test_not_a_vulnerability_is_rejected(service, monkeypatch):
    far = [{**neighbour(), "score": 0.5}] * 10

    with pytest.raises(InvalidInputError):
        run(service, monkeypatch, answer(), far)


def test_confidence(service, monkeypatch):
    neighbours = [neighbour(attack_vector="LOCAL")] * 7 + [neighbour()] * 3

    context = run(service, monkeypatch, answer(), neighbours)["context"]

    assert context["fields"]["attack_vector"] == {"source": "vote", "agree": 7, "of": 10}
    assert 0 < context["confidence"] <= 1


def test_low_agreement_is_marked_for_review(service, monkeypatch):
    neighbours = [neighbour(attack_vector="LOCAL")] * 5 + [neighbour(attack_vector="PHYSICAL")] * 5

    result = run(service, monkeypatch, answer(), neighbours)

    assert "attack_vector" in result["context"]["review"]


def test_complexity_and_scope_are_voted(service, monkeypatch):
    neighbours = [neighbour(attack_complexity="HIGH", scope="CHANGED")] * 8 + [neighbour()] * 2

    result = run(service, monkeypatch, answer(), neighbours)

    assert result["attack_complexity"] == "HIGH"
    assert result["scope"] == "CHANGED"
    assert result["context"]["fields"]["scope"] == {"source": "vote", "agree": 8, "of": 10}


def test_neighbours_without_new_metrics_do_not_vote(service, monkeypatch):
    old = {"description": "old example", "score": 0.9,
           "answer": {k: v for k, v in answer().items() if k not in ("attack_complexity", "scope")}}
    neighbours = [old] * 7 + [neighbour(scope="CHANGED")] * 3

    result = run(service, monkeypatch, answer(scope="UNCHANGED"), neighbours)

    assert result["scope"] == "CHANGED"
    assert result["context"]["fields"]["scope"] == {"source": "vote", "agree": 3, "of": 3}
    assert result["attack_vector"] == "NETWORK"


def test_model_value_kept_when_no_neighbour_knows_the_field(service, monkeypatch):
    old = {"description": "old example", "score": 0.9,
           "answer": {k: v for k, v in answer().items() if k != "scope"}}

    result = run(service, monkeypatch, answer(scope="CHANGED"), [old] * 10)

    assert result["scope"] == "CHANGED"
    assert result["context"]["fields"]["scope"] == {"source": "model", "agree": 0, "of": 0}


def test_schema_asks_for_complexity_and_scope(service):
    schema = service.build_schema(Options(), [])

    assert schema["properties"]["attack_complexity"] == {"enum": ["LOW", "HIGH"]}
    assert schema["properties"]["scope"] == {"enum": ["UNCHANGED", "CHANGED"]}
    assert {"attack_complexity", "scope"} <= set(schema["required"])
