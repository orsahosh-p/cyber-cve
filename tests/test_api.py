import time

import pytest
import requests
from fastapi.testclient import TestClient

from server.api import dependencies
from server.api.api import app
from engine.exceptions import LLMInvalidResponseError, LLMUnavailableError
from server.core.security import totp
from tests.conftest import answer, wipe

PASSWORD = "correct-horse-1"
DESCRIPTION = "Stored XSS in Acme Portal before 1.0 allows attackers to inject scripts."
NVD_DATA = {"cve_id": "CVE-2024-0001", "description": DESCRIPTION, **answer()}


@pytest.fixture(autouse=True)
def clean_state():
    dependencies.job_service.wait()
    wipe(dependencies.db)
    dependencies.extract_limiter.hits.clear()
    dependencies.login_limiter.hits.clear()
    dependencies.metrics.endpoints.clear()
    dependencies.metrics.extractions.clear()


@pytest.fixture
def anonymous():
    return TestClient(app)


def make_user(username: str, role: str = "user", pro: bool = False, verified: bool = True):
    users = dependencies.user_service
    users.register(username, PASSWORD, role, email=f"{username}@example.com")
    if verified:
        users.verify_email(users.verification_token(username)[1])
    if pro:
        users.set_plan(username, "pro")


def signed_in(username: str, role: str = "user", pro: bool = False) -> TestClient:
    make_user(username, role, pro)
    client = TestClient(app)
    assert client.post("/auth/login", json={"username": username, "password": PASSWORD}).status_code == 200
    return client


@pytest.fixture
def user():
    return signed_in("alice")


@pytest.fixture
def admin():
    return signed_in("root", "admin")


@pytest.fixture
def fake_llm(monkeypatch):
    def process(description, model=None, prompt=None, options=None):
        return {"description": description, **answer()}

    monkeypatch.setattr(dependencies.llm_service, "process", process)


@pytest.fixture
def fake_nvd(monkeypatch):
    real_fetch = dependencies.cve_service.fetch_data

    def fetch_data(cve_id):
        if cve_id == "CVE-2024-9999":
            return {"vulnerabilities": []}
        if cve_id == "CVE-2024-5000":
            raise requests.ConnectionError("down")
        if not cve_id.startswith("CVE-"):
            return real_fetch(cve_id)
        return {"id": cve_id}

    def process(data):
        if not data.get("id"):
            return dependencies.cve_service.__class__.process(dependencies.cve_service, data)
        return {**NVD_DATA, "cve_id": data["id"]}

    monkeypatch.setattr(dependencies.cve_service, "fetch_data", fetch_data)
    monkeypatch.setattr(dependencies.cve_service, "process", process)


def test_pages_are_served(anonymous):
    for page in ("/", "/login.html", "/admin.html", "/account.html", "/welcome.html", "/batch.html", "/favicon.svg"):
        assert anonymous.get(page).status_code == 200


def test_security_headers(anonymous):
    response = anonymous.get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_extract_requires_sign_in(anonymous):
    response = anonymous.post("/extract", json={"description": DESCRIPTION})

    assert response.status_code == 401
    assert response.json() == {"detail": "Sign in first"}


def test_extract(user, fake_llm):
    response = user.post("/extract", json={"description": DESCRIPTION})

    assert response.status_code == 200
    assert response.json()["cwe"] == ["CWE-79"]
    assert user.get("/auth/me").json()["usage"]["requests"] == 1


@pytest.mark.parametrize("body", [{}, {"description": "short"}, {"description": "x" * 5001}])
def test_extract_validates_input(user, body):
    assert user.post("/extract", json=body).status_code == 422


@pytest.mark.parametrize("error, status", [
    (LLMUnavailableError("down"), 503),
    (LLMInvalidResponseError("bad json"), 502),
])
def test_model_errors(user, monkeypatch, error, status):
    def process(*args, **kwargs):
        raise error

    monkeypatch.setattr(dependencies.llm_service, "process", process)
    response = user.post("/extract", json={"description": DESCRIPTION})

    assert response.status_code == status
    assert response.json()["detail"] == str(error)


def test_unexpected_error_is_hidden(monkeypatch):
    make_user("bob")
    client = TestClient(app, raise_server_exceptions=False)
    client.post("/auth/login", json={"username": "bob", "password": PASSWORD})

    def process(*args, **kwargs):
        raise RuntimeError("secret internals")

    monkeypatch.setattr(dependencies.llm_service, "process", process)
    response = client.post("/extract", json={"description": DESCRIPTION})

    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}


def test_extract_rate_limit(user, fake_llm, monkeypatch):
    monkeypatch.setattr(dependencies.extract_limiter, "limit", 2)

    statuses = [user.post("/extract", json={"description": DESCRIPTION}).status_code for _ in range(3)]

    assert statuses == [200, 200, 429]
    assert "Retry-After" in user.post("/extract", json={"description": DESCRIPTION}).headers


def test_model_name(user):
    assert user.get("/model").json() == {"model": "qwen3:1.7b"}


def test_register_and_me(anonymous):
    response = anonymous.post("/auth/register", json={"username": "Carol", "email": "Carol@Example.com", "password": PASSWORD})

    assert response.status_code == 201
    assert response.json()["username"] == "carol"
    assert anonymous.get("/auth/me").json()["role"] == "user"


@pytest.mark.parametrize("username, email, password, status", [
    ("alice", "new@example.com", PASSWORD, 409),
    ("newbie", "alice@example.com", PASSWORD, 409),
    ("bad name!", "x@example.com", PASSWORD, 400),
    ("dave", "dave@example.com", "short", 400),
    ("dave", "dave@example.com", "password123", 400),
    ("dave", "dave@example.com", "dave-the-best-1", 400),
    ("dave", "not-an-email", PASSWORD, 400),
    ("dave", None, PASSWORD, 422),
])
def test_register_errors(user, anonymous, username, email, password, status):
    body = {"username": username, "password": password, **({"email": email} if email else {})}
    assert anonymous.post("/auth/register", json=body).status_code == status


def test_wrong_password(user, anonymous):
    response = anonymous.post("/auth/login", json={"username": "alice", "password": "wrong-password"})

    assert response.status_code == 401


def test_login_rate_limit(anonymous, monkeypatch):
    monkeypatch.setattr(dependencies.login_limiter, "limit", 2)
    body = {"username": "nobody", "password": "wrong-password"}

    statuses = [anonymous.post("/auth/login", json=body).status_code for _ in range(3)]

    assert statuses == [401, 401, 429]


def test_logout(user):
    assert user.post("/auth/logout").status_code == 204
    assert user.get("/auth/me").status_code == 401


def test_forged_cookie_is_rejected(anonymous):
    anonymous.cookies.set("session", "e30.forged")

    assert anonymous.get("/auth/me").status_code == 401


def test_change_password_ends_other_sessions(user):
    other = TestClient(app)
    other.post("/auth/login", json={"username": "alice", "password": PASSWORD})

    response = user.post("/auth/me/password", json={"old_password": PASSWORD, "new_password": "new-password-2"})

    assert response.status_code == 200
    assert user.get("/auth/me").status_code == 200
    assert other.get("/auth/me").status_code == 401


def test_change_password_needs_old_one(user):
    response = user.post("/auth/me/password", json={"old_password": "wrong-password", "new_password": "new-password-2"})

    assert response.status_code == 401


def test_api_key(user, anonymous, fake_llm):
    key = user.post("/auth/me/api-key").json()["api_key"]

    response = anonymous.post("/extract", json={"description": DESCRIPTION}, headers={"X-API-Key": key})
    assert response.status_code == 200
    assert user.get("/auth/me").json()["has_api_key"] is True

    assert user.delete("/auth/me/api-key").status_code == 204
    assert anonymous.post("/extract", json={"description": DESCRIPTION}, headers={"X-API-Key": key}).status_code == 401


def test_invalid_api_key(anonymous):
    assert anonymous.get("/auth/me", headers={"X-API-Key": "cve_wrong"}).status_code == 401


def test_tester_is_admin_only(user):
    assert user.get("/test/config").status_code == 403
    assert user.post("/test/run", json={"model": "qwen3:1.7b"}).status_code == 403
    assert user.get("/admin/metrics").status_code == 403


def test_tester_config(admin):
    data = admin.get("/test/config").json()

    assert data["models"] == ["qwen3:1.7b"]
    assert data["prompt"]
    assert data["cve_ids"]


def test_tester_run(admin, fake_llm, fake_nvd):
    response = admin.post("/test/run", json={"model": "qwen3:1.7b", "cve_ids": ["CVE-2024-0001"]})

    assert response.status_code == 200
    assert response.json()[0]["score"] == 100
    assert response.json()[0]["mismatches"] == []


@pytest.mark.parametrize("body, status", [
    ({"model": "other-model", "cve_ids": ["CVE-2024-0001"]}, 400),
    ({"model": "qwen3:1.7b", "cve_ids": ["not-a-cve"]}, 400),
    ({"model": "qwen3:1.7b", "cve_ids": ["CVE-2024-9999"]}, 404),
    ({"model": "qwen3:1.7b", "cve_ids": ["CVE-2024-5000"]}, 502),
])
def test_tester_errors(admin, fake_llm, fake_nvd, body, status):
    response = admin.post("/test/run", json=body)

    assert response.status_code == status
    assert isinstance(response.json()["detail"], str)


def test_admin_metrics(admin, user, fake_llm):
    user.post("/extract", json={"description": DESCRIPTION})
    user.post("/extract", json={})

    data = admin.get("/admin/metrics").json()

    endpoint = next(e for e in data["endpoints"] if e["path"] == "POST /extract")
    assert endpoint["count"] == 2
    assert endpoint["errors"] == 1
    assert data["extractions"] >= 1


def test_admin_users_hide_secrets(admin):
    users = admin.get("/admin/users").json()

    assert {u["username"] for u in users} == {"root"}
    assert "password" not in users[0]


@pytest.mark.parametrize("path, expected", [
    ("/extract", True),
    ("/auth/me", True),
    ("/admin/metrics", True),
    ("/admin.html", False),
    ("/tester.css", False),
    ("/", False),
])
def test_only_api_paths_are_measured(path, expected):
    from server.api.api import is_api

    assert is_api(path) is expected


def test_health(anonymous):
    data = anonymous.get("/health").json()

    assert data["status"] == "ok"
    assert data["version"]


def test_ready(anonymous, monkeypatch):
    class Tags:
        def raise_for_status(self):
            pass

        def json(self):
            return {"models": [{"name": "qwen3:1.7b"}, {"name": "nomic-embed-text:latest"}]}

    from server.api import api as api_module
    monkeypatch.setattr(api_module.requests, "get", lambda *a, **k: Tags())
    monkeypatch.setattr(type(dependencies.llm_service.retrieval), "ready", property(lambda self: True))

    response = anonymous.get("/ready")
    assert response.status_code == 200
    assert response.json()["checks"] == {"qwen3:1.7b": True, "nomic-embed-text": True, "examples": True, "database": True}


def test_not_ready_without_ollama(anonymous, monkeypatch):
    from server.api import api as api_module

    def down(*args, **kwargs):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(api_module.requests, "get", down)
    response = anonymous.get("/ready")

    assert response.status_code == 503
    assert response.json()["checks"]["ollama"] is False


def test_request_id_and_headers(anonymous):
    generated = anonymous.get("/health")
    assert len(generated.headers["X-Request-ID"]) == 12
    assert "frame-ancestors 'none'" in generated.headers["Content-Security-Policy"]

    passed = anonymous.get("/health", headers={"X-Request-ID": "trace-1234567"})
    assert passed.headers["X-Request-ID"] == "trace-1234567"
    assert anonymous.get("/health", headers={"X-Request-ID": "bad id!"}).headers["X-Request-ID"] != "bad id!"
    assert "Content-Security-Policy" not in anonymous.get("/docs").headers


def test_metrics_group_paths_by_route(admin, user, fake_llm):
    dependencies.user_service.set_plan("alice", "pro")
    job_id = user.post("/jobs", json={"descriptions": [DESCRIPTION]}).json()["id"]
    dependencies.job_service.wait()
    user.get(f"/jobs/{job_id}")

    paths = {e["path"] for e in admin.get("/admin/metrics").json()["endpoints"]}
    assert "GET /jobs/{job_id}" in paths
    assert f"GET /jobs/{job_id}" not in paths


def test_export_my_data(user, fake_llm):
    user.post("/feedback", json={"description": DESCRIPTION, "answer": answer()})
    response = user.get("/auth/me/export")

    assert "attachment" in response.headers["content-disposition"]
    data = response.json()
    assert data["account"]["username"] == "alice"
    assert len(data["feedback"]) == 1
    assert any(e["action"] == "login" for e in data["activity"])


def test_delete_my_account(user):
    assert user.request("DELETE", "/auth/me", json={"password": "wrong-password"}).status_code == 401
    assert user.request("DELETE", "/auth/me", json={"password": PASSWORD}).status_code == 204
    assert user.get("/auth/me").status_code == 401
    assert dependencies.user_service.get("alice") is None


def test_last_admin_cannot_delete_self(admin):
    assert admin.request("DELETE", "/auth/me", json={"password": PASSWORD}).status_code == 409


def test_missing_page_shows_404_page(anonymous):
    response = anonymous.get("/no/such/page")

    assert response.status_code == 404
    assert "text/html" in response.headers["content-type"]
    assert "not found" in response.text


def test_daily_quota(user, fake_llm, monkeypatch):
    monkeypatch.setattr(dependencies.user_service, "quota", 1)

    assert user.post("/extract", json={"description": DESCRIPTION}).status_code == 200
    response = user.post("/extract", json={"description": DESCRIPTION})

    assert response.status_code == 429
    assert "Daily limit" in response.json()["detail"]
    assert user.get("/auth/me").json()["quota"] == {"used": 1, "limit": 1}


def test_two_factor_sign_in(user, anonymous):
    secret = user.post("/auth/me/2fa/setup").json()["secret"]
    assert user.post("/auth/me/2fa/enable", json={"code": "000000"}).status_code == 400
    assert user.post("/auth/me/2fa/enable", json={"code": totp(secret, time.time() - 30)}).json()["two_factor"] is True

    body = {"username": "alice", "password": PASSWORD}
    response = anonymous.post("/auth/login", json=body)
    assert response.status_code == 401
    assert response.json() == {"detail": "Two-factor code required", "two_factor": True}
    assert anonymous.post("/auth/login", json={**body, "code": "000000"}).status_code == 401
    assert anonymous.post("/auth/login", json={**body, "code": totp(secret)}).status_code == 200
    assert anonymous.post("/auth/login", json={**body, "code": totp(secret)}).status_code == 401  # a code works once

    off = user.post("/auth/me/2fa/disable", json={"password": PASSWORD, "code": totp(secret, time.time() + 30)})
    assert off.json()["two_factor"] is False


def test_activity_and_audit(user, admin):
    actions = [e["action"] for e in user.get("/auth/me/activity").json()]
    assert "login" in actions

    log = admin.get("/admin/audit").json()
    assert {"alice", "root"} <= {e["user"] for e in log}


def test_admin_manages_users(admin, user):
    assert admin.patch("/admin/users/alice", json={"role": "admin"}).json()["role"] == "admin"
    assert admin.patch("/admin/users/alice", json={"disabled": True}).json()["disabled"] is True
    assert user.get("/auth/me").status_code == 401

    temporary = admin.post("/admin/users/alice/reset-password").json()["password"]
    admin.patch("/admin/users/alice", json={"disabled": False})
    assert TestClient(app).post("/auth/login", json={"username": "alice", "password": temporary}).status_code == 200

    assert admin.delete("/admin/users/alice").status_code == 204
    assert admin.delete("/admin/users/alice").status_code == 404


def test_admin_cannot_change_self(admin):
    assert admin.patch("/admin/users/root", json={"role": "user"}).status_code == 403
    assert admin.delete("/admin/users/root").status_code == 403


def test_feedback_review(user, admin, monkeypatch):
    added = []
    monkeypatch.setattr(dependencies.llm_service.retrieval, "add", lambda examples: added.extend(examples) or len(examples))
    corrected = {**answer(attack_vector="LOCAL")}

    sent = user.post("/feedback", json={"description": DESCRIPTION, "answer": corrected, "original": answer()})
    assert sent.status_code == 201
    assert sent.json()["changed"] == ["attack_vector"]
    assert user.get("/feedback").json()[0]["status"] == "pending"
    assert user.get("/admin/feedback").status_code == 403

    pending = admin.get("/admin/feedback?status=pending").json()
    assert len(pending) == 1
    approved = admin.post(f"/admin/feedback/{pending[0]['id']}/approve").json()
    assert approved["status"] == "approved"
    assert added[0]["answer"]["attack_vector"] == "LOCAL"
    assert admin.post(f"/admin/feedback/{pending[0]['id']}/reject").status_code == 409


def test_feedback_validation(user):
    bad = {**answer(), "attack_vector": "SPACE"}

    assert user.post("/feedback", json={"description": DESCRIPTION, "answer": bad}).status_code == 422


def test_jobs(user, admin, fake_llm):
    dependencies.user_service.set_plan("alice", "pro")
    other = signed_in("bob")
    created = user.post("/jobs", json={"descriptions": [DESCRIPTION, DESCRIPTION]})
    assert created.status_code == 202
    job_id = created.json()["id"]
    dependencies.job_service.wait()

    job = user.get(f"/jobs/{job_id}").json()
    assert job["status"] == "done"
    assert job["done"] == 2
    assert job["items"][0]["result"]["cwe"] == ["CWE-79"]
    assert user.get("/jobs").json()[0]["id"] == job_id
    assert user.get("/auth/me").json()["quota"]["used"] == 2

    assert other.get(f"/jobs/{job_id}").status_code == 404
    assert admin.get(f"/jobs/{job_id}").status_code == 200

    csv = user.get(f"/jobs/{job_id}/export?format=csv")
    assert csv.headers["content-type"].startswith("text/csv")
    assert csv.text.count("CWE-79") == 2
    assert len(user.get(f"/jobs/{job_id}/export?format=json").json()) == 2
    assert user.get(f"/jobs/{job_id}/export?format=xml").status_code == 400
    assert user.delete(f"/jobs/{job_id}").status_code == 409


@pytest.mark.parametrize("descriptions, status", [([], 422), (["short"], 400), (["x" * 20] * 1001, 422)])
def test_job_validation(user, descriptions, status):
    dependencies.user_service.set_plan("alice", "pro")
    assert user.post("/jobs", json={"descriptions": descriptions}).status_code == status


def test_job_quota(user, monkeypatch):
    dependencies.user_service.set_plan("alice", "pro")
    monkeypatch.setattr(dependencies.user_service, "pro_quota", 2)

    assert user.post("/jobs", json={"descriptions": [DESCRIPTION] * 3}).status_code == 429


def test_page_error_shows_500_page():
    def broken():
        raise RuntimeError("broken page")

    app.add_api_route("/broken-page", broken)
    app.router.routes.insert(0, app.router.routes.pop())
    response = TestClient(app, raise_server_exceptions=False).get("/broken-page")

    assert response.status_code == 500
    assert "something went wrong" in response.text


def test_openapi_has_examples(anonymous):
    spec = anonymous.get("/openapi.json").json()

    extract = spec["paths"]["/extract"]["post"]
    assert extract["responses"]["200"]["content"]["application/json"]["example"]["cwe"] == ["CWE-89"]
    assert {"429", "503"} <= set(extract["responses"])
    assert spec["info"]["title"] == "cyber/cve"


def test_report_pdf(user):
    result = {key: value for key, value in answer().items()}
    response = user.post("/report", json={"description": DESCRIPTION, "result": {**result, "context": {"confidence": 0.8}}})

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"].startswith('attachment; filename="cve-report-')
    assert response.content.startswith(b"%PDF")


def test_report_validation(user, anonymous):
    bad = {**answer(), "attack_vector": "SPACE"}

    assert user.post("/report", json={"description": DESCRIPTION, "result": bad}).status_code == 422
    assert anonymous.post("/report", json={"description": DESCRIPTION, "result": answer()}).status_code == 401


def test_job_item_report(user, fake_llm):
    dependencies.user_service.set_plan("alice", "pro")
    job_id = user.post("/jobs", json={"descriptions": [DESCRIPTION]}).json()["id"]
    dependencies.job_service.wait()

    response = user.get(f"/jobs/{job_id}/items/0/report")
    assert response.content.startswith(b"%PDF")
    assert user.get(f"/jobs/{job_id}/items/5/report").status_code == 404
    assert signed_in("carol").get(f"/jobs/{job_id}/items/0/report").status_code == 404


def test_chat_history(user, fake_llm):
    first = user.post("/extract", json={"description": DESCRIPTION}).json()
    assert first["extraction_id"] and first["chat_id"]
    second = user.post("/extract", json={"description": DESCRIPTION + " Again.", "chat_id": first["chat_id"]}).json()
    assert second["chat_id"] == first["chat_id"]

    chats = user.get("/chats").json()
    assert [(c["id"], c["count"]) for c in chats] == [(first["chat_id"], 2)]
    assert chats[0]["title"].startswith("Stored XSS in Acme Portal")

    chat = user.get(f"/chats/{first['chat_id']}").json()
    assert [m["id"] for m in chat["messages"]] == [first["extraction_id"], second["extraction_id"]]
    assert chat["messages"][0]["data"]["cwe"] == ["CWE-79"]
    assert chat["messages"][0]["feedback"] is False

    renamed = user.patch(f"/chats/{first['chat_id']}", json={"title": "Acme review"}).json()
    assert renamed["title"] == "Acme review"

    assert user.delete(f"/chats/{first['chat_id']}").status_code == 204
    assert user.get("/chats").json() == []
    assert user.get(f"/chats/{first['chat_id']}").status_code == 404


def test_chats_are_private(user, admin, fake_llm):
    chat_id = user.post("/extract", json={"description": DESCRIPTION}).json()["chat_id"]

    assert admin.get(f"/chats/{chat_id}").status_code == 404
    assert admin.delete(f"/chats/{chat_id}").status_code == 404
    assert admin.post("/extract", json={"description": DESCRIPTION, "chat_id": chat_id}).status_code == 404
    assert admin.get("/chats").json() == []


def test_api_calls_stay_outside_chats(user, anonymous, fake_llm):
    key = user.post("/auth/me/api-key").json()["api_key"]
    data = anonymous.post("/extract", json={"description": DESCRIPTION}, headers={"X-API-Key": key}).json()

    assert data["extraction_id"] and data["chat_id"] is None
    assert user.get("/chats").json() == []
    assert len(user.get("/auth/me/export").json()["extractions"]) == 1


def test_feedback_marks_the_message(user, fake_llm):
    first = user.post("/extract", json={"description": DESCRIPTION}).json()
    body = {"description": DESCRIPTION, "answer": answer(attack_vector="LOCAL"), "original": answer(),
            "extraction_id": first["extraction_id"]}

    assert user.post("/feedback", json=body).status_code == 201
    assert user.get(f"/chats/{first['chat_id']}").json()["messages"][0]["feedback"] is True
    assert user.post("/feedback", json={**body, "extraction_id": 999999}).status_code == 404


def test_admin_analytics(admin, user, fake_llm):
    dependencies.user_service.set_plan("alice", "pro")
    user.post("/extract", json={"description": DESCRIPTION})
    user.post("/jobs", json={"descriptions": [DESCRIPTION]})
    dependencies.job_service.wait()
    TestClient(app).post("/auth/login", json={"username": "alice", "password": "wrong-password"})

    data = admin.get("/admin/analytics?days=7").json()
    assert data["days"] == 7 and len(data["daily"]) == 7
    totals = data["totals"]
    assert totals["users"] == 2 and totals["active_today"] == 2
    assert totals["extractions_today"] == 2 and totals["jobs"] == 1 and totals["failed_logins_24h"] == 1
    assert data["daily"][-1]["failed_logins"] == 1
    assert {a["action"] for a in data["actions"]} >= {"login", "login_failed", "job_created"}
    assert data["top_users"][0]["username"] == "alice"
    assert sum(s["count"] for s in data["severity"]) == 1
    assert data["top_cwe"] == [{"cwe": "CWE-79", "count": 1}]
    assert admin.get("/admin/analytics?days=13").json()["days"] == 30
    assert user.get("/admin/analytics").status_code == 403


def test_admin_system_load(admin, user):
    dependencies.system_monitor.sample()
    data = admin.get("/admin/system").json()

    assert 0 <= data["cpu"] <= 100 and data["cpu_count"] >= 1
    assert data["memory"]["total_mb"] > 0 and data["process"]["rss_mb"] > 0
    assert data["jobs"] == {"queued_items": 0, "running_items": 0}
    assert set(data["series"][-1]) == {"t", "cpu", "memory", "process_mb", "rpm", "errors_pm", "extractions_pm"}
    assert user.get("/admin/system").status_code == 403


def test_audit_filters(admin, user):
    actions = admin.get("/admin/audit/actions").json()
    assert "login" in actions

    only_alice = admin.get("/admin/audit?user=alice").json()
    assert only_alice and {e["user"] for e in only_alice} == {"alice"}
    assert {e["action"] for e in admin.get("/admin/audit?action=login").json()} == {"login"}


def last_link(path: str) -> str:
    text = dependencies.email_service.outbox[-1]["text"]
    return text.split(path, 1)[1].split()[0]


def test_email_confirmation(anonymous, fake_llm):
    body = {"username": "erin", "email": "Erin@Example.com", "password": PASSWORD}
    assert anonymous.post("/auth/register", json=body).status_code == 201
    mail = dependencies.email_service.outbox[-1]
    assert mail["to"] == "erin@example.com" and "/auth/verify-email?token=" in mail["text"]

    me = anonymous.get("/auth/me").json()
    assert me["email"] == "erin@example.com" and me["email_verified"] is False
    blocked = anonymous.post("/extract", json={"description": DESCRIPTION})
    assert blocked.status_code == 403 and "Confirm your e-mail" in blocked.json()["detail"]

    token = last_link("/auth/verify-email?token=")
    response = anonymous.get(f"/auth/verify-email?token={token}", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"].endswith("email=confirmed")
    assert anonymous.get("/auth/me").json()["email_verified"] is True
    assert anonymous.post("/extract", json={"description": DESCRIPTION}).status_code == 200
    again = anonymous.get(f"/auth/verify-email?token={token}", follow_redirects=False)
    assert again.headers["location"].endswith("email=invalid")


def test_sign_in_with_email(user, anonymous):
    response = anonymous.post("/auth/login", json={"username": "ALICE@example.com", "password": PASSWORD})
    assert response.status_code == 200 and response.json()["username"] == "alice"


def test_password_reset_by_email(user, anonymous):
    neutral = anonymous.post("/auth/forgot", json={"email": "nobody@example.com"})
    assert neutral.status_code == 202
    sent = len(dependencies.email_service.outbox)
    assert anonymous.post("/auth/forgot", json={"email": "alice@example.com"}).json() == neutral.json()
    assert len(dependencies.email_service.outbox) == sent + 1

    token = last_link("/reset.html?token=")
    assert anonymous.post("/auth/reset", json={"token": token, "password": "short"}).status_code == 400
    assert anonymous.post("/auth/reset", json={"token": token, "password": "brand-new-secret-9"}).status_code == 200
    assert anonymous.post("/auth/reset", json={"token": token, "password": "another-secret-9"}).status_code == 400
    assert user.get("/auth/me").status_code == 401  # old sessions end
    login = {"username": "alice", "password": "brand-new-secret-9"}
    assert anonymous.post("/auth/login", json=login).status_code == 200


def test_change_email_needs_new_confirmation(user):
    response = user.post("/auth/me/email", json={"email": "alice@new.example", "password": PASSWORD})
    assert response.status_code == 200 and response.json()["email_verified"] is False
    assert dependencies.email_service.outbox[-1]["to"] == "alice@new.example"
    assert user.post("/auth/me/email", json={"email": "x@example.com", "password": "wrong-password"}).status_code == 401
    assert user.post("/auth/me/email/verify").status_code == 202


def test_temporary_password_must_be_changed(admin, user):
    temporary = admin.post("/admin/users/alice/reset-password").json()["password"]
    client = TestClient(app)
    assert client.post("/auth/login", json={"username": "alice", "password": temporary}).json()["must_change_password"]
    assert client.post("/extract", json={"description": DESCRIPTION}).status_code == 403
    assert client.post("/auth/me/password", json={"old_password": temporary, "new_password": "fresh-secret-77"}).status_code == 200
    assert client.get("/auth/me").json()["must_change_password"] is False


def test_sign_out_everywhere(user):
    other = TestClient(app)
    other.post("/auth/login", json={"username": "alice", "password": PASSWORD})

    assert user.post("/auth/me/sessions/end").status_code == 200
    assert other.get("/auth/me").status_code == 401
    assert user.get("/auth/me").status_code == 200


def test_cross_site_changes_are_refused(user):
    response = user.post("/auth/me/api-key", headers={"Origin": "https://evil.example"})
    assert response.status_code == 403
    assert user.post("/auth/me/api-key", headers={"Origin": "http://testserver"}).status_code == 200


def test_batches_are_open_to_everyone(user):
    assert user.post("/jobs", json={"descriptions": [DESCRIPTION]}).status_code == 202


def test_billing_without_stripe(user):
    info = user.get("/billing").json()
    assert info["name"] == "free" and info["checkout"] is False and info["pro"]["batch"] is True
    assert user.post("/billing/checkout").status_code == 503


def test_stripe_webhook(user, monkeypatch):
    import hashlib
    import hmac
    import json as jsonlib

    billing = dependencies.billing_service
    monkeypatch.setattr(billing, "webhook_secret", "whsec_test")
    monkeypatch.setattr(billing, "secret", None)
    user_id = dependencies.user_service.get("alice")["id"]

    def post(event, secret="whsec_test", stamp=None):
        payload = jsonlib.dumps(event).encode()
        stamp = stamp or int(time.time())
        sig = hmac.new(secret.encode(), f"{stamp}.".encode() + payload, hashlib.sha256).hexdigest()
        return TestClient(app).post("/billing/webhook", content=payload, headers={"Stripe-Signature": f"t={stamp},v1={sig}"})

    completed = {"type": "checkout.session.completed", "data": {"object": {
        "mode": "subscription", "client_reference_id": str(user_id), "customer": "cus_1", "subscription": "sub_1"}}}
    assert post(completed, secret="wrong").status_code == 400
    assert post(completed, stamp=int(time.time()) - 3600).status_code == 400
    assert post(completed).status_code == 200
    assert user.get("/auth/me").json()["plan"]["name"] == "pro"

    cancelled = {"type": "customer.subscription.deleted", "data": {"object": {
        "id": "sub_1", "customer": "cus_1", "status": "canceled", "current_period_end": int(time.time())}}}
    assert post(cancelled).status_code == 200
    assert user.get("/auth/me").json()["plan"]["name"] == "free"


def test_extract_by_cve_id(user, fake_llm, fake_nvd):
    data = user.post("/extract", json={"description": " cve-2024-0001 "}).json()

    assert data["cve_id"] == "CVE-2024-0001"
    assert data["description"] == DESCRIPTION
    assert data["nvd"]["attack_vector"] == "NETWORK" and set(data["nvd"]) == {
        "cwe", "products", "attack_vector", "attack_complexity", "privileges_required", "user_interaction", "scope",
        "confidentiality_impact", "integrity_impact", "availability_impact"}
    message = user.get(f"/chats/{data['chat_id']}").json()["messages"][0]
    assert message["data"]["cve_id"] == "CVE-2024-0001"
    assert user.get("/chats").json()[0]["title"] == "CVE-2024-0001"
    assert user.post("/extract", json={"description": "CVE-2024-9999"}).status_code == 404


# ---------- Mac app download ----------

@pytest.fixture
def downloads(tmp_path, monkeypatch):
    from server import config
    monkeypatch.setattr(config, "DOWNLOADS_DIR", tmp_path)
    return tmp_path


def test_mac_download_without_an_account(anonymous, downloads):
    (downloads / "cyber-cve-0.1.0.dmg").write_bytes(b"old")
    (downloads / "cyber-cve-0.2.0.dmg").write_bytes(b"new dmg")
    (downloads / "cyber-cve-0.2.0.dmg.sha256").write_text("abc123  cyber-cve-0.2.0.dmg\n")

    info = anonymous.get("/downloads/mac").json()
    assert info["available"] and info["version"] == "0.2.0" and info["size"] == 7 and info["sha256"] == "abc123"

    response = anonymous.get(info["url"])
    assert response.status_code == 200 and response.content == b"new dmg"
    assert response.headers["content-type"] == "application/x-apple-diskimage"
    assert "cyber-cve-0.2.0.dmg" in response.headers["content-disposition"]


def test_mac_download_not_published(anonymous, downloads):
    assert anonymous.get("/downloads/mac").json()["available"] is False
    assert anonymous.get("/downloads/mac/cyber-cve-0.1.0.dmg").status_code == 404


def test_mac_download_serves_only_listed_dmg_files(anonymous, downloads):
    (downloads / "cyber-cve-0.1.0.dmg").write_bytes(b"dmg")
    (downloads / "notes.txt").write_text("secret")
    for name in ("notes.txt", "..%2Fconfig.py", "cyber-cve-0.1.0.dmg.sha256", "cyber-cve-9.9.9.dmg"):
        assert anonymous.get(f"/downloads/mac/{name}").status_code == 404
