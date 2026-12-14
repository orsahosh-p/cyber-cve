import pytest

from engine.exceptions import CVENotFoundError, InvalidInputError
from server.exceptions import ConflictError
from server.core.security import new_totp_secret, totp, totp_uri, verify_totp
from server.services.audit_service import AuditService
from server.services.feedback_service import FeedbackService
from server.services.job_service import JobService
from server.services.user_service import UserService
from tests.conftest import answer

PASSWORD = "correct-horse-1"


@pytest.fixture
def people(db):
    users = UserService(db)
    for name in ("alice", "bob", "root"):
        users.register(name, PASSWORD, "admin" if name == "root" else "user")
    return users


def test_totp_matches_rfc_6238():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    assert totp(secret, 59) == "287082"
    assert totp(secret, 1111111109) == "081804"


def test_totp_verify_and_uri():
    secret = new_totp_secret()

    assert verify_totp(secret, totp(secret))
    assert not verify_totp(secret, "000000")
    assert totp_uri(secret, "alice").startswith(f"otpauth://totp/cyber-cve:alice?secret={secret}")


def test_audit_log(db, people):
    log = AuditService(db)
    log.log("login", "alice", "1.2.3.4")
    log.log("login", "bob")
    log.log("password_changed", "alice", reason="test")

    assert [e["action"] for e in log.recent()] == ["password_changed", "login", "login"]
    assert [e["user"] for e in log.recent(user="alice")] == ["alice", "alice"]
    assert log.recent(limit=1)[0]["details"] == {"reason": "test"}
    assert log.recent(user="nobody") == []


def test_feedback_flow(db, people):
    feedback = FeedbackService(db)
    original = answer()
    corrected = answer(attack_vector="LOCAL")

    item = feedback.submit("alice", "Bug in Acme", corrected, original)
    assert item["changed"] == ["attack_vector"]
    assert FeedbackService(db).list(status="pending")[0]["id"] == item["id"]

    feedback.review(item["id"], "approved", "root")
    assert feedback.get(item["id"])["reviewed_by"] == "root"
    with pytest.raises(ConflictError):
        feedback.review(item["id"], "rejected", "root")
    with pytest.raises(CVENotFoundError):
        feedback.get("missing")

    assert feedback.example(item)["cve_id"] == f"FEEDBACK-{item['id']}"
    assert feedback.list(username="bob") == []


def fake_process(description, username):
    if "bad" in description:
        raise InvalidInputError("This does not look like a vulnerability description")
    if "boom" in description:
        raise RuntimeError("unexpected")
    return {"description": description, **answer()}


def test_jobs_process_in_background(db, people):
    jobs = JobService(db, fake_process)
    job = jobs.create("alice", ["SQL injection in Acme", "bad text here", "boom crash happens"])
    jobs.wait()

    done = jobs.get(job["id"])
    assert done["status"] == "done"
    assert [i["status"] for i in done["items"]] == ["done", "error", "error"]
    assert done["items"][0]["result"]["cwe"] == ["CWE-79"]
    assert "description" not in done["items"][0]["result"]
    assert done["items"][2]["error"] == "Internal error"
    assert jobs.summary(done) | {"created_at": None, "finished_at": None, "id": None} == {
        "id": None, "username": "alice", "status": "done", "created_at": None, "finished_at": None,
        "total": 3, "done": 1, "errors": 2, "progress": 1.0,
    }
    assert jobs.list("alice")[0]["id"] == job["id"]
    assert jobs.list("bob") == []

    csv = jobs.to_csv(done)
    assert csv.splitlines()[0].startswith("description,cwe,products,attack_vector")
    assert "acme/portal <= 1.0" in csv


def test_unfinished_jobs_resume_after_restart(db, people):
    paused = JobService(db, fake_process, start=False)
    job = paused.create("alice", ["SQL injection in Acme"])

    resumed = JobService(db, fake_process)
    resumed.wait()

    assert resumed.get(job["id"])["status"] == "done"
    assert JobService(db, fake_process, start=False).get(job["id"])["items"][0]["status"] == "done"


def test_cancel_job(db, people):
    jobs = JobService(db, fake_process, start=False)
    job = jobs.create("alice", ["one description", "two description"])

    cancelled = jobs.cancel(job["id"])
    assert cancelled["status"] == "cancelled"
    assert {i["status"] for i in cancelled["items"]} == {"cancelled"}
    with pytest.raises(ConflictError):
        jobs.cancel(job["id"])
    with pytest.raises(CVENotFoundError):
        jobs.get("missing")


def test_forget_user(db, people):
    jobs = JobService(db, fake_process, start=False)
    mine = jobs.create("alice", ["SQL injection in Acme"])
    other = jobs.create("bob", ["SQL injection in Acme"])

    assert jobs.forget("alice") == 1
    with pytest.raises(CVENotFoundError):
        jobs.get(mine["id"])
    assert jobs.get(other["id"])

    feedback = FeedbackService(db)
    pending = feedback.submit("alice", "Bug in Acme", answer(), None)
    approved = feedback.submit("alice", "Bug in Foo", answer(), None)
    feedback.review(approved["id"], "approved", "root")
    feedback.forget("alice")
    people.delete("alice")

    with pytest.raises(CVENotFoundError):
        feedback.get(pending["id"])
    assert feedback.get(approved["id"])["username"] == "deleted"
    assert feedback.get(approved["id"])["reviewed_by"] == "root"


def test_deleting_a_user_cascades(db, people):
    jobs = JobService(db, fake_process, start=False)
    job = jobs.create("alice", ["SQL injection in Acme"])
    people.delete("alice")

    with pytest.raises(CVENotFoundError):
        jobs.get(job["id"])
