from fastapi import APIRouter, Depends, Request

from server.api.dependencies import (
    analytics_service,
    audit,
    client_ip,
    feedback_service,
    llm_service,
    metrics,
    require_admin,
    system_monitor,
    user_service,
)
from server.exceptions import ConflictError
from server.schemas.input import UserPatch

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])


@router.get("/metrics")
def service_metrics():
    return metrics.snapshot()


@router.get("/users")
def users():
    return [user_service.public(user) for user in user_service.all()]


@router.patch("/users/{username}")
def update_user(username: str, body: UserPatch, request: Request, admin: dict = Depends(require_admin)):
    user_service.protect_self(admin, username)
    if body.role is not None:
        user_service.set_role(username, body.role)
        audit.log("role_changed", username, client_ip(request), by=admin["username"], role=body.role)
    if body.plan is not None:
        user_service.set_plan(username, body.plan)
        audit.log("plan_changed", username, client_ip(request), by=admin["username"], plan=body.plan)
    if body.disabled is not None:
        user_service.set_disabled(username, body.disabled)
        audit.log("user_disabled" if body.disabled else "user_enabled", username, client_ip(request), by=admin["username"])
    return user_service.public(user_service.require(username))


@router.post("/users/{username}/reset-password")
def reset_password(username: str, request: Request, admin: dict = Depends(require_admin)):
    user_service.protect_self(admin, username)
    password = user_service.reset_password(username)
    audit.log("password_reset", username, client_ip(request), by=admin["username"])
    return {"password": password}


@router.delete("/users/{username}", status_code=204)
def delete_user(username: str, request: Request, admin: dict = Depends(require_admin)):
    user_service.protect_self(admin, username)
    user_service.require(username)
    feedback_service.forget(username)
    user_service.delete(username)
    audit.log("user_deleted", username, client_ip(request), by=admin["username"])


@router.get("/audit", summary="User actions, newest first; filter by user or action")
def audit_log(limit: int = 200, user: str | None = None, action: str | None = None):
    return audit.recent(min(max(limit, 1), 1000), user or None, action or None)


@router.get("/audit/actions", summary="Action names seen in the audit log")
def audit_actions():
    return audit.actions()


@router.get("/analytics", summary="Site analytics for the last 7, 30 or 90 days")
def analytics(days: int = 30):
    return analytics_service.report(days)


@router.get("/system", summary="Server load now and over the last hour")
def system():
    return system_monitor.snapshot()


@router.get("/feedback")
def feedback(status: str | None = None):
    return feedback_service.list(status=status)


@router.post("/feedback/{item_id}/approve")
def approve(item_id: str, request: Request, admin: dict = Depends(require_admin)):
    item = feedback_service.get(item_id)
    if item["status"] != "pending":
        raise ConflictError(f"Feedback is already {item['status']}")
    added = llm_service.retrieval.add([feedback_service.example(item)])
    item = feedback_service.review(item_id, "approved", admin["username"])
    audit.log("feedback_approved", admin["username"], client_ip(request), feedback=item_id, added=added)
    return item


@router.post("/feedback/{item_id}/reject")
def reject(item_id: str, request: Request, admin: dict = Depends(require_admin)):
    item = feedback_service.review(item_id, "rejected", admin["username"])
    audit.log("feedback_rejected", admin["username"], client_ip(request), feedback=item_id)
    return item
