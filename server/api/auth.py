from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from server.api.dependencies import (
    SESSION_COOKIE,
    audit,
    client_ip,
    current_user,
    email_service,
    feedback_service,
    history_service,
    job_service,
    login_limiter,
    send_verification,
    user_service,
)
from server.config import COOKIE_SECURE, PUBLIC_URL, RESET_MINUTES, SECRET_KEY, SESSION_HOURS
from engine.exceptions import AppError
from server.exceptions import AuthError
from server.core.security import create_token
from server.schemas.input import (
    Credentials,
    EmailChange,
    ForgotPassword,
    PasswordChange,
    PasswordConfirm,
    PasswordReset,
    Registration,
    TwoFactorCode,
    TwoFactorDisable,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def start_session(response: Response, user: dict) -> dict:
    token = create_token(user["username"], user["stamp"], SECRET_KEY, SESSION_HOURS)
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_HOURS * 3600, httponly=True,
                        samesite="strict", secure=COOKIE_SECURE)
    return user_service.public(user)


@router.post("/register", status_code=201, summary="Create an account; a confirmation link goes to the e-mail")
def register(body: Registration, request: Request, response: Response):
    login_limiter.check(client_ip(request))
    user = user_service.register(body.username, body.password, email=body.email)
    audit.log("register", user["username"], client_ip(request))
    send_verification(user["username"])
    return start_session(response, user)


@router.get("/verify-email", include_in_schema=False)
def verify_email(token: str, request: Request):
    try:
        username = user_service.verify_email(token)
    except AppError:
        return RedirectResponse("/account.html?email=invalid", status_code=303)
    audit.log("email_verified", username, client_ip(request))
    return RedirectResponse("/account.html?email=confirmed", status_code=303)


@router.post("/forgot", status_code=202, summary="Send a password reset link, if an account has this e-mail")
def forgot_password(body: ForgotPassword, request: Request):
    login_limiter.check(client_ip(request))
    found = user_service.reset_token(body.email)
    if found:
        username, email, token = found
        email_service.send(email, "Reset your cyber/cve password",
                           f"Hi {username},\n\nset a new password here:\n{PUBLIC_URL}/reset.html?token={token}\n\n"
                           f"The link works once and expires in {RESET_MINUTES} minutes. If you did not ask for it, "
                           "ignore this e-mail; your password stays the same.\n")
        audit.log("password_reset_requested", username, client_ip(request))
    return {"detail": "If an account uses this e-mail, a reset link is on its way"}


@router.post("/reset", summary="Set a new password with the link from the e-mail")
def reset_password(body: PasswordReset, request: Request):
    login_limiter.check(client_ip(request))
    username = user_service.reset_with_token(body.token, body.password)
    audit.log("password_reset", username, client_ip(request))
    return {"detail": "Password changed, sign in with the new one"}


@router.post("/login")
def login(body: Credentials, request: Request, response: Response):
    ip = client_ip(request)
    login_limiter.check(ip)
    try:
        user = user_service.authenticate(body.username, body.password, body.code)
    except AuthError as e:
        audit.log("login_failed", body.username.strip().lower(), ip, reason=str(e))
        raise
    audit.log("login", user["username"], ip)
    return start_session(response, user)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response):
    try:
        audit.log("logout", current_user(request)["username"], client_ip(request))
    except AuthError:
        pass
    response.delete_cookie(SESSION_COOKIE)


@router.get("/me")
def me(user: dict = Depends(current_user)):
    return user_service.public(user)


@router.get("/me/activity")
def activity(user: dict = Depends(current_user)):
    return audit.recent(50, user["username"])


@router.get("/me/export", summary="Download everything the service keeps about me")
def export(user: dict = Depends(current_user)):
    data = {
        "account": user_service.public(user),
        "activity": audit.recent(1000, user["username"]),
        "feedback": feedback_service.list(username=user["username"]),
        "chats": history_service.chats(user["username"], limit=10_000),
        "extractions": history_service.export(user["username"]),
        "jobs": job_service.for_user(user["username"]),
    }
    headers = {"Content-Disposition": f'attachment; filename="cyber-cve-{user["username"]}.json"'}
    return JSONResponse(data, headers=headers)


@router.delete("/me", status_code=204, summary="Delete my account, history, jobs and pending corrections")
def delete_account(body: PasswordConfirm, request: Request, response: Response, user: dict = Depends(current_user)):
    user_service.delete_own(user["username"], body.password, before=lambda: feedback_service.forget(user["username"]))
    audit.log("account_deleted", user["username"], client_ip(request))
    response.delete_cookie(SESSION_COOKIE)


@router.post("/me/email", summary="Change the e-mail address; it has to be confirmed again")
def change_email(body: EmailChange, request: Request, user: dict = Depends(current_user)):
    login_limiter.check(client_ip(request))
    updated = user_service.set_email(user["username"], body.password, body.email)
    audit.log("email_changed", user["username"], client_ip(request))
    if not updated["email_verified"]:
        send_verification(user["username"])
    return user_service.public(updated)


@router.post("/me/email/verify", status_code=202, summary="Send the confirmation link again")
def resend_verification(request: Request, user: dict = Depends(current_user)):
    login_limiter.check(f"verify:{user['username']}")
    send_verification(user["username"])
    return {"detail": "Confirmation link sent"}


@router.post("/me/sessions/end", summary="Sign out on every other device")
def end_other_sessions(request: Request, response: Response, user: dict = Depends(current_user)):
    user_service.end_sessions(user["username"])
    audit.log("sessions_ended", user["username"], client_ip(request))
    return start_session(response, user_service.get(user["username"]))


@router.post("/me/api-key")
def create_api_key(request: Request, user: dict = Depends(current_user)):
    key = user_service.new_api_key(user["username"])
    audit.log("api_key_created", user["username"], client_ip(request))
    return {"api_key": key}


@router.delete("/me/api-key", status_code=204)
def revoke_api_key(request: Request, user: dict = Depends(current_user)):
    user_service.revoke_api_key(user["username"])
    audit.log("api_key_revoked", user["username"], client_ip(request))


@router.post("/me/password")
def change_password(body: PasswordChange, request: Request, response: Response, user: dict = Depends(current_user)):
    user_service.change_password(user["username"], body.old_password, body.new_password)
    audit.log("password_changed", user["username"], client_ip(request))
    return start_session(response, user_service.get(user["username"]))


@router.post("/me/2fa/setup")
def setup_two_factor(user: dict = Depends(current_user)):
    return user_service.setup_totp(user["username"])


@router.post("/me/2fa/enable")
def enable_two_factor(body: TwoFactorCode, request: Request, user: dict = Depends(current_user)):
    user_service.enable_totp(user["username"], body.code)
    audit.log("two_factor_enabled", user["username"], client_ip(request))
    return user_service.public(user)


@router.post("/me/2fa/disable")
def disable_two_factor(body: TwoFactorDisable, request: Request, user: dict = Depends(current_user)):
    user_service.disable_totp(user["username"], body.password, body.code)
    audit.log("two_factor_disabled", user["username"], client_ip(request))
    return user_service.public(user)
