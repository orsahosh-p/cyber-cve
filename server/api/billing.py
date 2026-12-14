from fastapi import APIRouter, Depends, Request

from server.api.dependencies import audit, billing_service, client_ip, current_user, user_service
from server.config import PRO_DAILY_QUOTA, PRO_PRICE, DAILY_QUOTA

router = APIRouter(prefix="/billing", tags=["billing"])


@router.get("", summary="My plan and what Pro gives")
def billing(user: dict = Depends(current_user)):
    return {
        **user_service.public(user)["plan"],
        "checkout": billing_service.available,
        "free": {"daily_quota": DAILY_QUOTA, "batch": False},
        "pro": {"daily_quota": PRO_DAILY_QUOTA, "batch": True, "price": PRO_PRICE},
    }


@router.post("/checkout", summary="Start a Pro subscription; returns the payment page")
def checkout(request: Request, user: dict = Depends(current_user)):
    url = billing_service.checkout(user["username"])
    audit.log("checkout_started", user["username"], client_ip(request))
    return {"url": url}


@router.post("/portal", summary="Manage or cancel the subscription; returns the Stripe page")
def portal(user: dict = Depends(current_user)):
    return {"url": billing_service.portal(user["username"])}


@router.post("/webhook", include_in_schema=False)
async def webhook(request: Request):
    event = billing_service.verify(await request.body(), request.headers.get("Stripe-Signature"))
    username = billing_service.handle(event)
    if username:
        audit.log("plan_changed", username, None, source="stripe", event=event.get("type"))
    return {"received": True}
