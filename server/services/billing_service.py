"""Pro subscription through Stripe Checkout; Stripe's HTTP API is called directly."""
import hashlib
import hmac
import json
import logging
import time
from datetime import datetime, timezone

import requests

from server.config import PUBLIC_URL, STRIPE_PRICE_ID, STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET
from engine.exceptions import InvalidInputError
from server.exceptions import BillingUnavailableError

logger = logging.getLogger(__name__)

API = "https://api.stripe.com/v1"
TOLERANCE = 300  # seconds a webhook signature stays valid
ACTIVE = ("active", "trialing")


class BillingService:

    def __init__(self, users, secret: str | None = STRIPE_SECRET_KEY, price: str | None = STRIPE_PRICE_ID,
                 webhook_secret: str | None = STRIPE_WEBHOOK_SECRET, session=None):
        self.users = users
        self.secret = secret
        self.price = price
        self.webhook_secret = webhook_secret
        self.http = session or requests.Session()

    @property
    def available(self) -> bool:
        return bool(self.secret and self.price)

    def _post(self, path: str, data: dict) -> dict:
        response = self.http.post(f"{API}{path}", data=data, auth=(self.secret, ""), timeout=20)
        if response.status_code >= 400:
            logger.warning("Stripe %s failed: %s", path, response.text[:300])
            raise BillingUnavailableError("The payment provider is unavailable, try again later")
        return response.json()

    def _get(self, path: str) -> dict:
        response = self.http.get(f"{API}{path}", auth=(self.secret, ""), timeout=20)
        response.raise_for_status()
        return response.json()

    def checkout(self, username: str) -> str:
        if not self.available:
            raise BillingUnavailableError("Payments are not set up on this server, ask an admin for Pro")
        info = self.users.billing_info(username)
        data = {
            "mode": "subscription",
            "line_items[0][price]": self.price,
            "line_items[0][quantity]": "1",
            "client_reference_id": str(info["user_id"]),
            "subscription_data[metadata][user_id]": str(info["user_id"]),
            "allow_promotion_codes": "true",
            "success_url": f"{PUBLIC_URL}/account.html?billing=success",
            "cancel_url": f"{PUBLIC_URL}/account.html?billing=cancelled",
        }
        if info["customer"]:
            data["customer"] = info["customer"]
        elif info["email"]:
            data["customer_email"] = info["email"]
        return self._post("/checkout/sessions", data)["url"]

    def portal(self, username: str) -> str:
        if not self.available:
            raise BillingUnavailableError("Payments are not set up on this server")
        customer = self.users.billing_info(username)["customer"]
        if not customer:
            raise InvalidInputError("There is no subscription to manage yet")
        return self._post("/billing_portal/sessions", {"customer": customer, "return_url": f"{PUBLIC_URL}/account.html"})["url"]

    def verify(self, payload: bytes, header: str | None, now: float | None = None) -> dict:
        """The event, if the Stripe-Signature header is valid for this payload."""
        if not self.webhook_secret:
            raise BillingUnavailableError("Webhooks are not set up")
        parts = {}
        for item in (header or "").split(","):
            key, _, value = item.partition("=")
            parts.setdefault(key.strip(), []).append(value.strip())
        try:
            stamp = int(parts.get("t", ["0"])[0])
        except ValueError:
            stamp = 0
        expected = hmac.new(self.webhook_secret.encode(), f"{stamp}.".encode() + payload, hashlib.sha256).hexdigest()
        fresh = abs((now or time.time()) - stamp) <= TOLERANCE
        if not fresh or not any(hmac.compare_digest(expected, sig) for sig in parts.get("v1", [])):
            raise InvalidInputError("Invalid signature")
        return json.loads(payload)

    def handle(self, event: dict) -> str | None:
        """Apply a webhook event; returns the username it changed."""
        kind = event.get("type", "")
        obj = event.get("data", {}).get("object", {})
        if kind == "checkout.session.completed" and obj.get("mode") == "subscription":
            user_id = int(obj.get("client_reference_id") or 0)
            self.users.link_customer(user_id, obj.get("customer"), obj.get("subscription"))
            if obj.get("subscription") and self.secret:
                try:
                    return self._apply(self._get(f"/subscriptions/{obj['subscription']}"))
                except requests.RequestException as e:
                    logger.warning("Cannot read subscription %s: %s", obj["subscription"], e)
            return self.users.apply_subscription(obj.get("customer"), obj.get("subscription"), True, None)
        if kind in ("customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted"):
            return self._apply(obj, deleted=kind.endswith("deleted"))
        return None

    def _apply(self, subscription: dict, deleted: bool = False) -> str | None:
        active = not deleted and subscription.get("status") in ACTIVE
        end = subscription.get("current_period_end") or (subscription.get("items", {}).get("data") or [{}])[0].get("current_period_end")
        until = datetime.fromtimestamp(end, timezone.utc) if end else None
        return self.users.apply_subscription(subscription.get("customer"), subscription.get("id"), active, until)
