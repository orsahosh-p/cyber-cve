from typing import Literal

from pydantic import BaseModel, Field

from engine.config import MAX_DESCRIPTION_LENGTH
from server.config import MAX_BATCH, MAX_PROMPT_LENGTH

EXAMPLE_DESCRIPTION = "SQL injection in the login form of Acme Shop 2.3.1 allows remote attackers to read the database."


class Input(BaseModel):
    description: str = Field(min_length=10, max_length=MAX_DESCRIPTION_LENGTH, examples=[EXAMPLE_DESCRIPTION],
                             description="A vulnerability description, or a CVE ID to compare with the NVD")
    chat_id: int | None = Field(default=None, description="Add the result to this chat; the web app starts a new "
                                                          "chat when it is empty, API calls stay outside chats")


class TestInput(BaseModel):
    model: str = Field(examples=["qwen3:1.7b"])
    prompt: str | None = Field(default=None, max_length=MAX_PROMPT_LENGTH)
    cve_ids: list[str] | None = Field(default=None, max_length=50, examples=[["CVE-2021-44228"]])


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=254, examples=["alice"], description="Username or e-mail")
    password: str = Field(min_length=1, max_length=128)
    code: str | None = Field(default=None, max_length=10, description="Two-factor code, when it is on")


class Registration(BaseModel):
    username: str = Field(min_length=3, max_length=32, examples=["alice"])
    email: str = Field(min_length=3, max_length=254, examples=["alice@example.com"])
    password: str = Field(min_length=1, max_length=128)


class EmailChange(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class ForgotPassword(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class PasswordReset(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(min_length=1, max_length=128)


class PasswordChange(BaseModel):
    old_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class PasswordConfirm(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class TwoFactorCode(BaseModel):
    code: str = Field(min_length=6, max_length=10)


class TwoFactorDisable(TwoFactorCode):
    password: str = Field(min_length=1, max_length=128)


class Product(BaseModel):
    vendor: str = Field(min_length=1, max_length=100)
    product: str = Field(min_length=1, max_length=100)
    version_end: str | None = Field(default=None, max_length=50)


class Answer(BaseModel):
    cwe: list[str] = Field(min_length=1, max_length=5)
    products: list[Product] = Field(max_length=10)
    attack_vector: Literal["NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"]
    attack_complexity: Literal["LOW", "HIGH"]
    privileges_required: Literal["NONE", "LOW", "HIGH"]
    user_interaction: Literal["NONE", "REQUIRED"]
    scope: Literal["UNCHANGED", "CHANGED"]
    confidentiality_impact: Literal["NONE", "LOW", "HIGH"]
    integrity_impact: Literal["NONE", "LOW", "HIGH"]
    availability_impact: Literal["NONE", "LOW", "HIGH"]


class ReportResult(BaseModel):
    cwe: list[str] = Field(default_factory=list, max_length=5)
    products: list[Product] = Field(default_factory=list, max_length=10)
    attack_vector: Literal["NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"] | None = None
    attack_complexity: Literal["LOW", "HIGH"] | None = None
    privileges_required: Literal["NONE", "LOW", "HIGH"] | None = None
    user_interaction: Literal["NONE", "REQUIRED"] | None = None
    scope: Literal["UNCHANGED", "CHANGED"] | None = None
    confidentiality_impact: Literal["NONE", "LOW", "HIGH"] | None = None
    integrity_impact: Literal["NONE", "LOW", "HIGH"] | None = None
    availability_impact: Literal["NONE", "LOW", "HIGH"] | None = None
    context: dict | None = None


class ReportInput(BaseModel):
    description: str = Field(min_length=10, max_length=MAX_DESCRIPTION_LENGTH)
    result: ReportResult


class FeedbackInput(BaseModel):
    description: str = Field(min_length=10, max_length=MAX_DESCRIPTION_LENGTH)
    answer: Answer
    original: dict | None = None
    extraction_id: int | None = Field(default=None, description="The corrected extraction from the history")


class ChatPatch(BaseModel):
    title: str = Field(min_length=1, max_length=120)


class JobInput(BaseModel):
    descriptions: list[str] = Field(min_length=1, max_length=MAX_BATCH, examples=[[EXAMPLE_DESCRIPTION]])


class UserPatch(BaseModel):
    role: Literal["user", "admin"] | None = None
    disabled: bool | None = None
    plan: Literal["free", "pro"] | None = None


EXTRACT_EXAMPLE = {
    "description": EXAMPLE_DESCRIPTION,
    "cwe": ["CWE-89"],
    "products": [{"vendor": "acme", "product": "shop", "version_end": "2.3.1"}],
    "attack_vector": "NETWORK",
    "attack_complexity": "LOW",
    "privileges_required": "NONE",
    "user_interaction": "NONE",
    "scope": "UNCHANGED",
    "confidentiality_impact": "HIGH",
    "integrity_impact": "HIGH",
    "availability_impact": "HIGH",
    "context": {
        "cwe": [{"id": "CWE-89", "name": "Improper Neutralization of Special Elements used in an SQL Command"}],
        "fields": {"attack_vector": {"source": "vote", "agree": 10, "of": 10}},
        "confidence": 0.91,
        "review": [],
        "similar": [{"cve_id": "CVE-2022-1234", "similarity": 0.87, "cwe": ["CWE-89"]}],
    },
    "extraction_id": 42,
    "chat_id": None,
}

ERROR_EXAMPLES = {
    400: {"description": "Not a vulnerability description or invalid input", "content": {"application/json": {"example": {"detail": "This does not look like a vulnerability description"}}}},
    401: {"description": "Not signed in", "content": {"application/json": {"example": {"detail": "Sign in first"}}}},
    429: {"description": "Rate limit or daily quota", "content": {"application/json": {"example": {"detail": "Too many requests, retry in 12 s"}}}},
    503: {"description": "Model unavailable", "content": {"application/json": {"example": {"detail": "qwen3:1.7b: connection refused"}}}},
}
