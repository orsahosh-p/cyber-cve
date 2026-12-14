import secrets

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from server.api.dependencies import (
    active_user,
    audit,
    client_ip,
    current_user,
    cve_service,
    extract_and_record,
    extract_limiter,
    feedback_service,
    history_service,
    report_service,
    user_service,
)
from engine.exceptions import CVENotFoundError
from engine.config import CVE_ID_RE, FIELDS, MODELS_NAME
from server.schemas.input import ERROR_EXAMPLES, EXTRACT_EXAMPLE, FeedbackInput, Input, ReportInput


def pdf_response(description: str, result: dict, username: str) -> Response:
    report_id = secrets.token_hex(4)
    pdf = report_service.build(description, result, username, MODELS_NAME[-1], report_id)
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="cve-report-{report_id}.pdf"'})

router = APIRouter(tags=["user"])


@router.get("/model")
def model(user: dict = Depends(current_user)):
    return {"model": MODELS_NAME[-1]}


@router.post(
    "/extract",
    summary="Extract data from one description",
    responses={200: {"content": {"application/json": {"example": EXTRACT_EXAMPLE}}}, **ERROR_EXAMPLES},
)
def extract(body: Input, request: Request, user: dict = Depends(active_user)):
    extract_limiter.check(user["username"])
    if body.chat_id is not None and not history_service.chat_exists(user["username"], body.chat_id):
        raise CVENotFoundError("Chat not found")
    source = "api" if request.headers.get("X-API-Key") else "chat"
    cve_id = body.description.strip().upper()
    if CVE_ID_RE.match(cve_id):
        # a CVE ID: take the official description from the NVD and return its values next to ours
        nvd = cve_service.process(cve_service.fetch_data(cve_id))
        if not nvd.get("description"):
            raise CVENotFoundError(f"{cve_id} has no description in the NVD")
        user_service.reserve(user["username"])
        official = {field: nvd.get(field) for field in FIELDS}
        return extract_and_record(nvd["description"], user["username"], source, body.chat_id,
                                  extra={"cve_id": cve_id, "nvd": official})
    user_service.reserve(user["username"])
    return extract_and_record(body.description, user["username"], source, body.chat_id)


@router.post(
    "/report",
    tags=["user"],
    summary="PDF report for an extraction result",
    responses={200: {"content": {"application/pdf": {}}, "description": "The report"}},
)
def report(body: ReportInput, request: Request, user: dict = Depends(active_user)):
    extract_limiter.check(user["username"])
    audit.log("report_created", user["username"], client_ip(request))
    return pdf_response(body.description, body.result.model_dump(), user["username"])


@router.post("/feedback", status_code=201, tags=["feedback"], summary="Send a corrected answer")
def send_feedback(body: FeedbackInput, user: dict = Depends(active_user)):
    if body.extraction_id is not None and not history_service.owns_extraction(user["username"], body.extraction_id):
        raise CVENotFoundError("Extraction not found")
    item = feedback_service.submit(user["username"], body.description, body.answer.model_dump(), body.original,
                                   body.extraction_id)
    return {"id": item["id"], "status": item["status"], "changed": item["changed"]}


@router.get("/feedback", tags=["feedback"], summary="My corrections")
def my_feedback(user: dict = Depends(current_user)):
    return feedback_service.list(username=user["username"])
