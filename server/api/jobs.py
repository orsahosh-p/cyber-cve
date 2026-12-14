from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from server.api.dependencies import active_user, audit, client_ip, current_user, job_service, user_service
from engine.exceptions import CVENotFoundError, InvalidInputError
from engine.config import MAX_DESCRIPTION_LENGTH
from server.schemas.input import JobInput

router = APIRouter(prefix="/jobs", tags=["jobs"])


def own_job(job_id: str, user: dict) -> dict:
    job = job_service.get(job_id)
    if job["username"] != user["username"] and user["role"] != "admin":
        raise CVENotFoundError("Job not found")
    return job


@router.post("", status_code=202, summary="Start a batch of descriptions")
def create_job(body: JobInput, request: Request, user: dict = Depends(active_user)):
    descriptions = [d.strip() for d in body.descriptions]
    bad = [i + 1 for i, d in enumerate(descriptions) if not 10 <= len(d) <= MAX_DESCRIPTION_LENGTH]
    if bad:
        raise InvalidInputError(f"Descriptions must have 10-{MAX_DESCRIPTION_LENGTH} characters, check items {bad[:10]}")

    user_service.reserve(user["username"], len(descriptions))
    job = job_service.create(user["username"], descriptions)
    audit.log("job_created", user["username"], client_ip(request), items=len(descriptions), job=job["id"])
    return job_service.summary(job)


@router.get("", summary="My jobs")
def list_jobs(user: dict = Depends(current_user)):
    return job_service.list(user["username"])


@router.get("/{job_id}", summary="Job with results")
def get_job(job_id: str, user: dict = Depends(current_user)):
    job = own_job(job_id, user)
    return {**job_service.summary(job), "items": job["items"]}


@router.delete("/{job_id}", summary="Cancel a job")
def cancel_job(job_id: str, user: dict = Depends(current_user)):
    own_job(job_id, user)
    return job_service.summary(job_service.cancel(job_id))


@router.get("/{job_id}/items/{index}/report", summary="PDF report for one item of a job")
def item_report(job_id: str, index: int, user: dict = Depends(current_user)):
    from server.api.user import pdf_response

    job = own_job(job_id, user)
    if not 0 <= index < len(job["items"]) or not job["items"][index]["result"]:
        raise CVENotFoundError("No result for this item")
    item = job["items"][index]
    return pdf_response(item["description"], item["result"], user["username"])


@router.get("/{job_id}/export", summary="Download results as CSV or JSON")
def export_job(job_id: str, format: str = "csv", user: dict = Depends(current_user)):
    job = own_job(job_id, user)
    headers = {"Content-Disposition": f'attachment; filename="job-{job_id}.{format}"'}
    if format == "json":
        return JSONResponse([{"description": i["description"], "result": i["result"], "error": i["error"]} for i in job["items"]],
                            headers=headers)
    if format == "csv":
        return PlainTextResponse(job_service.to_csv(job), media_type="text/csv", headers=headers)
    raise InvalidInputError("Format must be csv or json")
