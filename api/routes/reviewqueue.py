"""FluxGuard — ReviewQueue routes."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from models.domain import ReviewDecision, ReviewStatus
from storage.review_store import ReviewStore

router = APIRouter(prefix="/api", tags=["reviewqueue"])


def _get_store(request: Request) -> ReviewStore:
    return request.app.state.review_store


@router.get("/reviewqueue")
def list_queue(request: Request, status: str = "open"):
    try:
        s = ReviewStatus(status)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_status", "valid": [v.value for v in ReviewStatus]},
        )
    store: ReviewStore = _get_store(request)
    items = store.list_by_status(s)
    return {"items": [i.model_dump(mode="json") for i in items]}


@router.post("/reviewqueue/resolve")
def resolve_item(request: Request, decision: ReviewDecision):
    store: ReviewStore = _get_store(request)
    item = store.get(decision.review_id)
    if not item:
        return JSONResponse(
            status_code=404,
            content={"error": "review_not_found", "review_id": decision.review_id},
        )
    if item.status == ReviewStatus.RESOLVED:
        return JSONResponse(
            status_code=409,
            content={"error": "already_resolved", "review_id": decision.review_id},
        )

    item.status = ReviewStatus.RESOLVED
    item.resolved_by = "demo_user"
    item.resolved_note = decision.justification.strip()
    item.resolved_at_utc = datetime.now(tz=timezone.utc)
    item.resolved_decision = decision.decision
    store.update(item)

    return {"ok": True, "item": item.model_dump(mode="json")}
