"""FluxGuard — Profiles & Normas routes."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

router = APIRouter(prefix="/api", tags=["profiles"])

PROFILES = [
    {
        "id": "fin_cmn4893",
        "name": "Financeiro — CMN Res. 4.893/2021 (piloto)",
        "normas": [
            {"id": "cmn_4893", "name": "CMN Resolution 4,893/2021", "type": "pdf"},
        ],
    },
    {
        "id": "sec_ir",
        "name": "Segurança — Incident Response (NIST/ISO) (piloto)",
        "normas": [
            {
                "id": "ir_templates",
                "name": "IR Package (registro/log/pós-incidente/runbook)",
                "type": "bundle",
            },
        ],
    },
]

_INDEX = {p["id"]: p for p in PROFILES}


@router.get("/profiles")
def list_profiles():
    return {"profiles": PROFILES}


@router.get("/normas")
def get_normas(profile_id: str):
    prof = _INDEX.get(profile_id)
    if not prof:
        return JSONResponse(
            status_code=404, content={"error": "profile_not_found", "profile_id": profile_id}
        )
    return {"profile": {"id": prof["id"], "name": prof["name"]}, "normas": prof["normas"]}
