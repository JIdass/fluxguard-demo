"""
FluxGuard — Application entry point.

Wires together routes, static files, and shared state (storage + artifacts dir).
"""
from __future__ import annotations

import sys
import os
from pathlib import Path

# Ensure project root is on sys.path so sub-packages resolve correctly
# regardless of where uvicorn is invoked from.
_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from api.routes import processar, profiles, reviewqueue
from storage.review_store import ReviewStore

APP_VERSION = "fluxguard-2.0"
BASE_DIR = _ROOT
# Use /tmp for artifacts on Vercel as the filesystem is read-only
if "VERCEL" in os.environ:
    ARTIFACTS_DIR = Path("/tmp/artifacts")
else:
    ARTIFACTS_DIR = BASE_DIR / "artifacts"

ARTIFACTS_DIR.mkdir(exist_ok=True)
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="FluxGuard",
    version=APP_VERSION,
    description=(
        "Deterministic compliance assessment engine for operational "
        "incident response evidence bundles."
    ),
)

# -- Shared state -----------------------------------------------------------
app.state.review_store = ReviewStore(ARTIFACTS_DIR / "review_queue.json")
app.state.artifacts_dir = ARTIFACTS_DIR

# -- Routes -----------------------------------------------------------------
app.include_router(profiles.router)
app.include_router(processar.router)
app.include_router(reviewqueue.router)

# -- Static files -----------------------------------------------------------
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.mount("/artifacts", StaticFiles(directory=str(ARTIFACTS_DIR)), name="artifacts")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return HTMLResponse(content=(STATIC_DIR / "index.html").read_text(encoding="utf-8"))
