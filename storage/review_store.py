"""
FluxGuard — Storage layer.

Provides a simple JSON-file-backed store for ReviewItems so that data
survives application restarts.  Thread-safety is handled with a
threading.Lock (single-process) — sufficient for the demo scope.
In production, replace with a proper database adapter (SQLModel / SQLAlchemy).
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional

from models.domain import ReviewItem, ReviewStatus

_LOCK = threading.Lock()


class ReviewStore:
    """JSON-backed key-value store for ReviewItem objects."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._cache: Dict[str, ReviewItem] = {}
        self._load()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _load(self) -> None:
        if self._path.exists():
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                self._cache = {k: ReviewItem.model_validate(v) for k, v in raw.items()}
            except Exception:
                # Corrupt file — start fresh (in production, log + alert)
                self._cache = {}
        else:
            self._cache = {}

    def _flush(self) -> None:
        # Ensure parent directory exists (critical for /tmp in Vercel)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(
                {k: v.model_dump(mode="json") for k, v in self._cache.items()},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        tmp.replace(self._path)  # atomic rename

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def put(self, item: ReviewItem) -> None:
        with _LOCK:
            self._cache[item.review_id] = item
            self._flush()

    def get(self, review_id: str) -> Optional[ReviewItem]:
        with _LOCK:
            return self._cache.get(review_id)

    def list_by_status(self, status: ReviewStatus) -> List[ReviewItem]:
        with _LOCK:
            return [v for v in self._cache.values() if v.status == status]

    def update(self, item: ReviewItem) -> None:
        self.put(item)

    def __len__(self) -> int:
        with _LOCK:
            return len(self._cache)
