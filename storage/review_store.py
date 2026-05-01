"""
FluxGuard — Storage layer.

Substituído para usar Supabase como backend para o sistema Samantha.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import List, Optional
from models.domain import ReviewItem, ReviewStatus
from storage.supabase_client import get_supabase

class ReviewStore:
    """Supabase-backed store for ReviewItem objects."""

    def __init__(self, _path=None) -> None:
        # O path não é mais necessário para o Supabase, mas mantemos a assinatura para compatibilidade
        self.supabase = get_supabase()

    def put(self, item: ReviewItem) -> None:
        data = item.model_dump(mode="json")
        # No Supabase, usamos upsert para inserir ou atualizar
        self.supabase.table("achados").upsert({
            "id": item.review_id,
            "titulo": f"Review: {item.finding_code}",
            "descricao": item.statement,
            "status": "aberto" if item.status == ReviewStatus.OPEN else "resolvido",
            "evidencias": data,
            "tipologia": item.finding_code.split("-")[1] if "-" in item.finding_code else "C1"
        }).execute()

    def get(self, review_id: str) -> Optional[ReviewItem]:
        response = self.supabase.table("achados").select("*").eq("id", review_id).execute()
        if response.data:
            raw = response.data[0]["evidencias"]
            return ReviewItem.model_validate(raw)
        return None

    def list_by_status(self, status: ReviewStatus) -> List[ReviewItem]:
        supabase_status = "aberto" if status == ReviewStatus.OPEN else "resolvido"
        response = self.supabase.table("achados").select("*").eq("status", supabase_status).execute()
        items = []
        for row in response.data:
            items.append(ReviewItem.model_validate(row["evidencias"]))
        return items

    def update(self, item: ReviewItem) -> None:
        self.put(item)

    def __len__(self) -> int:
        response = self.supabase.table("achados").select("id", count="exact").execute()
        return response.count if response.count is not None else 0
