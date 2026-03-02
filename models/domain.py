"""
FluxGuard — Domain models.
All timestamps are timezone-aware UTC datetimes.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AssessmentStatus(str, Enum):
    OK = "OK"
    EM_REVISAO = "EM_REVISAO"
    NAO_ADERENTE = "NAO_ADERENTE"


class ReviewDecisionValue(str, Enum):
    CONFORME = "conforme"
    ESCALAR = "escalar"


class ReviewStatus(str, Enum):
    OPEN = "open"
    RESOLVED = "resolved"


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

class Finding(BaseModel):
    code: str
    category: str
    severity: FindingSeverity
    statement: str


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------

class InputDigest(BaseModel):
    sha256: str
    filename: str


class IncidentMeta(BaseModel):
    incident_id: str
    severity: str
    opened_at_utc: Optional[datetime] = None
    closed_at_utc: Optional[datetime] = None
    duration_min: Optional[float] = None
    sla_min: Optional[float] = None


class FalsifiabilityEntry(BaseModel):
    code: str
    would_change_if: str


class AssessmentResults(BaseModel):
    status_overall: AssessmentStatus
    nonconformities: List[str]
    reviews: List[str]


class AssessmentRecord(BaseModel):
    assessment_id: str
    method_version: str
    timestamp_utc: datetime
    inputs: Dict[str, InputDigest]
    incident: IncidentMeta
    results: AssessmentResults
    falsifiability: List[FalsifiabilityEntry]


# ---------------------------------------------------------------------------
# Review Queue
# ---------------------------------------------------------------------------

class ReviewItem(BaseModel):
    review_id: str
    assessment_id: str
    finding_code: str
    category: str
    statement: str
    status: ReviewStatus = ReviewStatus.OPEN
    created_at_utc: datetime
    evidence_sha256: Dict[str, str]

    # Resolution fields — populated after resolve
    resolved_by: Optional[str] = None
    resolved_note: Optional[str] = None
    resolved_at_utc: Optional[datetime] = None
    resolved_decision: Optional[ReviewDecisionValue] = None


# ---------------------------------------------------------------------------
# API request/response
# ---------------------------------------------------------------------------

class ReviewDecision(BaseModel):
    review_id: str
    decision: ReviewDecisionValue
    justification: str = Field(..., min_length=20)


class ProcessarResponse(BaseModel):
    assessment: AssessmentRecord
    findings: List[Finding]
    artifact_zip: str
    reviewqueue_open_count: int
