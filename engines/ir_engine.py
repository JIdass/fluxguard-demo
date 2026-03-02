"""
FluxGuard — Incident Response assessment engine.

Design principles
-----------------
1. Pure function: `assess_ir_bundle` takes bytes, returns structured data.
   No I/O, no side effects.  Callers own persistence and HTTP concerns.

2. All datetimes are UTC-aware (enforced by parsers module).

3. Log correlation uses `correlation_id` field to filter relevant entries
   before timeline comparison — eliminates false positives from multi-
   incident log files.

4. Every finding declares its falsifiability condition so assessments
   can be contested with evidence.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from engines.parsers import (
    parse_dt_naive,
    parse_dt_utc,
    read_log_csv,
    read_xlsx_first_row,
    sha256_bytes,
)
from engines.schema import validate_columns
from models.domain import (
    AssessmentRecord,
    AssessmentResults,
    AssessmentStatus,
    FalsifiabilityEntry,
    Finding,
    FindingSeverity,
    IncidentMeta,
    InputDigest,
)

METHOD_VERSION = "ir-v2"

# ---------------------------------------------------------------------------
# Falsifiability catalogue — defined once, referenced by code
# ---------------------------------------------------------------------------

_FALSIFIABILITY: Dict[str, str] = {
    "IR-GOV-OWNER-MISSING": (
        "Existir evidência verificável de responsabilidade atribuída "
        "no momento da resposta (campo não-vazio no registro de abertura)."
    ),
    "IR-EVID-TIME-INCONSISTENT": (
        "Registros técnicos do mesmo correlation_id sustentarem cronologia "
        "compatível com a abertura operacional do incidente."
    ),
    "IR-EXEC-SLA-BREACH": (
        "Tempo total de resposta demonstrado for compatível com o SLA "
        "definido no procedimento (runbook)."
    ),
    "IR-LEARN-CORRECTIVE-DEADLINE-MISSING": (
        "Para incidente crítico, existir prazo e responsável para ação "
        "corretiva no registro pós-incidente."
    ),
}

_CRITICAL_SEVERITIES = frozenset(
    {"alto", "alta", "critical", "critico", "crítico", "high"}
)


# ---------------------------------------------------------------------------
# Individual rule functions — each returns Optional[Finding]
# ---------------------------------------------------------------------------

def _rule_owner(registro: Dict[str, Any]) -> Optional[Finding]:
    owner = str(registro.get("responsavel") or "").strip()
    if not owner:
        return Finding(
            code="IR-GOV-OWNER-MISSING",
            category="Governanca",
            severity=FindingSeverity.CRITICAL,
            statement="Responsabilidade operacional não demonstrável durante o incidente.",
        )
    return None


def _rule_timeline(
    logs: List[Dict[str, Any]],
    t_open: Optional[datetime],
    incident_id: str,
) -> Optional[Finding]:
    """
    Compare the earliest log entry for this specific incident
    (matched by correlation_id) against the operational open timestamp.
    """
    if not logs or t_open is None:
        return None

    relevant = [
        row for row in logs
        if str(row.get("correlation_id", "")).strip() == incident_id
    ]
    if not relevant:
        # No correlated logs — cannot assert inconsistency
        return None

    timestamps = [parse_dt_utc(row.get("timestamp")) for row in relevant]
    valid = [ts for ts in timestamps if ts is not None]
    if not valid:
        return None

    earliest_log = min(valid)
    if earliest_log < t_open:
        return Finding(
            code="IR-EVID-TIME-INCONSISTENT",
            category="Evidencia",
            severity=FindingSeverity.HIGH,
            statement=(
                "Registros técnicos e operacionais não sustentam uma mesma "
                "sequência temporal (log anterior à abertura do incidente)."
            ),
        )
    return None


def _rule_sla(
    dur_min: Optional[float],
    sla_min: Optional[float],
) -> Optional[Finding]:
    if dur_min is None or sla_min is None:
        return None
    if dur_min > sla_min:
        return Finding(
            code="IR-EXEC-SLA-BREACH",
            category="Execucao",
            severity=FindingSeverity.HIGH,
            statement=(
                f"Duração observada ({dur_min:.1f} min) excede SLA definido "
                f"({sla_min:.1f} min) no procedimento."
            ),
        )
    return None


def _rule_corrective_deadline(
    is_critical: bool,
    pos: Dict[str, Any],
) -> Optional[Finding]:
    if not is_critical:
        return None
    prazo = str(pos.get("prazo_acao_corretiva") or "").strip()
    owner_corr = str(pos.get("responsavel_revisao") or "").strip()
    if not prazo or not owner_corr:
        return Finding(
            code="IR-LEARN-CORRECTIVE-DEADLINE-MISSING",
            category="Aprendizado",
            severity=FindingSeverity.CRITICAL,
            statement=(
                "Melhoria não sustentada: incidente crítico sem prazo "
                "e/ou responsável de ação corretiva no pós-incidente."
            ),
        )
    return None


# ---------------------------------------------------------------------------
# Public engine entrypoint
# ---------------------------------------------------------------------------

def assess_ir_bundle(
    registro_bytes: bytes,
    pos_bytes: bytes,
    runbook_bytes: bytes,
    log_bytes: bytes,
    run_timestamp: Optional[datetime] = None,
) -> Tuple[AssessmentRecord, List[Finding]]:
    """
    Assess an IR evidence bundle.

    Parameters
    ----------
    registro_bytes  : Raw bytes of the incident registration XLSX.
    pos_bytes       : Raw bytes of the post-incident XLSX.
    runbook_bytes   : Raw bytes of the runbook/policy XLSX.
    log_bytes       : Raw bytes of the structured log CSV.
    run_timestamp   : UTC datetime of the run (defaults to utcnow).
                      Injecting this makes the function fully deterministic
                      for tests.

    Returns
    -------
    (AssessmentRecord, List[Finding])
    """
    if run_timestamp is None:
        run_timestamp = datetime.now(tz=timezone.utc)

    # -- Parse inputs -------------------------------------------------------
    registro = read_xlsx_first_row(registro_bytes, "registro_incidentes.xlsx")
    pos = read_xlsx_first_row(pos_bytes, "pos_incidente.xlsx")
    runbook = read_xlsx_first_row(runbook_bytes, "politica_runbook.xlsx")
    logs = read_log_csv(log_bytes, "log.csv")

    # -- Validate required columns with process context ---------------------
    schema_errors: List[str] = []
    schema_errors += validate_columns(registro, "registro_incidentes")
    schema_errors += validate_columns(pos, "pos_incidente")
    schema_errors += validate_columns(logs[0] if logs else {}, "log")
    if schema_errors:
        raise ValueError(
            "Pacote de evidencias com campos obrigatorios ausentes:\n"
            + "\n".join(f"  - {e}" for e in schema_errors)
        )

    # -- Extract fields -----------------------------------------------------
    incident_id = str(registro.get("incident_id") or "UNKNOWN").strip()
    t_open = parse_dt_naive(registro.get("data_abertura"))
    t_close = parse_dt_naive(registro.get("data_encerramento"))
    severity_raw = str(registro.get("severidade") or "").strip().lower()
    is_critical = severity_raw in _CRITICAL_SEVERITIES

    sla_raw = runbook.get("tempo_resposta_max_min")
    try:
        sla_min: Optional[float] = float(sla_raw) if sla_raw not in (None, "") else None
    except (TypeError, ValueError):
        sla_min = None

    dur_min: Optional[float] = None
    if t_open is not None and t_close is not None:
        dur_min = (t_close - t_open).total_seconds() / 60.0

    # -- Run rules ----------------------------------------------------------
    raw_findings: List[Optional[Finding]] = [
        _rule_owner(registro),
        _rule_timeline(logs, t_open, incident_id),
        _rule_sla(dur_min, sla_min),
        _rule_corrective_deadline(is_critical, pos),
    ]
    findings: List[Finding] = [f for f in raw_findings if f is not None]

    # -- Derive status ------------------------------------------------------
    nonconform_codes = [f.code for f in findings if f.severity == FindingSeverity.CRITICAL]
    review_codes = [f.code for f in findings if f.severity == FindingSeverity.HIGH]

    if nonconform_codes:
        status = AssessmentStatus.NAO_ADERENTE
    elif review_codes:
        status = AssessmentStatus.EM_REVISAO
    else:
        status = AssessmentStatus.OK

    # -- Build assessment record -------------------------------------------
    assessment_id = f"IR-{incident_id}-RUN-{run_timestamp.strftime('%Y%m%d%H%M%S')}"

    record = AssessmentRecord(
        assessment_id=assessment_id,
        method_version=METHOD_VERSION,
        timestamp_utc=run_timestamp,
        inputs={
            "registro_incidentes": InputDigest(
                sha256=sha256_bytes(registro_bytes), filename="registro_incidentes.xlsx"
            ),
            "pos_incidente": InputDigest(
                sha256=sha256_bytes(pos_bytes), filename="pos_incidente.xlsx"
            ),
            "politica_runbook": InputDigest(
                sha256=sha256_bytes(runbook_bytes), filename="politica_runbook.xlsx"
            ),
            "log": InputDigest(sha256=sha256_bytes(log_bytes), filename="log.csv"),
        },
        incident=IncidentMeta(
            incident_id=incident_id,
            severity=severity_raw,
            opened_at_utc=t_open,
            closed_at_utc=t_close,
            duration_min=dur_min,
            sla_min=sla_min,
        ),
        results=AssessmentResults(
            status_overall=status,
            nonconformities=nonconform_codes,
            reviews=review_codes,
        ),
        falsifiability=[
            FalsifiabilityEntry(code=code, would_change_if=desc)
            for code, desc in _FALSIFIABILITY.items()
            if any(f.code == code for f in findings)
        ],
    )

    return record, findings
