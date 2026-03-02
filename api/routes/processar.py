"""
FluxGuard — /api/processar route.

Validates file types before parsing, returns structured errors,
and persists artifacts atomically.
"""
from __future__ import annotations

import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import JSONResponse

from engines.ir_engine import assess_ir_bundle
from models.domain import Finding, FindingSeverity, ReviewItem, ReviewStatus
from storage.review_store import ReviewStore

router = APIRouter(prefix="/api", tags=["processar"])

_XLSX_CONTENT_TYPES = {
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-excel",
    "application/octet-stream",  # some browsers send this for xlsx
}
_CSV_CONTENT_TYPES = {
    "text/csv",
    "application/csv",
    "text/plain",
    "application/octet-stream",
}

SUPPORTED_PROFILES = {"sec_ir"}


def _get_store(request: Request) -> ReviewStore:
    return request.app.state.review_store


def _get_artifacts_dir(request: Request) -> Path:
    return request.app.state.artifacts_dir


def _validate_upload(upload: UploadFile, field: str, allowed_types: set) -> None:
    ct = (upload.content_type or "").split(";")[0].strip().lower()
    if ct and ct not in allowed_types:
        raise ValueError(
            f"Field '{field}': expected {allowed_types}, received '{ct}'. "
            f"Filename: {upload.filename!r}."
        )


_FINDING_CONTEXT = {
    "IR-GOV-OWNER-MISSING": {
        "phase": "Initiate Response → Assemble the Response Team",
        "role": "Incident Commander",
        "counteractive_ref": (
            "O plano IR exige que o Incident Commander seja designado e identificado "
            "no início da call de resposta. Sem IC atribuído, a cadeia de comando "
            "e a responsabilidade operacional não são auditáveis."
        ),
        "action": (
            "Registrar o nome do IC no campo 'responsavel' do registro de abertura "
            "antes de qualquer ação de resposta."
        ),
    },
    "IR-EVID-TIME-INCONSISTENT": {
        "phase": "Investigate → Create Incident File / Collect Evidence",
        "role": "Scribe + Sistema/SIEM",
        "counteractive_ref": (
            "O Scribe documenta o timeline de eventos à medida que ocorrem. "
            "Logs técnicos devem sustentar a mesma sequência temporal registrada "
            "operacionalmente. Divergência indica falha de registro ou manipulação de evidência."
        ),
        "action": (
            "Reconciliar o timestamp de abertura (Scribe) com os logs técnicos "
            "correlacionados pelo incident_id. Corrigir o registro ou investigar a divergência."
        ),
    },
    "IR-EXEC-SLA-BREACH": {
        "phase": "Initiate Response → Establish Battle Rhythm",
        "role": "Incident Commander / Deputy",
        "counteractive_ref": (
            "O Deputy monitora os timers durante a resposta e notifica o IC quando "
            "o prazo de resposta (INCIDENT_COMMANDER_RESPONSE_SLA do runbook) é atingido. "
            "Exceder o SLA sem registro de escalonamento indica falha de execução."
        ),
        "action": (
            "Documentar a justificativa do excedente no pós-incidente. "
            "Se recorrente, revisar o SLA no runbook ou o processo de escalonamento."
        ),
    },
    "IR-LEARN-CORRECTIVE-DEADLINE-MISSING": {
        "phase": "After Action Review → How can we improve?",
        "role": "AAR Owner (designado pelo IC)",
        "counteractive_ref": (
            "O after.md exige: 'Capture action items with assignees and due dates'. "
            "Para incidentes críticos, a ausência de prazo e owner na ação corretiva "
            "indica que o ciclo de melhoria não foi fechado."
        ),
        "action": (
            "Definir prazo e responsável para a ação corretiva no registro pós-incidente. "
            "O AAR Owner deve ser designado pelo IC antes do encerramento da call."
        ),
    },
}


def _build_report_md(record, findings) -> str:
    inc = record.incident
    status = record.results.status_overall.value

    dur_str = f"{inc.duration_min:.0f} min" if inc.duration_min is not None else "não calculado"
    sla_str = f"{inc.sla_min:.0f} min" if inc.sla_min is not None else "não definido"
    open_str = inc.opened_at_utc.strftime("%Y-%m-%d %H:%M UTC") if inc.opened_at_utc else "não registrado"
    close_str = inc.closed_at_utc.strftime("%Y-%m-%d %H:%M UTC") if inc.closed_at_utc else "não registrado"

    status_label = {
        "OK": "✓ Aderente",
        "EM_REVISAO": "⚠ Em Revisão",
        "NAO_ADERENTE": "✗ Não Aderente",
    }.get(status, status)

    lines = [
        f"# Diagnóstico Operacional — Resposta a Incidentes",
        f"",
        f"**Incidente:** `{inc.incident_id}`  ",
        f"**Status geral:** {status_label}  ",
        f"**Severidade declarada:** {inc.severity or 'não informada'}  ",
        f"**Abertura:** {open_str}  ",
        f"**Encerramento:** {close_str}  ",
        f"**Duração:** {dur_str} (SLA do runbook: {sla_str})  ",
        f"**Método:** verificação determinística de demonstrabilidade operacional  ",
        f"**Referência de processo:** Counteractive IR Plan Template (NIST/ISO)  ",
        f"**Versão do método:** {record.method_version}  ",
        f"**Carimbo UTC:** {record.timestamp_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"",
    ]

    if not findings:
        lines += [
            "## Resultado",
            "",
            "Nenhuma inconformidade identificada. O pacote de evidências demonstra "
            "aderência ao processo IR nas dimensões avaliadas.",
            "",
        ]
    else:
        lines += [
            "## Achados",
            "",
            f"Foram identificados **{len(findings)} achado(s)** que comprometem a "
            "demonstrabilidade operacional deste incidente.",
            "",
        ]
        for f in findings:
            ctx = _FINDING_CONTEXT.get(f.code, {})
            sev_label = {"critical": "CRÍTICO", "high": "ALTO", "medium": "MÉDIO", "low": "BAIXO"}.get(
                f.severity.value, f.severity.value.upper()
            )
            lines += [
                f"---",
                f"",
                f"### [{sev_label}] {f.code}",
                f"**Categoria:** {f.category}  ",
                f"**Constatação:** {f.statement}  ",
                f"",
            ]
            if ctx.get("phase"):
                lines.append(f"**Fase do processo afetada:** {ctx['phase']}  ")
            if ctx.get("role"):
                lines.append(f"**Papel responsável:** {ctx['role']}  ")
            if ctx.get("counteractive_ref"):
                lines += ["", f"> {ctx['counteractive_ref']}", ""]
            if ctx.get("action"):
                lines += [f"**Ação recomendada:** {ctx['action']}", ""]

    if record.falsifiability:
        lines += [
            "---",
            "",
            "## Condições de Falsificabilidade",
            "",
            "As conclusões acima seriam revisadas mediante apresentação das seguintes evidências:",
            "",
        ]
        for entry in record.falsifiability:
            lines.append(f"- **{entry.code}**: {entry.would_change_if}")

    lines += [
        "",
        "---",
        "",
        "## Integridade do Pacote Avaliado",
        "",
        "| Arquivo | SHA-256 |",
        "|---------|---------|",
    ]
    for role, digest in record.inputs.items():
        lines.append(f"| {digest.filename} | `{digest.sha256[:16]}…` |")

    return "\n".join(lines)


def _persist_artifacts(artifacts_dir: Path, record, findings, report_md: str) -> Path:
    outdir = artifacts_dir / record.assessment_id
    outdir.mkdir(parents=True, exist_ok=True)

    (outdir / "assessment_record.json").write_text(
        record.model_dump_json(indent=2), encoding="utf-8"
    )
    (outdir / "findings.json").write_text(
        json.dumps([f.model_dump() for f in findings], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (outdir / "report_cliente.md").write_text(report_md, encoding="utf-8")

    zip_path = artifacts_dir / f"{record.assessment_id}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for p in outdir.iterdir():
            z.write(p, arcname=p.name)

    return zip_path


@router.post("/processar")
async def api_processar(
    request: Request,
    profile_id: str = Form(...),
    registro_incidentes: UploadFile = File(...),
    pos_incidente: UploadFile = File(...),
    politica_runbook: UploadFile = File(...),
    log: UploadFile = File(...),
):
    if profile_id not in SUPPORTED_PROFILES:
        return JSONResponse(
            status_code=400,
            content={
                "error": "unsupported_profile",
                "detail": f"Profile '{profile_id}' is not supported in this version.",
                "supported": list(SUPPORTED_PROFILES),
            },
        )

    # Validate content types
    try:
        _validate_upload(registro_incidentes, "registro_incidentes", _XLSX_CONTENT_TYPES)
        _validate_upload(pos_incidente, "pos_incidente", _XLSX_CONTENT_TYPES)
        _validate_upload(politica_runbook, "politica_runbook", _XLSX_CONTENT_TYPES)
        _validate_upload(log, "log", _CSV_CONTENT_TYPES)
    except ValueError as exc:
        return JSONResponse(status_code=422, content={"error": "invalid_file_type", "detail": str(exc)})

    # Read bytes
    registro_bytes = await registro_incidentes.read()
    pos_bytes = await pos_incidente.read()
    runbook_bytes = await politica_runbook.read()
    log_bytes = await log.read()

    # Run engine
    try:
        record, findings = assess_ir_bundle(
            registro_bytes, pos_bytes, runbook_bytes, log_bytes
        )
    except ValueError as exc:
        return JSONResponse(
            status_code=422,
            content={"error": "parse_error", "detail": str(exc)},
        )
    except Exception as exc:
        return JSONResponse(
            status_code=500,
            content={"error": "engine_error", "detail": str(exc)},
        )

    # Persist review items for HIGH findings
    store: ReviewStore = _get_store(request)
    now_utc = datetime.now(tz=timezone.utc)
    open_count = 0
    for idx, f in enumerate(findings, start=1):
        if f.severity == FindingSeverity.HIGH:
            review_id = f"REV-{record.assessment_id}-{idx:03d}"
            item = ReviewItem(
                review_id=review_id,
                assessment_id=record.assessment_id,
                finding_code=f.code,
                category=f.category,
                statement=f.statement,
                status=ReviewStatus.OPEN,
                created_at_utc=now_utc,
                evidence_sha256={k: v.sha256 for k, v in record.inputs.items()},
            )
            store.put(item)
            open_count += 1

    # Persist artifacts
    report_md = _build_report_md(record, findings)
    artifacts_dir: Path = _get_artifacts_dir(request)
    zip_path = _persist_artifacts(artifacts_dir, record, findings, report_md)

    return {
        "assessment": json.loads(record.model_dump_json()),
        "findings": [f.model_dump() for f in findings],
        "artifact_zip": f"/artifacts/{zip_path.name}",
        "reviewqueue_open_count": open_count,
    }
