"""
FluxGuard — Backend Flask (demo-ready)

Substitui FastAPI por Flask (disponível no ambiente).
Toda a lógica de negócio permanece inalterada — apenas a camada HTTP muda.

Rodar:
    python3 server.py
    Acesse: http://localhost:5000
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, jsonify, request, send_from_directory, send_file
from openpyxl import Workbook, load_workbook

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

BASE_DIR     = Path(__file__).resolve().parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"
STATIC_DIR   = BASE_DIR / "static"
ARTIFACTS_DIR.mkdir(exist_ok=True)

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")

APP_VERSION    = "fluxguard-demo-3.0"
METHOD_VERSION = "ir-v2"

# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

PROFILES = [
    {
        "id": "sec_ir",
        "name": "Segurança — Incident Response (NIST/ISO)",
        "normas": [{"id": "ir_templates", "name": "IR Package (registro/log/pós-incidente/runbook)", "type": "bundle"}],
        "status": "active",
    },
    {
        "id": "fin_cmn4893",
        "name": "Financeiro — CMN Res. 4.893/2021",
        "normas": [{"id": "cmn_4893", "name": "CMN Resolution 4,893/2021", "type": "pdf"}],
        "status": "coming_soon",
    },
]

SUPPORTED = {"sec_ir"}

# ---------------------------------------------------------------------------
# Review Queue (JSON-backed, thread-safe)
# ---------------------------------------------------------------------------

_QUEUE_PATH = ARTIFACTS_DIR / "review_queue.json"
_LOCK       = threading.Lock()

def _load_queue() -> Dict[str, Any]:
    if _QUEUE_PATH.exists():
        try:    return json.loads(_QUEUE_PATH.read_text(encoding="utf-8"))
        except: return {}
    return {}

def _save_queue(q: Dict) -> None:
    tmp = _QUEUE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(q, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    tmp.replace(_QUEUE_PATH)

def queue_put(item: Dict) -> None:
    with _LOCK:
        q = _load_queue()
        q[item["review_id"]] = item
        _save_queue(q)

def queue_get(review_id: str) -> Optional[Dict]:
    with _LOCK:
        return _load_queue().get(review_id)

def queue_list(status: str) -> List[Dict]:
    with _LOCK:
        return [v for v in _load_queue().values() if v.get("status") == status]

def queue_update(item: Dict) -> None:
    queue_put(item)

# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

_NAIVE = ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d")
_UTC   = ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ")

def parse_naive(v) -> Optional[datetime]:
    if v is None or str(v).strip() == "": return None
    if isinstance(v, datetime):
        return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc)
    s = str(v).strip()
    for fmt in _NAIVE:
        try: return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError: pass
    return None

def parse_utc(v) -> Optional[datetime]:
    if v is None or str(v).strip() == "": return None
    s = str(v).strip()
    for fmt in _UTC:
        try: return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError: pass
    return None

def read_xlsx(data: bytes, name: str = "file") -> Dict[str, Any]:
    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as e:
        raise ValueError(f"Não foi possível abrir '{name}' como XLSX: {e}")
    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))
    if len(rows) < 2:
        raise ValueError(f"'{name}' precisa de cabeçalho e ao menos uma linha de dados.")
    headers = [str(h) if h is not None else "" for h in rows[0]]
    return dict(zip(headers, rows[1]))

def read_csv(data: bytes, name: str = "file") -> List[Dict[str, Any]]:
    text = data.decode("utf-8", errors="replace")
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        raise ValueError(f"'{name}' não contém linhas de dados.")
    return rows

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

# ---------------------------------------------------------------------------
# Schema validation (structural fields only — content fields are rules)
# ---------------------------------------------------------------------------

_STRUCTURAL_REQUIRED: Dict[str, List[Dict]] = {
    "registro_incidentes": [
        {"name": "incident_id",   "phase": "Initiate Response → Name the Incident",           "role": "Incident Commander"},
        {"name": "data_abertura", "phase": "Initiate Response → Conduct Initial Response Call", "role": "Scribe"},
    ],
    "pos_incidente": [
        {"name": "incident_id",   "phase": "After Action Review",                               "role": "AAR Owner"},
    ],
    "log": [
        {"name": "timestamp",      "phase": "Investigate → Collect Evidence",                   "role": "Sistema/SIEM"},
        {"name": "correlation_id", "phase": "Investigate → Create Incident File",               "role": "Scribe/Sistema"},
    ],
}

def validate_structural(row: Dict, file_role: str) -> List[str]:
    errors = []
    for spec in _STRUCTURAL_REQUIRED.get(file_role, []):
        v = row.get(spec["name"])
        if v is None:
            errors.append(f"Coluna ausente: '{spec['name']}'. Fase: {spec['phase']} | Responsável: {spec['role']}")
        elif str(v).strip() == "":
            errors.append(f"Campo vazio: '{spec['name']}'. Fase: {spec['phase']} | Responsável: {spec['role']}")
    return errors

# ---------------------------------------------------------------------------
# IR Engine rules
# ---------------------------------------------------------------------------

_CRITICAL_SEVS = frozenset({"alto", "alta", "critical", "critico", "crítico", "high"})

_FINDING_CONTEXT = {
    "IR-GOV-OWNER-MISSING": {
        "phase":  "Initiate Response → Assemble the Response Team",
        "role":   "Incident Commander",
        "ref":    "O plano IR exige que o IC seja designado e identificado no início da call. Sem IC atribuído, a cadeia de comando não é auditável.",
        "action": "Registrar o nome do IC no campo 'responsavel' do registro de abertura antes de qualquer ação de resposta.",
    },
    "IR-EVID-TIME-INCONSISTENT": {
        "phase":  "Investigate → Create Incident File / Collect Evidence",
        "role":   "Scribe + Sistema/SIEM",
        "ref":    "O Scribe documenta o timeline à medida que ocorre. Logs técnicos devem sustentar a mesma sequência registrada operacionalmente.",
        "action": "Reconciliar o timestamp de abertura com os logs correlacionados pelo incident_id.",
    },
    "IR-EXEC-SLA-BREACH": {
        "phase":  "Initiate Response → Establish Battle Rhythm",
        "role":   "Incident Commander / Deputy",
        "ref":    "O Deputy monitora timers e notifica o IC quando INCIDENT_COMMANDER_RESPONSE_SLA é atingido.",
        "action": "Documentar a justificativa no pós-incidente. Se recorrente, revisar o SLA no runbook.",
    },
    "IR-LEARN-CORRECTIVE-DEADLINE-MISSING": {
        "phase":  "After Action Review → How can we improve?",
        "role":   "AAR Owner (designado pelo IC)",
        "ref":    "O after.md exige: 'Capture action items with assignees and due dates'. Para incidentes críticos, ausência de prazo e owner indica ciclo de melhoria não fechado.",
        "action": "Definir prazo e responsável para ação corretiva. AAR Owner deve ser designado pelo IC antes do encerramento.",
    },
}

def _rule_owner(registro) -> Optional[Dict]:
    if not str(registro.get("responsavel") or "").strip():
        return {"code": "IR-GOV-OWNER-MISSING", "severity": "critical", "category": "Governanca",
                "statement": "Incident Commander não atribuído na fase 'Initiate Response'. Responsabilidade operacional não auditável."}

def _rule_timeline(logs, t_open, incident_id) -> Optional[Dict]:
    if not logs or t_open is None: return None
    relevant = [r for r in logs if str(r.get("correlation_id","")).strip() == incident_id]
    if not relevant: return None
    valid = [parse_utc(r.get("timestamp")) for r in relevant]
    valid = [t for t in valid if t]
    if not valid: return None
    if min(valid) < t_open:
        return {"code": "IR-EVID-TIME-INCONSISTENT", "severity": "high", "category": "Evidencia",
                "statement": f"Log técnico (correlation_id={incident_id}) anterior à abertura registrada pelo Scribe. Cronologia não sustentável."}

def _rule_sla(dur_min, sla_min) -> Optional[Dict]:
    if dur_min is None or sla_min is None: return None
    if dur_min > sla_min:
        return {"code": "IR-EXEC-SLA-BREACH", "severity": "high", "category": "Execucao",
                "statement": f"Duração observada ({dur_min:.0f} min) excede INCIDENT_COMMANDER_RESPONSE_SLA ({sla_min:.0f} min) definido no runbook."}

def _rule_aar(is_critical, pos) -> Optional[Dict]:
    if not is_critical: return None
    prazo = str(pos.get("prazo_acao_corretiva") or "").strip()
    owner = str(pos.get("responsavel_revisao") or "").strip()
    if not prazo or not owner:
        return {"code": "IR-LEARN-CORRECTIVE-DEADLINE-MISSING", "severity": "critical", "category": "Aprendizado",
                "statement": "Incidente crítico sem prazo e/ou owner de ação corretiva. Viola after.md: 'action items with assignees and due dates'."}

def assess_bundle(reg_b, pos_b, run_b, log_b, run_ts=None) -> Tuple[Dict, List[Dict]]:
    if run_ts is None:
        run_ts = datetime.now(tz=timezone.utc)

    registro = read_xlsx(reg_b, "registro_incidentes.xlsx")
    pos      = read_xlsx(pos_b, "pos_incidente.xlsx")
    runbook  = read_xlsx(run_b, "politica_runbook.xlsx")
    logs     = read_csv(log_b, "log.csv")

    # Structural validation
    errs = (
        validate_structural(registro, "registro_incidentes") +
        validate_structural(pos, "pos_incidente") +
        validate_structural(logs[0] if logs else {}, "log")
    )
    if errs:
        raise ValueError("Campos estruturais obrigatórios ausentes:\n" + "\n".join(f"  • {e}" for e in errs))

    inc_id  = str(registro.get("incident_id") or "UNKNOWN").strip()
    t_open  = parse_naive(registro.get("data_abertura"))
    t_close = parse_naive(registro.get("data_encerramento"))
    sev_raw = str(registro.get("severidade") or "").strip().lower()
    is_crit = sev_raw in _CRITICAL_SEVS

    sla_raw = runbook.get("tempo_resposta_max_min")
    try:    sla_min = float(sla_raw) if sla_raw not in (None, "") else None
    except: sla_min = None

    dur_min = None
    if t_open and t_close:
        dur_min = (t_close - t_open).total_seconds() / 60.0

    findings = [f for f in [
        _rule_owner(registro),
        _rule_timeline(logs, t_open, inc_id),
        _rule_sla(dur_min, sla_min),
        _rule_aar(is_crit, pos),
    ] if f is not None]

    crits   = [f["code"] for f in findings if f["severity"] == "critical"]
    reviews = [f["code"] for f in findings if f["severity"] == "high"]
    status  = "NAO_ADERENTE" if crits else ("EM_REVISAO" if reviews else "OK")

    record = {
        "assessment_id":  f"IR-{inc_id}-RUN-{run_ts.strftime('%Y%m%d%H%M%S')}",
        "method_version": METHOD_VERSION,
        "timestamp_utc":  run_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "incident": {
            "incident_id":   inc_id,
            "severity":      sev_raw,
            "opened_at_utc": t_open.strftime("%Y-%m-%dT%H:%M:%SZ") if t_open else None,
            "closed_at_utc": t_close.strftime("%Y-%m-%dT%H:%M:%SZ") if t_close else None,
            "duration_min":  dur_min,
            "sla_min":       sla_min,
        },
        "results": {
            "status_overall":  status,
            "nonconformities": crits,
            "reviews":         reviews,
        },
        "inputs": {
            "registro_incidentes": {"sha256": sha256(reg_b), "filename": "registro_incidentes.xlsx"},
            "pos_incidente":       {"sha256": sha256(pos_b), "filename": "pos_incidente.xlsx"},
            "politica_runbook":    {"sha256": sha256(run_b), "filename": "politica_runbook.xlsx"},
            "log":                 {"sha256": sha256(log_b), "filename": "log.csv"},
        },
        "falsifiability": [
            {"code": f["code"],
             "would_change_if": _FINDING_CONTEXT.get(f["code"], {}).get("ref", "")}
            for f in findings
        ],
    }
    return record, findings

# ---------------------------------------------------------------------------
# Report builder
# ---------------------------------------------------------------------------

def build_report(record: Dict, findings: List[Dict]) -> str:
    inc    = record["incident"]
    status = record["results"]["status_overall"]
    status_label = {"OK": "✓ Aderente", "EM_REVISAO": "⚠ Em Revisão", "NAO_ADERENTE": "✗ Não Aderente"}.get(status, status)

    dur = f"{inc['duration_min']:.0f} min" if inc.get("duration_min") is not None else "não calculado"
    sla = f"{inc['sla_min']:.0f} min" if inc.get("sla_min") is not None else "não definido"

    lines = [
        "# Diagnóstico Operacional — Resposta a Incidentes",
        "",
        f"**Incidente:** `{inc['incident_id']}`  ",
        f"**Status:** {status_label}  ",
        f"**Severidade:** {inc.get('severity') or 'não informada'}  ",
        f"**Abertura:** {inc.get('opened_at_utc') or 'não registrado'}  ",
        f"**Encerramento:** {inc.get('closed_at_utc') or 'não registrado'}  ",
        f"**Duração:** {dur} (SLA: {sla})  ",
        f"**Método:** verificação determinística de demonstrabilidade operacional  ",
        f"**Referência:** Counteractive IR Plan Template (NIST/ISO)  ",
        f"**Versão:** {record['method_version']}  ",
        f"**Carimbo UTC:** {record['timestamp_utc']}",
        "",
    ]

    if not findings:
        lines += ["## Resultado", "", "Nenhuma inconformidade identificada. O pacote demonstra aderência ao processo IR.", ""]
    else:
        lines += [f"## Achados ({len(findings)})", "", f"**{len(findings)} achado(s)** comprometem a demonstrabilidade operacional deste incidente.", ""]
        for f in findings:
            ctx = _FINDING_CONTEXT.get(f["code"], {})
            sev = {"critical": "CRÍTICO", "high": "ALTO"}.get(f["severity"], f["severity"].upper())
            lines += [
                "---", "",
                f"### [{sev}] {f['code']}",
                f"**Categoria:** {f['category']}  ",
                f"**Constatação:** {f['statement']}  ",
                "",
            ]
            if ctx.get("phase"):
                lines.append(f"**Fase afetada:** {ctx['phase']}  ")
            if ctx.get("role"):
                lines.append(f"**Papel responsável:** {ctx['role']}  ")
            if ctx.get("ref"):
                lines += ["", f"> {ctx['ref']}", ""]
            if ctx.get("action"):
                lines += [f"**Ação recomendada:** {ctx['action']}", ""]

    if record.get("falsifiability"):
        lines += ["---", "", "## Falsificabilidade", "",
                  "Conclusões seriam revisadas mediante:", ""]
        for e in record["falsifiability"]:
            lines.append(f"- **{e['code']}**: {e['would_change_if']}")

    lines += ["", "---", "", "## Integridade do Pacote", "",
              "| Arquivo | SHA-256 |", "|---------|---------|"]
    for role, d in record["inputs"].items():
        lines.append(f"| {d['filename']} | `{d['sha256'][:16]}…` |")

    return "\n".join(lines)

# ---------------------------------------------------------------------------
# Artifact persistence
# ---------------------------------------------------------------------------

def persist_artifacts(record: Dict, findings: List[Dict], report_md: str) -> Path:
    aid    = record["assessment_id"]
    outdir = ARTIFACTS_DIR / aid
    outdir.mkdir(parents=True, exist_ok=True)

    (outdir / "assessment_record.json").write_text(
        json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    (outdir / "findings.json").write_text(
        json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")
    (outdir / "report_cliente.md").write_text(report_md, encoding="utf-8")

    zip_path = ARTIFACTS_DIR / f"{aid}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for p in outdir.iterdir():
            z.write(p, arcname=p.name)

    return zip_path

# ---------------------------------------------------------------------------
# Routes — Profiles
# ---------------------------------------------------------------------------

@app.route("/api/profiles")
def api_profiles():
    return jsonify({"profiles": PROFILES})

@app.route("/api/normas")
def api_normas():
    pid  = request.args.get("profile_id", "")
    prof = next((p for p in PROFILES if p["id"] == pid), None)
    if not prof:
        return jsonify({"error": "profile_not_found", "profile_id": pid}), 404
    return jsonify({"profile": {"id": prof["id"], "name": prof["name"]}, "normas": prof["normas"]})

# ---------------------------------------------------------------------------
# Routes — Process
# ---------------------------------------------------------------------------

_XLSX_TYPES = {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
               "application/vnd.ms-excel", "application/octet-stream"}
_CSV_TYPES  = {"text/csv", "application/csv", "text/plain", "application/octet-stream"}

def _check_type(upload, field: str, allowed: set):
    ct = (upload.content_type or "").split(";")[0].strip().lower()
    if ct and ct not in allowed:
        raise ValueError(f"Campo '{field}': tipo inválido '{ct}'. Filename: {upload.filename!r}")

@app.route("/api/processar", methods=["POST"])
def api_processar():
    profile_id = request.form.get("profile_id", "")
    if profile_id not in SUPPORTED:
        return jsonify({
            "error": "unsupported_profile",
            "detail": f"O perfil '{profile_id}' ainda não está disponível nesta versão.",
            "supported": list(SUPPORTED),
        }), 400

    uploads = {
        "registro_incidentes": (request.files.get("registro_incidentes"), _XLSX_TYPES),
        "pos_incidente":       (request.files.get("pos_incidente"),       _XLSX_TYPES),
        "politica_runbook":    (request.files.get("politica_runbook"),     _XLSX_TYPES),
        "log":                 (request.files.get("log"),                  _CSV_TYPES),
    }

    for field, (upload, allowed) in uploads.items():
        if upload is None:
            return jsonify({"error": "missing_file", "field": field}), 422
        try:
            _check_type(upload, field, allowed)
        except ValueError as e:
            return jsonify({"error": "invalid_file_type", "detail": str(e)}), 422

    reg_b = uploads["registro_incidentes"][0].read()
    pos_b = uploads["pos_incidente"][0].read()
    run_b = uploads["politica_runbook"][0].read()
    log_b = uploads["log"][0].read()

    try:
        record, findings = assess_bundle(reg_b, pos_b, run_b, log_b)
    except ValueError as e:
        return jsonify({"error": "parse_error", "detail": str(e)}), 422
    except Exception as e:
        return jsonify({"error": "engine_error", "detail": str(e)}), 500

    # Persist review items for HIGH findings
    now = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    open_count = 0
    for idx, f in enumerate(findings, 1):
        if f["severity"] == "high":
            rid  = f"REV-{record['assessment_id']}-{idx:03d}"
            item = {
                "review_id":    rid,
                "assessment_id": record["assessment_id"],
                "finding_code": f["code"],
                "category":     f["category"],
                "statement":    f["statement"],
                "status":       "open",
                "created_at_utc": now,
                "evidence_sha256": {k: v["sha256"] for k, v in record["inputs"].items()},
            }
            queue_put(item)
            open_count += 1

    report_md = build_report(record, findings)
    zip_path  = persist_artifacts(record, findings, report_md)

    return jsonify({
        "assessment":             record,
        "findings":               findings,
        "artifact_zip":           f"/artifacts/{zip_path.name}",
        "reviewqueue_open_count": open_count,
    })

# ---------------------------------------------------------------------------
# Routes — Review Queue
# ---------------------------------------------------------------------------

@app.route("/api/reviewqueue")
def api_reviewqueue():
    status = request.args.get("status", "open")
    if status not in ("open", "resolved"):
        return jsonify({"error": "invalid_status", "valid": ["open", "resolved"]}), 400
    return jsonify({"items": queue_list(status)})

@app.route("/api/reviewqueue/resolve", methods=["POST"])
def api_reviewqueue_resolve():
    body = request.get_json(silent=True) or {}
    rid  = body.get("review_id", "")
    dec  = body.get("decision", "")
    just = (body.get("justification") or "").strip()

    if dec not in ("conforme", "escalar"):
        return jsonify({"error": "invalid_decision", "valid": ["conforme", "escalar"]}), 400
    if len(just) < 20:
        return jsonify({"error": "justification_too_short", "min_chars": 20}), 400

    item = queue_get(rid)
    if not item:
        return jsonify({"error": "review_not_found", "review_id": rid}), 404
    if item.get("status") == "resolved":
        return jsonify({"error": "already_resolved", "review_id": rid}), 409

    item.update({
        "status":            "resolved",
        "resolved_by":       "demo_user",
        "resolved_note":     just,
        "resolved_decision": dec,
        "resolved_at_utc":   datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    })
    queue_update(item)
    return jsonify({"ok": True, "item": item})

# ---------------------------------------------------------------------------
# Routes — Static & Artifacts
# ---------------------------------------------------------------------------

@app.route("/artifacts/<path:filename>")
def serve_artifact(filename):
    return send_from_directory(str(ARTIFACTS_DIR), filename)

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_index(path):
    return send_from_directory(str(STATIC_DIR), "index.html")

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    print(f"\n  FluxGuard {APP_VERSION}")
    print(f"  http://localhost:{port}\n")
    app.run(host="0.0.0.0", port=port, debug=False)
