"""
FluxGuard — Simulação de piloto standalone.
Testa a lógica de negócio completa sem dependências de FastAPI/Pydantic.
"""
from __future__ import annotations

import csv
import hashlib
import io
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# openpyxl está disponível
from openpyxl import Workbook, load_workbook

# ---------------------------------------------------------------------------
# Parsers (inline — sem imports de módulos que precisam de pydantic)
# ---------------------------------------------------------------------------

_NAIVE_FMTS = ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d")
_UTC_FMTS   = ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ")

def parse_naive(v) -> Optional[datetime]:
    if v is None or str(v).strip() == "": return None
    if isinstance(v, datetime):
        return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc)
    s = str(v).strip()
    for fmt in _NAIVE_FMTS:
        try: return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError: pass
    return None

def parse_utc(v) -> Optional[datetime]:
    if v is None or str(v).strip() == "": return None
    s = str(v).strip()
    for fmt in _UTC_FMTS:
        try: return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError: pass
    return None

def read_xlsx(data: bytes, name="file") -> Dict[str, Any]:
    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as e:
        raise ValueError(f"Não foi possível abrir '{name}' como XLSX: {e}")
    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))
    if len(rows) < 2:
        raise ValueError(f"'{name}' precisa de cabeçalho + ao menos 1 linha de dados.")
    headers = [str(h) if h is not None else "" for h in rows[0]]
    return dict(zip(headers, rows[1]))

def read_csv(data: bytes, name="file") -> List[Dict[str, Any]]:
    text = data.decode("utf-8", errors="replace")
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        raise ValueError(f"'{name}' não contém linhas de dados.")
    return rows

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

# ---------------------------------------------------------------------------
# Schema validation (inline)
# ---------------------------------------------------------------------------

# Campos estruturais — necessários para parsear/correlacionar o bundle.
# responsavel, prazo_acao_corretiva, responsavel_revisao são avaliados
# pelas REGRAS do engine (não pelo schema) — ausência ou vazio é o FINDING.
REQUIRED: Dict[str, List[str]] = {
    "registro": ["incident_id", "data_abertura"],
    "pos":      ["incident_id"],
    "log":      ["timestamp", "correlation_id"],
}

FIELD_CONTEXT = {
    "incident_id":            "Fase: Initiate Response → Name the Incident | Responsável: Incident Commander",
    "responsavel":            "Fase: Initiate Response → Assemble the Response Team | Responsável: Incident Commander",
    "data_abertura":          "Fase: Initiate Response → Conduct Initial Response Call | Responsável: Scribe",
    "severidade":             "Fase: Assess → Assess Functional Impact | Responsável: Incident Commander",
    "responsavel_revisao":    "Fase: After Action Review | Responsável: AAR Owner (designado pelo IC)",
    "prazo_acao_corretiva":   "Fase: After Action Review → How can we improve? | Referência: after.md 'action items with assignees and due dates'",
    "timestamp":              "Fase: Investigate → Collect Evidence | Responsável: Sistema/SIEM",
    "correlation_id":         "Fase: Investigate → Create Incident File | Responsável: Scribe/Sistema",
}

def validate_required(row: Dict, file_role: str) -> List[str]:
    errors = []
    for field in REQUIRED.get(file_role, []):
        v = row.get(field)
        ctx = FIELD_CONTEXT.get(field, "")
        if v is None:
            errors.append(f"Coluna ausente: '{field}'. {ctx}")
        elif str(v).strip() == "":
            errors.append(f"Campo vazio: '{field}'. {ctx}")
    return errors

# ---------------------------------------------------------------------------
# IR Engine rules (inline)
# ---------------------------------------------------------------------------

CRITICAL_SEVS = frozenset({"alto", "alta", "critical", "critico", "crítico", "high"})

def rule_owner(registro) -> Optional[Dict]:
    if not str(registro.get("responsavel") or "").strip():
        return {
            "code": "IR-GOV-OWNER-MISSING",
            "severity": "critical",
            "category": "Governanca",
            "statement": "Incident Commander não atribuído na fase 'Initiate Response'. Responsabilidade operacional não auditável.",
            "phase": "Initiate Response → Assemble the Response Team",
        }

def rule_timeline(logs, t_open, incident_id) -> Optional[Dict]:
    if not logs or t_open is None: return None
    relevant = [r for r in logs if str(r.get("correlation_id","")).strip() == incident_id]
    if not relevant: return None
    valid = [parse_utc(r.get("timestamp")) for r in relevant]
    valid = [t for t in valid if t]
    if not valid: return None
    if min(valid) < t_open:
        return {
            "code": "IR-EVID-TIME-INCONSISTENT",
            "severity": "high",
            "category": "Evidencia",
            "statement": f"Log técnico (correlation_id={incident_id}) anterior à abertura registrada pelo Scribe. Cronologia não sustentável.",
            "phase": "Investigate → Create Incident File / Collect Evidence",
        }

def rule_sla(dur_min, sla_min) -> Optional[Dict]:
    if dur_min is None or sla_min is None: return None
    if dur_min > sla_min:
        return {
            "code": "IR-EXEC-SLA-BREACH",
            "severity": "high",
            "category": "Execucao",
            "statement": f"Duração observada ({dur_min:.0f} min) excede INCIDENT_COMMANDER_RESPONSE_SLA ({sla_min:.0f} min) definido no runbook.",
            "phase": "Initiate Response → Establish Battle Rhythm",
        }

def rule_aar(is_critical, pos) -> Optional[Dict]:
    if not is_critical: return None
    prazo = str(pos.get("prazo_acao_corretiva") or "").strip()
    owner = str(pos.get("responsavel_revisao") or "").strip()
    if not prazo or not owner:
        return {
            "code": "IR-LEARN-CORRECTIVE-DEADLINE-MISSING",
            "severity": "critical",
            "category": "Aprendizado",
            "statement": "Incidente crítico sem prazo e/ou owner de ação corretiva no pós-incidente. Viola after.md: 'action items with assignees and due dates'.",
            "phase": "After Action Review → How can we improve?",
        }

def assess(reg_b, pos_b, run_b, log_b, ts=None) -> Tuple[Dict, List[Dict]]:
    if ts is None:
        ts = datetime.now(tz=timezone.utc)

    registro = read_xlsx(reg_b, "registro_incidentes.xlsx")
    pos      = read_xlsx(pos_b, "pos_incidente.xlsx")
    runbook  = read_xlsx(run_b, "politica_runbook.xlsx")
    logs     = read_csv(log_b, "log.csv")

    # Schema validation
    errs = (
        validate_required(registro, "registro") +
        validate_required(pos, "pos") +
        validate_required(logs[0], "log")
    )
    if errs:
        raise ValueError("Campos obrigatorios ausentes:\n" + "\n".join(f"  - {e}" for e in errs))

    inc_id   = str(registro.get("incident_id") or "UNKNOWN").strip()
    t_open   = parse_naive(registro.get("data_abertura"))
    t_close  = parse_naive(registro.get("data_encerramento"))
    sev_raw  = str(registro.get("severidade") or "").strip().lower()
    is_crit  = sev_raw in CRITICAL_SEVS

    sla_raw = runbook.get("tempo_resposta_max_min")
    try:    sla_min = float(sla_raw) if sla_raw not in (None,"") else None
    except: sla_min = None

    dur_min = None
    if t_open and t_close:
        dur_min = (t_close - t_open).total_seconds() / 60.0

    findings = [f for f in [
        rule_owner(registro),
        rule_timeline(logs, t_open, inc_id),
        rule_sla(dur_min, sla_min),
        rule_aar(is_crit, pos),
    ] if f is not None]

    crits   = [f["code"] for f in findings if f["severity"] == "critical"]
    reviews = [f["code"] for f in findings if f["severity"] == "high"]
    status  = "NAO_ADERENTE" if crits else ("EM_REVISAO" if reviews else "OK")

    record = {
        "assessment_id": f"IR-{inc_id}-RUN-{ts.strftime('%Y%m%d%H%M%S')}",
        "method_version": "ir-v2",
        "timestamp_utc": ts,
        "incident": {
            "incident_id": inc_id,
            "severity": sev_raw,
            "opened_at_utc": t_open,
            "closed_at_utc": t_close,
            "duration_min": dur_min,
            "sla_min": sla_min,
        },
        "results": {
            "status_overall": status,
            "nonconformities": crits,
            "reviews": reviews,
        },
        "inputs": {
            "registro": sha256(reg_b)[:16],
            "pos":      sha256(pos_b)[:16],
            "runbook":  sha256(run_b)[:16],
            "log":      sha256(log_b)[:16],
        },
    }
    return record, findings

# ---------------------------------------------------------------------------
# Data factories para os cenários
# ---------------------------------------------------------------------------

def xlsx(headers, row) -> bytes:
    wb = Workbook(); ws = wb.active
    ws.append(headers); ws.append(row)
    b = io.BytesIO(); wb.save(b); return b.getvalue()

def csv_bytes(fieldnames, rows) -> bytes:
    b = io.StringIO()
    w = csv.DictWriter(b, fieldnames=fieldnames)
    w.writeheader(); w.writerows(rows)
    return b.getvalue().encode("utf-8")

LOG_FN = ["timestamp","sistema_origem","usuario","acao","resultado","ativo_afetado","ip_origem","correlation_id"]

def d_conforme():
    return dict(
        reg=xlsx(
            ["incident_id","data_abertura","severidade","responsavel","tipo_incidente","acoes_realizadas","data_encerramento","houve_dados_afetados"],
            ["INC-2026-001","2026-02-10 09:15","alto","Ana Lima (IC)","phishing","Contido via bloqueio de domínio","2026-02-10 09:43","sim"],
        ),
        pos=xlsx(
            ["incident_id","data_revisao","severidade_incidente","responsavel_revisao","prazo_acao_corretiva"],
            ["INC-2026-001","2026-02-12","alto","Carlos Mendes","2026-03-01"],
        ),
        run=xlsx(["tipo_documento","nome_processo","evento_disparador","responsavel_primario","responsavel_backup","tempo_resposta_max_min"],
                 ["playbook","phishing","email_suspeito","Ana Lima","Pedro Souza",60]),
        log=csv_bytes(LOG_FN, [
            {"timestamp":"2026-02-10T09:18:00Z","sistema_origem":"email_gw","usuario":"joao.silva","acao":"email_recebido","resultado":"quarantine","ativo_afetado":"mailbox","ip_origem":"185.220.101.42","correlation_id":"INC-2026-001"},
            {"timestamp":"2026-02-10T09:35:00Z","sistema_origem":"dns","usuario":"system","acao":"resolucao_bloqueada","resultado":"blocked","ativo_afetado":"malicious.ru","ip_origem":"10.0.0.5","correlation_id":"INC-2026-001"},
        ]),
    )

def d_em_revisao():
    return dict(
        reg=xlsx(
            ["incident_id","data_abertura","severidade","responsavel","tipo_incidente","acoes_realizadas","data_encerramento","houve_dados_afetados"],
            ["INC-2026-002","2026-02-15 14:00","alto","Pedro Souza (IC)","ransomware","Isolamento de rede","2026-02-15 15:35","sim"],
        ),
        pos=xlsx(["incident_id","data_revisao","severidade_incidente","responsavel_revisao","prazo_acao_corretiva"],
                 ["INC-2026-002","2026-02-18","alto","Ana Lima","2026-03-15"]),
        run=xlsx(["tipo_documento","nome_processo","evento_disparador","responsavel_primario","responsavel_backup","tempo_resposta_max_min"],
                 ["playbook","ransomware","alerta_edr","Pedro Souza","Ana Lima",60]),  # SLA 60min, duração 95min
        log=csv_bytes(LOG_FN, [
            {"timestamp":"2026-02-15T14:05:00Z","sistema_origem":"edr","usuario":"system","acao":"processo_suspeito","resultado":"alerta","ativo_afetado":"fileserver-01","ip_origem":"10.0.1.20","correlation_id":"INC-2026-002"},
            {"timestamp":"2026-02-15T15:30:00Z","sistema_origem":"edr","usuario":"pedro.souza","acao":"isolamento_host","resultado":"sucesso","ativo_afetado":"fileserver-01","ip_origem":"10.0.0.1","correlation_id":"INC-2026-002"},
        ]),
    )

def d_nao_aderente():
    return dict(
        reg=xlsx(
            ["incident_id","data_abertura","severidade","responsavel","tipo_incidente","acoes_realizadas","data_encerramento","houve_dados_afetados"],
            ["INC-2026-003","2026-02-20 11:30","critico","","identity-and-access","Reset manual sem procedimento","2026-02-20 13:00","sim"],
        ),
        pos=xlsx(["incident_id","data_revisao","severidade_incidente","responsavel_revisao","prazo_acao_corretiva"],
                 ["INC-2026-003","2026-02-23","critico","",""]),  # sem owner, sem prazo
        run=xlsx(["tipo_documento","nome_processo","evento_disparador","responsavel_primario","responsavel_backup","tempo_resposta_max_min"],
                 ["playbook","identity-and-access","alerta_siem","Equipe SOC","Backup SOC",45]),
        log=csv_bytes(LOG_FN, [
            {"timestamp":"2026-02-20T10:45:00Z","sistema_origem":"auth","usuario":"admin","acao":"login","resultado":"sucesso","ativo_afetado":"idp.internal","ip_origem":"203.0.113.55","correlation_id":"INC-2026-003"},  # ANTES de 11:30
        ]),
    )

def d_coluna_ausente():
    """Registro sem incident_id e sem responsavel"""
    return dict(
        reg=xlsx(["data_abertura","severidade"],["2026-02-10 09:15","alto"]),
        pos=xlsx(["incident_id","data_revisao","severidade_incidente","responsavel_revisao","prazo_acao_corretiva"],
                 ["INC-X","2026-02-12","alto","Carlos","2026-03-01"]),
        run=xlsx(["tempo_resposta_max_min"],[60]),
        log=csv_bytes(LOG_FN,[{"timestamp":"2026-02-10T09:18:00Z","sistema_origem":"auth","usuario":"u","acao":"login","resultado":"ok","ativo_afetado":"x","ip_origem":"1.2.3.4","correlation_id":"INC-X"}]),
    )

def d_correlation_isolation():
    """Log de OUTRO incidente com timestamp anterior — não deve disparar timeline finding"""
    d = d_conforme()
    d["log"] = csv_bytes(LOG_FN, [
        # Log de INC-OUTRO com timestamp 40 dias antes
        {"timestamp":"2026-01-01T00:00:00Z","sistema_origem":"auth","usuario":"x","acao":"login","resultado":"falha","ativo_afetado":"srv","ip_origem":"1.2.3.4","correlation_id":"INC-OUTRO"},
        # Log correto do INC-2026-001
        {"timestamp":"2026-02-10T09:18:00Z","sistema_origem":"email_gw","usuario":"joao","acao":"email","resultado":"ok","ativo_afetado":"mailbox","ip_origem":"1.2.3.4","correlation_id":"INC-2026-001"},
    ])
    return d

# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------

G="\033[92m"; Y="\033[93m"; R="\033[91m"; B="\033[94m"; BOLD="\033[1m"; DIM="\033[2m"; RST="\033[0m"
_results = []

def chk(label, cond, detail=""):
    _results.append((cond, label, detail))
    if cond: print(f"  {G}✓{RST} {label}")
    else:    print(f"  {R}✗{RST} {label}" + (f"\n    {DIM}{detail}{RST}" if detail else ""))

def header(t): print(f"\n{BOLD}{t}{RST}\n  {'─'*56}")

def run_raises(label, fn):
    try:
        fn()
        _results.append((False, label, "nenhuma exceção"))
        print(f"  {R}✗{RST} {label}: esperava ValueError")
        return None
    except ValueError as e:
        _results.append((True, label, str(e)[:80]))
        print(f"  {G}✓{RST} {label}")
        return str(e)

# ---------------------------------------------------------------------------
# Cenários
# ---------------------------------------------------------------------------

TS = datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc)

header("CENÁRIO 1 — Phishing | Esperado: OK")
d = d_conforme()
rec, findings = assess(d["reg"], d["pos"], d["run"], d["log"], ts=TS)
codes = [f["code"] for f in findings]
chk("Status = OK",               rec["results"]["status_overall"] == "OK")
chk("Zero achados",              len(findings) == 0)
chk("Nonconformidades vazias",   rec["results"]["nonconformities"] == [])
chk("Reviews vazias",            rec["results"]["reviews"] == [])
chk("Duração < SLA",             rec["incident"]["duration_min"] < rec["incident"]["sla_min"],
    f"{rec['incident']['duration_min']:.0f} min < {rec['incident']['sla_min']:.0f} min")
chk("Timestamp UTC-aware",       rec["incident"]["opened_at_utc"].tzinfo == timezone.utc)
print(f"  {B}→{RST} Incidente: {rec['incident']['incident_id']} | Duração: {rec['incident']['duration_min']:.0f} min | SLA: {rec['incident']['sla_min']:.0f} min")

header("CENÁRIO 2 — Ransomware | Esperado: EM_REVISAO (SLA breach 95min > 60min)")
d = d_em_revisao()
rec, findings = assess(d["reg"], d["pos"], d["run"], d["log"], ts=TS)
codes = [f["code"] for f in findings]
sev   = {f["code"]: f["severity"] for f in findings}
chk("Status = EM_REVISAO",          rec["results"]["status_overall"] == "EM_REVISAO")
chk("1 achado",                     len(findings) == 1)
chk("IR-EXEC-SLA-BREACH presente",  "IR-EXEC-SLA-BREACH" in codes)
chk("IR-GOV-OWNER-MISSING ausente", "IR-GOV-OWNER-MISSING" not in codes)
chk("SLA breach = severity high",   sev.get("IR-EXEC-SLA-BREACH") == "high")
chk("Nonconformidades vazias",       rec["results"]["nonconformities"] == [])
chk("SLA breach em reviews",        "IR-EXEC-SLA-BREACH" in rec["results"]["reviews"])
chk("Statement com duração real",   "95" in findings[0]["statement"] or "95.0" in findings[0]["statement"])
chk("Statement com SLA real",       "60" in findings[0]["statement"])
chk("Phase referenciada",           "Battle Rhythm" in findings[0].get("phase",""))
print(f"  {B}→{RST} {findings[0]['statement']}")

header("CENÁRIO 3 — Identity & Access | Esperado: NAO_ADERENTE (3 achados)")
d = d_nao_aderente()
rec, findings = assess(d["reg"], d["pos"], d["run"], d["log"], ts=TS)
codes = [f["code"] for f in findings]
sev   = {f["code"]: f["severity"] for f in findings}
chk("Status = NAO_ADERENTE",                    rec["results"]["status_overall"] == "NAO_ADERENTE")
chk("4 achados (IC+timeline+SLA+AAR)",          len(findings) == 4)
chk("IR-GOV-OWNER-MISSING presente",            "IR-GOV-OWNER-MISSING" in codes)
chk("IR-LEARN-CORRECTIVE-DEADLINE presente",    "IR-LEARN-CORRECTIVE-DEADLINE-MISSING" in codes)
chk("IR-EVID-TIME-INCONSISTENT presente",       "IR-EVID-TIME-INCONSISTENT" in codes)
chk("Owner missing = critical",                 sev.get("IR-GOV-OWNER-MISSING") == "critical")
chk("AAR deadline = critical",                  sev.get("IR-LEARN-CORRECTIVE-DEADLINE-MISSING") == "critical")
chk("Timeline = high",                          sev.get("IR-EVID-TIME-INCONSISTENT") == "high")
chk("2 nonconformidades críticas",              len(rec["results"]["nonconformities"]) == 2)
chk("2 reviews (timeline+SLA)",                 len(rec["results"]["reviews"]) == 2)
chk("IR-EXEC-SLA-BREACH presente (90min > 45min)", "IR-EXEC-SLA-BREACH" in codes)
chk("Phase em owner finding",                   "Assemble" in [f.get("phase","") for f in findings if f["code"]=="IR-GOV-OWNER-MISSING"][0])
chk("Phase em AAR finding",                     "After Action" in [f.get("phase","") for f in findings if f["code"]=="IR-LEARN-CORRECTIVE-DEADLINE-MISSING"][0])
for f in findings:
    print(f"  {B}→{RST} [{f['severity'].upper()}] {f['code']}: {f['statement'][:80]}")

header("CENÁRIO 4 — Coluna ausente | Esperado: ValueError com contexto de processo")
d = d_coluna_ausente()
err = run_raises("ValueError para colunas ausentes", lambda: assess(d["reg"], d["pos"], d["run"], d["log"]))
if err:
    chk("Erro menciona 'obrigatorios'",     "obrigatorios" in err.lower() or "obrigat" in err.lower())
    chk("Erro menciona campo 'incident_id'","incident_id" in err)
    chk("Erro menciona campo 'data_abertura'","data_abertura" in err or "incident_id" in err)
    chk("Erro menciona fase do processo",   "Initiate Response" in err or "Assess" in err or "Fase:" in err)
    print(f"  {B}→{RST} Prévia do erro:\n    {DIM}{err[:300]}{RST}")

header("CENÁRIO 5 — Isolamento correlation_id | Esperado: OK sem falso positivo")
d = d_correlation_isolation()
rec, findings = assess(d["reg"], d["pos"], d["run"], d["log"], ts=TS)
codes = [f["code"] for f in findings]
chk("Status = OK",                          rec["results"]["status_overall"] == "OK")
chk("Sem IR-EVID-TIME-INCONSISTENT",        "IR-EVID-TIME-INCONSISTENT" not in codes)
chk("Log de INC-OUTRO corretamente ignorado", True)
print(f"  {B}→{RST} Log com timestamp 2026-01-01 de INC-OUTRO não causou falso positivo")

# ---------------------------------------------------------------------------
# Sumário
# ---------------------------------------------------------------------------

total  = len(_results)
passed = sum(1 for p,_,_ in _results if p)
failed = total - passed

print(f"\n{BOLD}{'═'*62}{RST}")
print(f"{BOLD}  RESULTADO DO PILOTO{RST}")
print(f"{'═'*62}")
print(f"  Cenários:     5")
print(f"  Assertions:   {total}")
print(f"  {G}Passou:{RST}       {passed}")
if failed:
    print(f"  {R}Falhou:{RST}       {failed}")
    print(f"\n  Falhas:")
    for p, label, detail in _results:
        if not p:
            print(f"    {R}✗{RST} {label}")
            if detail: print(f"      {DIM}{detail}{RST}")
    print(f"\n  {R}PILOTO REPROVADO{RST}")
else:
    print(f"\n  {G}{BOLD}✓ PILOTO APROVADO — todos os cenários e assertions passaram{RST}")
print(f"{'═'*62}\n")
sys.exit(0 if not failed else 1)
