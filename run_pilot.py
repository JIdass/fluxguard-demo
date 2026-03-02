"""
FluxGuard — Simulação de piloto completo.

Executa os 3 cenários como um cliente piloto faria:
  1. Cenário conforme (phishing bem tratado)
  2. Cenário em revisão (ransomware com SLA excedido)
  3. Cenário não aderente (credential stuffing sem IC e sem AAR)

Valida cada resultado e imprime relatório de piloto.
"""
from __future__ import annotations

import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engines.ir_engine import assess_ir_bundle
from generate_pilot_data import cenario_1_conforme, cenario_2_em_revisao, cenario_3_nao_aderente


# ---------------------------------------------------------------------------
# ANSI colors
# ---------------------------------------------------------------------------
G = "\033[92m"
Y = "\033[93m"
R = "\033[91m"
B = "\033[94m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

def ok(msg):    print(f"  {G}✓{RESET} {msg}")
def warn(msg):  print(f"  {Y}⚠{RESET} {msg}")
def fail(msg):  print(f"  {R}✗{RESET} {msg}")
def info(msg):  print(f"  {B}→{RESET} {msg}")
def header(msg):print(f"\n{BOLD}{msg}{RESET}")
def sep():      print(f"  {DIM}{'─' * 60}{RESET}")


# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------

class PilotFailure(Exception):
    pass

_assertions: List[Tuple[bool, str, str]] = []  # (passed, label, detail)

def assert_eq(label: str, expected, actual):
    passed = expected == actual
    _assertions.append((passed, label, f"expected={expected!r} actual={actual!r}"))
    if passed:
        ok(f"{label}: {actual!r}")
    else:
        fail(f"{label}: expected {expected!r}, got {actual!r}")

def assert_in(label: str, item, collection):
    passed = item in collection
    _assertions.append((passed, label, f"{item!r} in {collection!r}"))
    if passed:
        ok(f"{label}: '{item}' presente")
    else:
        fail(f"{label}: '{item}' AUSENTE em {collection}")

def assert_not_in(label: str, item, collection):
    passed = item not in collection
    _assertions.append((passed, label, f"{item!r} not in {collection!r}"))
    if passed:
        ok(f"{label}: '{item}' corretamente ausente")
    else:
        fail(f"{label}: '{item}' presente quando não deveria estar")

def assert_raises(label: str, fn):
    try:
        fn()
        _assertions.append((False, label, "nenhuma exceção levantada"))
        fail(f"{label}: esperava ValueError, nenhuma exceção levantada")
    except ValueError as e:
        _assertions.append((True, label, str(e)[:80]))
        ok(f"{label}: ValueError corretamente levantado")
        return str(e)
    except Exception as e:
        _assertions.append((False, label, f"exceção errada: {type(e).__name__}: {e}"))
        fail(f"{label}: exceção inesperada {type(e).__name__}: {e}")


# ---------------------------------------------------------------------------
# Cenário 1 — Phishing conforme
# ---------------------------------------------------------------------------

def run_cenario_1():
    header("CENÁRIO 1 — Phishing | Esperado: OK (aderente)")
    sep()
    data = cenario_1_conforme()
    ts = datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc)

    record, findings = assess_ir_bundle(
        data["registro"], data["pos"], data["runbook"], data["log"],
        run_timestamp=ts,
    )

    info(f"Incidente: {record.incident.incident_id}")
    info(f"Duração: {record.incident.duration_min:.0f} min (SLA: {record.incident.sla_min:.0f} min)")
    info(f"Achados: {len(findings)}")

    assert_eq("Status geral", "OK", record.results.status_overall.value)
    assert_eq("Número de achados", 0, len(findings))
    assert_eq("Nonconformidades", [], record.results.nonconformities)
    assert_eq("Reviews abertas", [], record.results.reviews)
    assert_eq("Falsificabilidade", [], record.falsifiability)
    assert_eq("Duração < SLA", True, record.incident.duration_min < record.incident.sla_min)
    assert_eq("Timestamps UTC-aware", True, record.incident.opened_at_utc.tzinfo == timezone.utc)


# ---------------------------------------------------------------------------
# Cenário 2 — Ransomware com SLA breach
# ---------------------------------------------------------------------------

def run_cenario_2():
    header("CENÁRIO 2 — Ransomware | Esperado: EM_REVISAO (SLA excedido)")
    sep()
    data = cenario_2_em_revisao()
    ts = datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc)

    record, findings = assess_ir_bundle(
        data["registro"], data["pos"], data["runbook"], data["log"],
        run_timestamp=ts,
    )

    info(f"Incidente: {record.incident.incident_id}")
    info(f"Duração: {record.incident.duration_min:.0f} min (SLA: {record.incident.sla_min:.0f} min)")
    info(f"Achados: {len(findings)} — {[f.code for f in findings]}")

    assert_eq("Status geral", "EM_REVISAO", record.results.status_overall.value)
    assert_eq("Número de achados", 1, len(findings))
    assert_in("Finding SLA breach", "IR-EXEC-SLA-BREACH", [f.code for f in findings])
    assert_not_in("Sem owner missing", "IR-GOV-OWNER-MISSING", [f.code for f in findings])
    assert_eq("Duração > SLA", True, record.incident.duration_min > record.incident.sla_min)

    # SLA breach deve ir para review queue (severity=high), não nonconformities
    assert_eq("Nonconformidades (críticos)", [], record.results.nonconformities)
    assert_in("SLA breach em reviews", "IR-EXEC-SLA-BREACH", record.results.reviews)

    sla_finding = findings[0]
    info(f"Statement: {sla_finding.statement}")
    assert_eq("Severidade do SLA breach", "high", sla_finding.severity.value)

    # Verificar que statement contém os valores reais
    assert_eq("Statement com duração real", True, "95" in sla_finding.statement or "95.0" in sla_finding.statement)
    assert_eq("Statement com SLA real", True, "60" in sla_finding.statement)


# ---------------------------------------------------------------------------
# Cenário 3 — Credential stuffing não aderente
# ---------------------------------------------------------------------------

def run_cenario_3():
    header("CENÁRIO 3 — Identity & Access | Esperado: NAO_ADERENTE (múltiplos críticos)")
    sep()
    data = cenario_3_nao_aderente()
    ts = datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc)

    record, findings = assess_ir_bundle(
        data["registro"], data["pos"], data["runbook"], data["log"],
        run_timestamp=ts,
    )

    codes = [f.code for f in findings]
    severities = {f.code: f.severity.value for f in findings}

    info(f"Incidente: {record.incident.incident_id}")
    info(f"Achados: {len(findings)} — {codes}")

    assert_eq("Status geral", "NAO_ADERENTE", record.results.status_overall.value)
    assert_eq("Número de achados", 3, len(findings))

    # Críticos
    assert_in("IC ausente detectado", "IR-GOV-OWNER-MISSING", codes)
    assert_in("AAR deadline ausente detectado", "IR-LEARN-CORRECTIVE-DEADLINE-MISSING", codes)
    assert_eq("Severity IC missing = critical", "critical", severities.get("IR-GOV-OWNER-MISSING"))
    assert_eq("Severity AAR missing = critical", "critical", severities.get("IR-LEARN-CORRECTIVE-DEADLINE-MISSING"))

    # Timeline inconsistente (HIGH)
    assert_in("Timeline inconsistente detectada", "IR-EVID-TIME-INCONSISTENT", codes)
    assert_eq("Severity timeline = high", "high", severities.get("IR-EVID-TIME-INCONSISTENT"))

    # Nonconformidades vs reviews
    assert_in("IC em nonconformidades", "IR-GOV-OWNER-MISSING", record.results.nonconformities)
    assert_in("AAR em nonconformidades", "IR-LEARN-CORRECTIVE-DEADLINE-MISSING", record.results.nonconformities)
    assert_in("Timeline em reviews", "IR-EVID-TIME-INCONSISTENT", record.results.reviews)

    # Falsificabilidade deve estar presente para todos os achados
    falsif_codes = [e.code for e in record.falsifiability]
    for code in codes:
        assert_in(f"Falsificabilidade para {code}", code, falsif_codes)


# ---------------------------------------------------------------------------
# Cenário 4 — Validação de coluna ausente
# ---------------------------------------------------------------------------

def run_cenario_4_coluna_ausente():
    header("CENÁRIO 4 — Coluna obrigatória ausente | Esperado: ValueError com contexto de processo")
    sep()

    # Pacote com incident_id ausente no registro
    import io as _io
    from openpyxl import Workbook

    def make_bad_registro():
        wb = Workbook()
        ws = wb.active
        # Sem incident_id e sem responsavel — mas com outros campos
        ws.append(["data_abertura", "severidade"])
        ws.append(["2026-02-10 09:15", "alto"])
        bio = _io.BytesIO()
        wb.save(bio)
        return bio.getvalue()

    def make_minimal_csv():
        return b"timestamp,correlation_id\n2026-02-10T09:18:00Z,INC-X\n"

    data = cenario_1_conforme()

    err = assert_raises(
        "ValueError para colunas ausentes",
        lambda: assess_ir_bundle(
            make_bad_registro(),
            data["pos"],
            data["runbook"],
            make_minimal_csv(),
        )
    )

    if err:
        info(f"Mensagem de erro (primeiros 200 chars):\n    {err[:200]}")
        assert_eq("Erro contém referência de fase", True,
                  "Initiate Response" in err or "Assess" in err or "obrigatório" in err.lower())
        assert_eq("Erro identifica campo faltante", True,
                  "incident_id" in err or "responsavel" in err)


# ---------------------------------------------------------------------------
# Cenário 5 — correlation_id isola logs de outros incidentes
# ---------------------------------------------------------------------------

def run_cenario_5_correlation_isolation():
    header("CENÁRIO 5 — Isolamento por correlation_id | Esperado: sem falso positivo de timeline")
    sep()

    # Log de OUTRO incidente com timestamp anterior — não deve disparar finding
    import io as _io
    import csv as _csv
    from openpyxl import Workbook
    from generate_pilot_data import make_xlsx_bytes, make_csv_bytes
    from engines.schema import REGISTRO_FIELDS, POS_FIELDS, RUNBOOK_FIELDS, LOG_FIELDS

    data = cenario_1_conforme()  # conforme com INC-2026-001

    log_com_outro_incidente = make_csv_bytes(
        [f.name for f in LOG_FIELDS],
        [
            # Log de OUTRO incidente — timestamp muito anterior
            {
                "timestamp": "2026-01-01T00:00:00Z",  # 40 dias antes
                "sistema_origem": "auth",
                "usuario": "outro.usuario",
                "acao": "login",
                "resultado": "falha",
                "ativo_afetado": "srv-legado",
                "ip_origem": "1.2.3.4",
                "correlation_id": "INC-2026-OUTRO",  # ID diferente!
            },
            # Log correto do incidente atual
            {
                "timestamp": "2026-02-10T09:18:00Z",
                "sistema_origem": "email_gateway",
                "usuario": "joao.silva",
                "acao": "email_recebido",
                "resultado": "quarantine",
                "ativo_afetado": "mailbox",
                "ip_origem": "185.220.101.42",
                "correlation_id": "INC-2026-001",
            },
        ]
    )

    record, findings = assess_ir_bundle(
        data["registro"], data["pos"], data["runbook"], log_com_outro_incidente,
        run_timestamp=datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc),
    )

    codes = [f.code for f in findings]
    assert_not_in("Sem falso positivo de timeline", "IR-EVID-TIME-INCONSISTENT", codes)
    assert_eq("Status ainda OK", "OK", record.results.status_overall.value)
    info("Log de outro incidente (INC-2026-OUTRO) corretamente ignorado na correlação")


# ---------------------------------------------------------------------------
# Runner principal
# ---------------------------------------------------------------------------

def run_all():
    print(f"\n{BOLD}{'═' * 64}{RESET}")
    print(f"{BOLD}  FluxGuard — Simulação de Piloto{RESET}")
    print(f"{BOLD}{'═' * 64}{RESET}")

    scenarios = [
        run_cenario_1,
        run_cenario_2,
        run_cenario_3,
        run_cenario_4_coluna_ausente,
        run_cenario_5_correlation_isolation,
    ]

    for fn in scenarios:
        try:
            fn()
        except Exception as e:
            fail(f"EXCEÇÃO NÃO ESPERADA em {fn.__name__}: {e}")
            traceback.print_exc()

    # Sumário
    total = len(_assertions)
    passed = sum(1 for p, _, _ in _assertions if p)
    failed = total - passed

    print(f"\n{BOLD}{'═' * 64}{RESET}")
    print(f"{BOLD}  RESULTADO DO PILOTO{RESET}")
    print(f"{'═' * 64}")
    print(f"  Assertions:  {total}")
    print(f"  {G}Passou:{RESET}      {passed}")
    if failed:
        print(f"  {R}Falhou:{RESET}      {failed}")
        print(f"\n  {R}Falhas:{RESET}")
        for passed_, label, detail in _assertions:
            if not passed_:
                print(f"    {R}✗{RESET} {label}")
                print(f"      {DIM}{detail}{RESET}")
    else:
        print(f"\n  {G}{BOLD}✓ PILOTO APROVADO — todos os cenários passaram{RESET}")

    print(f"{'═' * 64}\n")
    return failed == 0


if __name__ == "__main__":
    success = run_all()
    sys.exit(0 if success else 1)
