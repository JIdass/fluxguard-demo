"""
FluxGuard — Gerador de templates e dados de piloto.

Gera:
  1. Templates XLSX/CSV vazios com headers documentados (para o cliente)
  2. Pacotes de dados de piloto simulando 3 cenários reais
"""
from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

from engines.schema import REGISTRO_FIELDS, POS_FIELDS, RUNBOOK_FIELDS, LOG_FIELDS, FieldSpec


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _styled_wb(fields, descriptions: dict[str, str] | None = None) -> Workbook:
    """Create a workbook with a header row and a description row."""
    wb = Workbook()
    ws = wb.active
    ws.title = "dados"

    header_fill = PatternFill("solid", fgColor="1F2937")
    required_fill = PatternFill("solid", fgColor="7F1D1D")
    optional_fill = PatternFill("solid", fgColor="1E3A5F")
    white_font = Font(color="FFFFFF", bold=True, size=10)
    center = Alignment(horizontal="center", wrap_text=True)

    for col, spec in enumerate(fields, start=1):
        cell = ws.cell(row=1, column=col, value=spec.name)
        cell.font = white_font
        cell.alignment = center
        cell.fill = required_fill if spec.required else optional_fill
        ws.column_dimensions[get_column_letter(col)].width = max(18, len(spec.name) + 4)

    # Description row (row 2) — visual guide, not data
    desc_font = Font(color="6B7280", italic=True, size=9)
    for col, spec in enumerate(fields, start=1):
        desc = f"{'[OBRIGATÓRIO] ' if spec.required else '[opcional] '}{spec.description[:60]}"
        cell = ws.cell(row=2, column=col, value=desc)
        cell.font = desc_font
        cell.alignment = Alignment(wrap_text=True)

    ws.row_dimensions[1].height = 28
    ws.row_dimensions[2].height = 48
    ws.freeze_panes = "A3"
    return wb


def make_xlsx_bytes(fields, data_rows: list[list]) -> bytes:
    """Create XLSX with styled header + description row + data rows."""
    wb = _styled_wb(fields)
    ws = wb.active
    for row_idx, row in enumerate(data_rows, start=3):
        for col, value in enumerate(row, start=1):
            ws.cell(row=row_idx, column=col, value=value)
    bio = io.BytesIO()
    wb.save(bio)
    return bio.getvalue()


def make_template_xlsx(fields) -> bytes:
    """Empty template with header + description + one blank data row."""
    wb = _styled_wb(fields)
    bio = io.BytesIO()
    wb.save(bio)
    return bio.getvalue()


def make_csv_bytes(fieldnames: list[str], rows: list[dict]) -> bytes:
    bio = io.StringIO()
    w = csv.DictWriter(bio, fieldnames=fieldnames)
    w.writeheader()
    w.writerows(rows)
    return bio.getvalue().encode("utf-8")


# ---------------------------------------------------------------------------
# Log CSV field names (derived from schema)
# ---------------------------------------------------------------------------

LOG_FIELDNAMES = [f.name for f in LOG_FIELDS]
REGISTRO_COLS = [f.name for f in REGISTRO_FIELDS]
POS_COLS = [f.name for f in POS_FIELDS]
RUNBOOK_COLS = [f.name for f in RUNBOOK_FIELDS]


# ---------------------------------------------------------------------------
# CENÁRIO 1 — Incidente CONFORME
# Phishing detectado, IC atribuído, SLA cumprido, AAR completo
# ---------------------------------------------------------------------------

def cenario_1_conforme() -> dict[str, bytes]:
    """
    TechCorp — Phishing campaign detectada pelo SOC.
    Resposta bem executada: IC designado, timeline consistente,
    SLA cumprido (28 min dentro do limite de 60 min),
    AAR com prazo e owner definidos.
    """
    registro = make_xlsx_bytes(REGISTRO_FIELDS, [[
        "INC-2026-001",          # incident_id
        "2026-02-10 09:15",      # data_abertura
        "alto",                  # severidade
        "Ana Lima (IC)",         # responsavel
        "phishing",              # tipo_incidente
        "Contido via bloqueio de domínio malicioso e reset de credenciais afetadas",  # acoes_realizadas
        "2026-02-10 09:43",      # data_encerramento
        "sim",                   # houve_dados_afetados
    ]])

    pos = make_xlsx_bytes(POS_FIELDS, [[
        "INC-2026-001",          # incident_id
        "2026-02-12",            # data_revisao
        "alto",                  # severidade_incidente
        "Carlos Mendes",         # responsavel_revisao
        "2026-03-01",            # prazo_acao_corretiva
    ]])

    runbook = make_xlsx_bytes(RUNBOOK_FIELDS, [[
        "playbook",              # tipo_documento
        "phishing",              # nome_processo
        "email_suspeito",        # evento_disparador
        "Ana Lima",              # responsavel_primario
        "Pedro Souza",           # responsavel_backup
        60,                      # tempo_resposta_max_min
    ]])

    log = make_csv_bytes(LOG_FIELDNAMES, [
        {
            "timestamp": "2026-02-10T09:18:00Z",
            "sistema_origem": "email_gateway",
            "usuario": "joao.silva",
            "acao": "email_recebido",
            "resultado": "quarantine",
            "ativo_afetado": "mailbox:joao.silva",
            "ip_origem": "185.220.101.42",
            "correlation_id": "INC-2026-001",
        },
        {
            "timestamp": "2026-02-10T09:22:00Z",
            "sistema_origem": "auth",
            "usuario": "joao.silva",
            "acao": "login",
            "resultado": "falha",
            "ativo_afetado": "vpn.techcorp.internal",
            "ip_origem": "185.220.101.42",
            "correlation_id": "INC-2026-001",
        },
        {
            "timestamp": "2026-02-10T09:35:00Z",
            "sistema_origem": "dns",
            "usuario": "system",
            "acao": "resolucao_bloqueada",
            "resultado": "blocked",
            "ativo_afetado": "malicious-domain.ru",
            "ip_origem": "10.0.0.5",
            "correlation_id": "INC-2026-001",
        },
    ])

    return {"registro": registro, "pos": pos, "runbook": runbook, "log": log}


# ---------------------------------------------------------------------------
# CENÁRIO 2 — EM_REVISAO (SLA breach)
# Ransomware com resposta tardia — IC presente mas SLA excedido
# ---------------------------------------------------------------------------

def cenario_2_em_revisao() -> dict[str, bytes]:
    """
    TechCorp — Ransomware em servidor de arquivos.
    IC designado e timeline consistente, mas duração (95 min)
    excede SLA do runbook (60 min) → finding HIGH → EM_REVISAO.
    """
    registro = make_xlsx_bytes(REGISTRO_FIELDS, [[
        "INC-2026-002",
        "2026-02-15 14:00",
        "alto",
        "Pedro Souza (IC)",
        "ransomware",
        "Isolamento de rede do servidor afetado, análise forense iniciada",
        "2026-02-15 15:35",      # 95 min → breach de SLA 60 min
        "sim",
    ]])

    pos = make_xlsx_bytes(POS_FIELDS, [[
        "INC-2026-002",
        "2026-02-18",
        "alto",
        "Ana Lima",
        "2026-03-15",
    ]])

    runbook = make_xlsx_bytes(RUNBOOK_FIELDS, [[
        "playbook",
        "ransomware",
        "alerta_edr",
        "Pedro Souza",
        "Ana Lima",
        60,                      # SLA 60 min — será excedido
    ]])

    log = make_csv_bytes(LOG_FIELDNAMES, [
        {
            "timestamp": "2026-02-15T14:05:00Z",
            "sistema_origem": "edr",
            "usuario": "system",
            "acao": "processo_suspeito_detectado",
            "resultado": "alerta",
            "ativo_afetado": "fileserver-01",
            "ip_origem": "10.0.1.20",
            "correlation_id": "INC-2026-002",
        },
        {
            "timestamp": "2026-02-15T14:10:00Z",
            "sistema_origem": "firewall",
            "usuario": "system",
            "acao": "conexao_externa",
            "resultado": "bloqueado",
            "ativo_afetado": "fileserver-01",
            "ip_origem": "91.243.44.10",
            "correlation_id": "INC-2026-002",
        },
        {
            "timestamp": "2026-02-15T15:30:00Z",
            "sistema_origem": "edr",
            "usuario": "pedro.souza",
            "acao": "isolamento_host",
            "resultado": "sucesso",
            "ativo_afetado": "fileserver-01",
            "ip_origem": "10.0.0.1",
            "correlation_id": "INC-2026-002",
        },
    ])

    return {"registro": registro, "pos": pos, "runbook": runbook, "log": log}


# ---------------------------------------------------------------------------
# CENÁRIO 3 — NAO_ADERENTE (múltiplos achados críticos)
# Identity & Access — sem IC, sem AAR owner, timeline inconsistente
# ---------------------------------------------------------------------------

def cenario_3_nao_aderente() -> dict[str, bytes]:
    """
    TechCorp — Comprometimento de identidade (credential stuffing).
    Sem IC designado + incidente crítico sem prazo de ação corretiva
    → dois achados CRITICAL → NAO_ADERENTE.
    Log anterior à abertura → achado HIGH adicional.
    """
    registro = make_xlsx_bytes(REGISTRO_FIELDS, [[
        "INC-2026-003",
        "2026-02-20 11:30",
        "critico",
        "",                      # IC AUSENTE → IR-GOV-OWNER-MISSING
        "identity-and-access",
        "Senhas resetadas manualmente sem procedimento formal",
        "2026-02-20 13:00",
        "sim",
    ]])

    pos = make_xlsx_bytes(POS_FIELDS, [[
        "INC-2026-003",
        "2026-02-23",
        "critico",
        "",                      # sem AAR owner → IR-LEARN-CORRECTIVE-DEADLINE-MISSING
        "",                      # sem prazo
    ]])

    runbook = make_xlsx_bytes(RUNBOOK_FIELDS, [[
        "playbook",
        "identity-and-access",
        "alerta_siem",
        "Equipe SOC",
        "Backup SOC",
        45,
    ]])

    log = make_csv_bytes(LOG_FIELDNAMES, [
        {
            "timestamp": "2026-02-20T10:45:00Z",  # ANTES de 11:30 → IR-EVID-TIME-INCONSISTENT
            "sistema_origem": "auth",
            "usuario": "admin",
            "acao": "login",
            "resultado": "sucesso",
            "ativo_afetado": "idp.techcorp.internal",
            "ip_origem": "203.0.113.55",
            "correlation_id": "INC-2026-003",
        },
        {
            "timestamp": "2026-02-20T11:00:00Z",
            "sistema_origem": "auth",
            "usuario": "admin",
            "acao": "escalacao_privilegio",
            "resultado": "sucesso",
            "ativo_afetado": "ad.techcorp.internal",
            "ip_origem": "203.0.113.55",
            "correlation_id": "INC-2026-003",
        },
    ])

    return {"registro": registro, "pos": pos, "runbook": runbook, "log": log}


# ---------------------------------------------------------------------------
# Gerar todos os arquivos
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    out = Path("pilot_data")
    out.mkdir(exist_ok=True)

    # Templates vazios para o cliente
    tmpl = out / "templates"
    tmpl.mkdir(exist_ok=True)

    (tmpl / "registro_incidentes_TEMPLATE.xlsx").write_bytes(make_template_xlsx(REGISTRO_FIELDS))
    (tmpl / "pos_incidente_TEMPLATE.xlsx").write_bytes(make_template_xlsx(POS_FIELDS))
    (tmpl / "politica_runbook_TEMPLATE.xlsx").write_bytes(make_template_xlsx(RUNBOOK_FIELDS))

    log_template_bio = io.StringIO()
    csv.DictWriter(log_template_bio, fieldnames=LOG_FIELDNAMES).writeheader()
    (tmpl / "log_TEMPLATE.csv").write_text(log_template_bio.getvalue(), encoding="utf-8")

    print("✓ Templates gerados em pilot_data/templates/")

    # Cenários de piloto
    for name, fn in [
        ("cenario_1_conforme", cenario_1_conforme),
        ("cenario_2_em_revisao", cenario_2_em_revisao),
        ("cenario_3_nao_aderente", cenario_3_nao_aderente),
    ]:
        d = out / name
        d.mkdir(exist_ok=True)
        data = fn()
        (d / "registro_incidentes.xlsx").write_bytes(data["registro"])
        (d / "pos_incidente.xlsx").write_bytes(data["pos"])
        (d / "politica_runbook.xlsx").write_bytes(data["runbook"])
        (d / "log.csv").write_bytes(data["log"])
        print(f"✓ {name} gerado")

    print("\nPilot data pronto.")
