"""
FluxGuard — Field schema derived from Counteractive IR Plan Template.

Each field maps to a specific phase, role, or artifact in the Counteractive
incident response plan. This mapping drives:
  1. Column validation with process-contextual error messages
  2. Report generation with phase references
  3. Template documentation for clients
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class FieldSpec:
    name: str           # column name in the xlsx/csv
    required: bool
    process_phase: str  # Counteractive phase reference
    process_role: str   # who fills this field
    description: str    # human description for error messages


# ---------------------------------------------------------------------------
# registro_incidentes.xlsx
# Filled by: Scribe (role-3-scribe.md) during "Initiate Response" + "Investigate"
# ---------------------------------------------------------------------------

REGISTRO_FIELDS: List[FieldSpec] = [
    FieldSpec(
        name="incident_id",
        required=True,
        process_phase="Initiate Response → Name the Incident",
        process_role="Incident Commander",
        description="Codename do incidente criado pelo Incident Commander na abertura da call.",
    ),
    FieldSpec(
        name="data_abertura",
        required=True,
        process_phase="Initiate Response → Conduct Initial Response Call",
        process_role="Scribe",
        description="Timestamp de abertura registrado pelo Scribe no início da call de resposta.",
    ),
    FieldSpec(
        name="severidade",
        required=True,
        process_phase="Assess → Assess Functional Impact",
        process_role="Incident Commander",
        description=(
            "Severidade determinada na fase Assess (Functional + Information Impact). "
            "Valores esperados: baixo, medio, alto/alta/critical."
        ),
    ),
    FieldSpec(
        name="responsavel",
        required=True,
        process_phase="Initiate Response → Assemble the Response Team",
        process_role="Incident Commander",
        description=(
            "Incident Commander designado na abertura da call. "
            "Obrigatório: sem IC atribuído, a resposta não é auditável."
        ),
    ),
    FieldSpec(
        name="tipo_incidente",
        required=False,
        process_phase="Investigate → Update Investigative Plan",
        process_role="Incident Commander / SME",
        description="Vetor ou categoria do incidente (ex: phishing, ransomware, identity-and-access).",
    ),
    FieldSpec(
        name="acoes_realizadas",
        required=False,
        process_phase="Investigate / Remediate",
        process_role="Scribe",
        description="Resumo das ações tomadas, registrado pelo Scribe durante a resposta.",
    ),
    FieldSpec(
        name="data_encerramento",
        required=False,
        process_phase="Recover → Closure",
        process_role="Incident Commander",
        description="Timestamp de encerramento declarado pelo IC ao fechar a call.",
    ),
    FieldSpec(
        name="houve_dados_afetados",
        required=False,
        process_phase="Assess → Assess Information Impact",
        process_role="Incident Commander / SME",
        description="Indica se dados sensíveis foram acessados, alterados ou exfiltrados.",
    ),
]

# ---------------------------------------------------------------------------
# pos_incidente.xlsx
# Filled by: AAR Owner + Incident Commander during After Action Review (after.md)
# ---------------------------------------------------------------------------

POS_FIELDS: List[FieldSpec] = [
    FieldSpec(
        name="incident_id",
        required=True,
        process_phase="After Action Review",
        process_role="AAR Owner",
        description="Referência ao incident_id do registro original.",
    ),
    FieldSpec(
        name="data_revisao",
        required=False,
        process_phase="After Action Review → Conduct AAR Meeting",
        process_role="AAR Owner",
        description=(
            "Data da reunião de AAR. Deve ocorrer dentro do prazo AAR_SLA "
            "definido no runbook."
        ),
    ),
    FieldSpec(
        name="severidade_incidente",
        required=False,
        process_phase="After Action Review",
        process_role="AAR Owner",
        description="Severidade confirmada pós-análise (pode diferir da inicial).",
    ),
    FieldSpec(
        name="responsavel_revisao",
        required=True,
        process_phase="After Action Review",
        process_role="Incident Commander",
        description=(
            "AAR Owner designado pelo Incident Commander. "
            "Obrigatório para incidentes críticos: sem owner, a ação corretiva não é rastreável."
        ),
    ),
    FieldSpec(
        name="prazo_acao_corretiva",
        required=True,
        process_phase="After Action Review → How can we improve?",
        process_role="AAR Owner",
        description=(
            "Prazo da ação corretiva com assignee e due date. "
            "Exigido pelo after.md: 'Capture action items with assignees and due dates'."
        ),
    ),
]

# ---------------------------------------------------------------------------
# politica_runbook.xlsx
# Filled by: Security team based on playbooks/ + info.yml
# ---------------------------------------------------------------------------

RUNBOOK_FIELDS: List[FieldSpec] = [
    FieldSpec(
        name="tipo_documento",
        required=False,
        process_phase="Playbooks",
        process_role="Security Team",
        description="Tipo do documento (playbook, policy, procedure).",
    ),
    FieldSpec(
        name="nome_processo",
        required=False,
        process_phase="Playbooks",
        process_role="Security Team",
        description="Nome do processo ou playbook (ex: phishing, ransomware, identity-and-access).",
    ),
    FieldSpec(
        name="evento_disparador",
        required=False,
        process_phase="Assess → Initiate Response",
        process_role="Incident Commander",
        description="Evento ou alerta que dispara este playbook.",
    ),
    FieldSpec(
        name="responsavel_primario",
        required=False,
        process_phase="Roles → Incident Commander",
        process_role="Incident Commander roster",
        description="IC primário conforme Commander roster (info.yml: INCIDENT_COMMANDER_ROSTER).",
    ),
    FieldSpec(
        name="responsavel_backup",
        required=False,
        process_phase="Roles → Deputy Incident Commander",
        process_role="Deputy",
        description="Deputy designado como backup do IC.",
    ),
    FieldSpec(
        name="tempo_resposta_max_min",
        required=False,
        process_phase="Initiate Response → Establish Battle Rhythm",
        process_role="Incident Commander",
        description=(
            "SLA máximo de resposta em minutos. "
            "Corresponde a INCIDENT_COMMANDER_RESPONSE_SLA do info.yml."
        ),
    ),
]

# ---------------------------------------------------------------------------
# log.csv
# Generated by: systems/SIEM during "Collect Evidence" (during.md)
# ---------------------------------------------------------------------------

LOG_FIELDS: List[FieldSpec] = [
    FieldSpec(
        name="timestamp",
        required=True,
        process_phase="Investigate → Collect Evidence",
        process_role="System / SIEM",
        description="Timestamp UTC do evento (formato ISO 8601 com Z).",
    ),
    FieldSpec(
        name="correlation_id",
        required=True,
        process_phase="Investigate → Create Incident File",
        process_role="Scribe / System",
        description=(
            "ID de correlação que vincula o log ao incidente. "
            "Deve coincidir com o incident_id do registro."
        ),
    ),
    FieldSpec(
        name="sistema_origem",
        required=False,
        process_phase="Investigate → Identify Systems of Interest",
        process_role="System / SME",
        description="Sistema que gerou o evento (ex: auth, firewall, EDR).",
    ),
    FieldSpec(
        name="usuario",
        required=False,
        process_phase="Investigate → Collect Evidence → Compromised accounts",
        process_role="System",
        description="Usuário associado ao evento.",
    ),
    FieldSpec(
        name="acao",
        required=False,
        process_phase="Investigate → Analyze Evidence",
        process_role="System",
        description="Ação executada (ex: login, file_access, lateral_move).",
    ),
    FieldSpec(
        name="resultado",
        required=False,
        process_phase="Investigate → Analyze Evidence",
        process_role="System",
        description="Resultado da ação (ex: sucesso, falha, bloqueado).",
    ),
    FieldSpec(
        name="ativo_afetado",
        required=False,
        process_phase="Investigate → Identify Systems of Interest",
        process_role="System / SME",
        description="Ativo ou recurso afetado pelo evento.",
    ),
    FieldSpec(
        name="ip_origem",
        required=False,
        process_phase="Investigate → Create and Deploy IOCs",
        process_role="System",
        description="IP de origem do evento (IOC de rede).",
    ),
]

# ---------------------------------------------------------------------------
# Lookup by file role
# ---------------------------------------------------------------------------

SCHEMA: Dict[str, List[FieldSpec]] = {
    "registro_incidentes": REGISTRO_FIELDS,
    "pos_incidente": POS_FIELDS,
    "politica_runbook": RUNBOOK_FIELDS,
    "log": LOG_FIELDS,
}


def validate_columns(
    row: Dict[str, object],
    file_role: str,
) -> List[str]:
    """
    Validate that all required fields are present and non-empty.
    Returns a list of human-readable error strings with process context.
    """
    specs = SCHEMA.get(file_role, [])
    errors: List[str] = []
    for spec in specs:
        if not spec.required:
            continue
        value = row.get(spec.name)
        if value is None:
            errors.append(
                f"Coluna obrigatória ausente: '{spec.name}'. "
                f"Fase: {spec.process_phase}. "
                f"Responsável: {spec.process_role}. "
                f"Contexto: {spec.description}"
            )
        elif str(value).strip() == "":
            errors.append(
                f"Campo obrigatório vazio: '{spec.name}'. "
                f"Fase: {spec.process_phase}. "
                f"Responsável: {spec.process_role}. "
                f"Contexto: {spec.description}"
            )
    return errors
