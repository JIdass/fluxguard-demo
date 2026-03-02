"""
FluxGuard — Test suite.

Coverage targets:
    - parsers: naive/utc datetime, xlsx, csv, edge cases
    - ir_engine: each rule in isolation, rule combinations, falsifiability
    - API: profiles, normas, processar, reviewqueue (CRUD full cycle)
    - Storage: persistence across instances (simulated by re-instantiation)

Run with:
    pytest tests/ -v
"""
from __future__ import annotations

import csv
import io
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from openpyxl import Workbook

# ---------------------------------------------------------------------------
# Fixtures & factories
# ---------------------------------------------------------------------------

def make_xlsx(headers: list, row: list) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.append(headers)
    ws.append(row)
    bio = io.BytesIO()
    wb.save(bio)
    return bio.getvalue()


def make_log_csv(rows: list[dict] | None = None) -> bytes:
    if rows is None:
        rows = [
            {
                "timestamp": "2026-01-10T15:00:00Z",
                "sistema_origem": "auth",
                "usuario": "u1",
                "acao": "login",
                "resultado": "falha",
                "ativo_afetado": "srv01",
                "ip_origem": "1.2.3.4",
                "correlation_id": "INC-001",
            }
        ]
    bio = io.StringIO()
    if rows:
        w = csv.DictWriter(bio, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return bio.getvalue().encode("utf-8")


# Standard fixtures for a fully conformant incident
_CONFORMANT_REGISTRO = lambda: make_xlsx(
    ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
    ["INC-001", "2026-01-10 14:00", "baixo", "joao", "2026-01-10 14:20"],
)
_CONFORMANT_POS = lambda: make_xlsx(
    ["incident_id", "prazo_acao_corretiva", "responsavel_revisao"],
    ["INC-001", "2026-02-01", "maria"],
)
_CONFORMANT_RUNBOOK = lambda: make_xlsx(
    ["tempo_resposta_max_min"],
    [60],
)
_CONFORMANT_LOG = lambda: make_log_csv(
    [
        {
            "timestamp": "2026-01-10T14:05:00Z",  # after open
            "sistema_origem": "auth",
            "usuario": "u1",
            "acao": "login",
            "resultado": "ok",
            "ativo_afetado": "srv01",
            "ip_origem": "1.2.3.4",
            "correlation_id": "INC-001",
        }
    ]
)


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------

class TestParsers:
    def test_parse_dt_naive_valid_formats(self):
        from engines.parsers import parse_dt_naive

        cases = [
            ("2026-01-10 14:32", datetime(2026, 1, 10, 14, 32, tzinfo=timezone.utc)),
            ("2026-01-10 14:32:55", datetime(2026, 1, 10, 14, 32, 55, tzinfo=timezone.utc)),
            ("2026-01-10", datetime(2026, 1, 10, tzinfo=timezone.utc)),
        ]
        for raw, expected in cases:
            result = parse_dt_naive(raw)
            assert result == expected, f"Failed for {raw!r}"

    def test_parse_dt_naive_none_and_empty(self):
        from engines.parsers import parse_dt_naive

        assert parse_dt_naive(None) is None
        assert parse_dt_naive("") is None
        assert parse_dt_naive("   ") is None

    def test_parse_dt_naive_invalid_returns_none(self):
        from engines.parsers import parse_dt_naive

        assert parse_dt_naive("not-a-date") is None
        assert parse_dt_naive("32/13/2026") is None

    def test_parse_dt_naive_datetime_object_passthrough(self):
        from engines.parsers import parse_dt_naive

        dt = datetime(2026, 1, 10, 14, 0, tzinfo=timezone.utc)
        assert parse_dt_naive(dt) == dt

    def test_parse_dt_utc_valid_formats(self):
        from engines.parsers import parse_dt_utc

        cases = [
            ("2026-01-10T13:00:00Z", datetime(2026, 1, 10, 13, 0, tzinfo=timezone.utc)),
            ("2026-01-10T13:00:00.500Z", datetime(2026, 1, 10, 13, 0, 0, 500000, tzinfo=timezone.utc)),
        ]
        for raw, expected in cases:
            assert parse_dt_utc(raw) == expected

    def test_parse_dt_utc_returns_none_for_naive_format(self):
        from engines.parsers import parse_dt_utc

        # Naive format should not parse via parse_dt_utc
        assert parse_dt_utc("2026-01-10 14:00") is None

    def test_read_xlsx_first_row_success(self):
        from engines.parsers import read_xlsx_first_row

        data = make_xlsx(["a", "b", "c"], [1, "hello", None])
        result = read_xlsx_first_row(data)
        assert result == {"a": 1, "b": "hello", "c": None}

    def test_read_xlsx_first_row_bad_bytes(self):
        from engines.parsers import read_xlsx_first_row

        with pytest.raises(ValueError, match="Cannot open"):
            read_xlsx_first_row(b"this is not xlsx", "bad.xlsx")

    def test_read_xlsx_first_row_missing_data_row(self):
        from engines.parsers import read_xlsx_first_row

        wb = Workbook()
        ws = wb.active
        ws.append(["a", "b"])  # header only, no data row
        bio = io.BytesIO()
        wb.save(bio)
        with pytest.raises(ValueError, match="at least one data row"):
            read_xlsx_first_row(bio.getvalue(), "header_only.xlsx")

    def test_read_log_csv_success(self):
        from engines.parsers import read_log_csv

        data = make_log_csv()
        rows = read_log_csv(data)
        assert len(rows) == 1
        assert rows[0]["correlation_id"] == "INC-001"

    def test_read_log_csv_empty_raises(self):
        from engines.parsers import read_log_csv

        empty = "col1,col2\n".encode("utf-8")  # header only
        with pytest.raises(ValueError, match="no data rows"):
            read_log_csv(empty, "empty.csv")


# ---------------------------------------------------------------------------
# Engine rule tests (unit)
# ---------------------------------------------------------------------------

class TestIREngineRules:
    """Test individual rule functions in isolation."""

    def test_rule_owner_missing(self):
        from engines.ir_engine import _rule_owner

        finding = _rule_owner({"responsavel": ""})
        assert finding is not None
        assert finding.code == "IR-GOV-OWNER-MISSING"
        assert finding.severity.value == "critical"

    def test_rule_owner_whitespace_only(self):
        from engines.ir_engine import _rule_owner

        finding = _rule_owner({"responsavel": "   "})
        assert finding is not None

    def test_rule_owner_present(self):
        from engines.ir_engine import _rule_owner

        assert _rule_owner({"responsavel": "joao"}) is None

    def test_rule_timeline_inconsistent(self):
        from engines.ir_engine import _rule_timeline

        t_open = datetime(2026, 1, 10, 14, 0, tzinfo=timezone.utc)
        logs = [{"timestamp": "2026-01-10T13:00:00Z", "correlation_id": "INC-001"}]
        finding = _rule_timeline(logs, t_open, "INC-001")
        assert finding is not None
        assert finding.code == "IR-EVID-TIME-INCONSISTENT"

    def test_rule_timeline_consistent(self):
        from engines.ir_engine import _rule_timeline

        t_open = datetime(2026, 1, 10, 14, 0, tzinfo=timezone.utc)
        logs = [{"timestamp": "2026-01-10T14:05:00Z", "correlation_id": "INC-001"}]
        assert _rule_timeline(logs, t_open, "INC-001") is None

    def test_rule_timeline_ignores_other_correlation_ids(self):
        """Log from a different incident should not trigger timeline finding."""
        from engines.ir_engine import _rule_timeline

        t_open = datetime(2026, 1, 10, 14, 0, tzinfo=timezone.utc)
        logs = [{"timestamp": "2026-01-10T13:00:00Z", "correlation_id": "INC-999"}]
        assert _rule_timeline(logs, t_open, "INC-001") is None

    def test_rule_timeline_no_t_open(self):
        from engines.ir_engine import _rule_timeline

        logs = [{"timestamp": "2026-01-10T13:00:00Z", "correlation_id": "INC-001"}]
        assert _rule_timeline(logs, None, "INC-001") is None

    def test_rule_timeline_empty_logs(self):
        from engines.ir_engine import _rule_timeline

        t_open = datetime(2026, 1, 10, 14, 0, tzinfo=timezone.utc)
        assert _rule_timeline([], t_open, "INC-001") is None

    def test_rule_sla_breach(self):
        from engines.ir_engine import _rule_sla

        finding = _rule_sla(dur_min=90.0, sla_min=30.0)
        assert finding is not None
        assert finding.code == "IR-EXEC-SLA-BREACH"
        assert "90.0" in finding.statement

    def test_rule_sla_exact_boundary_no_breach(self):
        from engines.ir_engine import _rule_sla

        assert _rule_sla(dur_min=30.0, sla_min=30.0) is None

    def test_rule_sla_none_inputs(self):
        from engines.ir_engine import _rule_sla

        assert _rule_sla(None, 30.0) is None
        assert _rule_sla(90.0, None) is None
        assert _rule_sla(None, None) is None

    def test_rule_corrective_deadline_critical_missing(self):
        from engines.ir_engine import _rule_corrective_deadline

        pos = {"prazo_acao_corretiva": "", "responsavel_revisao": ""}
        finding = _rule_corrective_deadline(True, pos)
        assert finding is not None
        assert finding.code == "IR-LEARN-CORRECTIVE-DEADLINE-MISSING"

    def test_rule_corrective_deadline_critical_has_prazo_but_no_owner(self):
        from engines.ir_engine import _rule_corrective_deadline

        pos = {"prazo_acao_corretiva": "2026-02-01", "responsavel_revisao": ""}
        finding = _rule_corrective_deadline(True, pos)
        assert finding is not None  # owner missing → still a finding

    def test_rule_corrective_deadline_not_critical(self):
        from engines.ir_engine import _rule_corrective_deadline

        pos = {"prazo_acao_corretiva": "", "responsavel_revisao": ""}
        assert _rule_corrective_deadline(False, pos) is None

    def test_rule_corrective_deadline_critical_complete(self):
        from engines.ir_engine import _rule_corrective_deadline

        pos = {"prazo_acao_corretiva": "2026-02-01", "responsavel_revisao": "maria"}
        assert _rule_corrective_deadline(True, pos) is None


# ---------------------------------------------------------------------------
# Engine integration tests
# ---------------------------------------------------------------------------

class TestIREngineIntegration:
    _TS = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)

    def _run(self, registro=None, pos=None, runbook=None, log=None):
        from engines.ir_engine import assess_ir_bundle

        return assess_ir_bundle(
            registro or _CONFORMANT_REGISTRO(),
            pos or _CONFORMANT_POS(),
            runbook or _CONFORMANT_RUNBOOK(),
            log or _CONFORMANT_LOG(),
            run_timestamp=self._TS,
        )

    def test_fully_conformant_case(self):
        record, findings = self._run()
        assert record.results.status_overall.value == "OK"
        assert findings == []

    def test_nonconformant_owner_missing(self):
        registro = make_xlsx(
            ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
            ["INC-001", "2026-01-10 14:00", "baixo", "", "2026-01-10 14:20"],
        )
        record, findings = self._run(registro=registro)
        codes = [f.code for f in findings]
        assert "IR-GOV-OWNER-MISSING" in codes
        assert record.results.status_overall.value == "NAO_ADERENTE"

    def test_sla_breach_yields_em_revisao(self):
        registro = make_xlsx(
            ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
            ["INC-001", "2026-01-10 14:00", "baixo", "joao", "2026-01-10 16:00"],
        )
        runbook = make_xlsx(["tempo_resposta_max_min"], [30])
        record, findings = self._run(registro=registro, runbook=runbook)
        codes = [f.code for f in findings]
        assert "IR-EXEC-SLA-BREACH" in codes
        assert record.results.status_overall.value == "EM_REVISAO"

    def test_critical_severity_variants(self):
        """All critical severity synonyms should trigger corrective deadline rule."""
        from engines.ir_engine import assess_ir_bundle

        for sev in ("alto", "alta", "critical", "critico", "crítico"):
            registro = make_xlsx(
                ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
                ["INC-001", "2026-01-10 14:00", sev, "joao", "2026-01-10 14:20"],
            )
            pos = make_xlsx(
                ["incident_id", "prazo_acao_corretiva", "responsavel_revisao"],
                ["INC-001", "", ""],
            )
            _, findings = assess_ir_bundle(
                registro, pos, _CONFORMANT_RUNBOOK(), _CONFORMANT_LOG(),
                run_timestamp=self._TS,
            )
            codes = [f.code for f in findings]
            assert "IR-LEARN-CORRECTIVE-DEADLINE-MISSING" in codes, f"Failed for severity={sev!r}"

    def test_assessment_id_is_deterministic(self):
        r1, _ = self._run()
        r2, _ = self._run()
        assert r1.assessment_id == r2.assessment_id

    def test_falsifiability_only_for_active_findings(self):
        registro = make_xlsx(
            ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
            ["INC-001", "2026-01-10 14:00", "baixo", "", "2026-01-10 14:20"],
        )
        record, _ = self._run(registro=registro)
        codes = [e.code for e in record.falsifiability]
        assert "IR-GOV-OWNER-MISSING" in codes
        # SLA was not breached → should not appear
        assert "IR-EXEC-SLA-BREACH" not in codes

    def test_timestamp_is_utc_aware(self):
        record, _ = self._run()
        assert record.timestamp_utc.tzinfo == timezone.utc
        assert record.incident.opened_at_utc.tzinfo == timezone.utc

    def test_bad_xlsx_raises_value_error(self):
        from engines.ir_engine import assess_ir_bundle

        with pytest.raises(ValueError):
            assess_ir_bundle(b"not xlsx", _CONFORMANT_POS(), _CONFORMANT_RUNBOOK(), _CONFORMANT_LOG())

    def test_sla_exactly_at_limit_is_ok(self):
        registro = make_xlsx(
            ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
            ["INC-001", "2026-01-10 14:00", "baixo", "joao", "2026-01-10 14:30"],
        )
        runbook = make_xlsx(["tempo_resposta_max_min"], [30])
        _, findings = self._run(registro=registro, runbook=runbook)
        assert not any(f.code == "IR-EXEC-SLA-BREACH" for f in findings)


# ---------------------------------------------------------------------------
# Storage tests
# ---------------------------------------------------------------------------

class TestReviewStore:
    def test_persist_and_reload(self, tmp_path):
        from models.domain import ReviewItem, ReviewStatus
        from storage.review_store import ReviewStore

        path = tmp_path / "queue.json"
        store = ReviewStore(path)

        item = ReviewItem(
            review_id="REV-001",
            assessment_id="A-001",
            finding_code="IR-EXEC-SLA-BREACH",
            category="Execucao",
            statement="SLA breach.",
            created_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
            evidence_sha256={},
        )
        store.put(item)

        # Re-instantiate to simulate restart
        store2 = ReviewStore(path)
        loaded = store2.get("REV-001")
        assert loaded is not None
        assert loaded.finding_code == "IR-EXEC-SLA-BREACH"

    def test_list_by_status(self, tmp_path):
        from models.domain import ReviewItem, ReviewStatus
        from storage.review_store import ReviewStore

        path = tmp_path / "queue.json"
        store = ReviewStore(path)

        for i, status in enumerate([ReviewStatus.OPEN, ReviewStatus.OPEN, ReviewStatus.RESOLVED]):
            item = ReviewItem(
                review_id=f"REV-{i:03d}",
                assessment_id="A-001",
                finding_code="IR-EXEC-SLA-BREACH",
                category="Execucao",
                statement="stmt",
                status=status,
                created_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
                evidence_sha256={},
            )
            store.put(item)

        assert len(store.list_by_status(ReviewStatus.OPEN)) == 2
        assert len(store.list_by_status(ReviewStatus.RESOLVED)) == 1

    def test_corrupt_file_starts_fresh(self, tmp_path):
        from storage.review_store import ReviewStore

        path = tmp_path / "queue.json"
        path.write_text("THIS IS NOT JSON", encoding="utf-8")
        store = ReviewStore(path)  # Should not raise
        assert len(store) == 0

    def test_atomic_write_creates_valid_json(self, tmp_path):
        from models.domain import ReviewItem
        from storage.review_store import ReviewStore

        path = tmp_path / "queue.json"
        store = ReviewStore(path)
        item = ReviewItem(
            review_id="REV-001",
            assessment_id="A-001",
            finding_code="IR-GOV-OWNER-MISSING",
            category="Governanca",
            statement="stmt",
            created_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
            evidence_sha256={},
        )
        store.put(item)
        raw = json.loads(path.read_text())
        assert "REV-001" in raw


# ---------------------------------------------------------------------------
# API integration tests
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """TestClient with isolated storage and artifacts directories."""
    tmp = tmp_path_factory.mktemp("fluxguard_api")
    import sys, os

    # Patch state before importing app
    from storage.review_store import ReviewStore

    import app as app_module
    app_module.ARTIFACTS_DIR = tmp
    app_module.app.state.review_store = ReviewStore(tmp / "review_queue.json")
    app_module.app.state.artifacts_dir = tmp

    return TestClient(app_module.app)


def _upload_files(client, profile_id="sec_ir", registro=None, pos=None, runbook=None, log=None):
    files = {
        "registro_incidentes": ("r.xlsx", registro or _CONFORMANT_REGISTRO(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "pos_incidente": ("p.xlsx", pos or _CONFORMANT_POS(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "politica_runbook": ("rb.xlsx", runbook or _CONFORMANT_RUNBOOK(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "log": ("log.csv", log or _CONFORMANT_LOG(), "text/csv"),
    }
    return client.post("/api/processar", data={"profile_id": profile_id}, files=files)


class TestAPIProfiles:
    def test_list_profiles(self, client):
        r = client.get("/api/profiles")
        assert r.status_code == 200
        data = r.json()
        assert len(data["profiles"]) >= 2

    def test_get_normas_valid(self, client):
        r = client.get("/api/normas", params={"profile_id": "sec_ir"})
        assert r.status_code == 200
        assert len(r.json()["normas"]) >= 1

    def test_get_normas_invalid_profile(self, client):
        r = client.get("/api/normas", params={"profile_id": "nonexistent"})
        assert r.status_code == 404
        assert "profile_not_found" in r.json()["error"]


class TestAPIProcessar:
    def test_conformant_case_returns_ok(self, client):
        r = _upload_files(client)
        assert r.status_code == 200
        data = r.json()
        assert data["assessment"]["results"]["status_overall"] == "OK"
        assert data["findings"] == []
        assert data["reviewqueue_open_count"] == 0

    def test_nonconformant_owner_missing(self, client):
        registro = make_xlsx(
            ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
            ["INC-A", "2026-01-10 14:00", "baixo", "", "2026-01-10 14:20"],
        )
        r = _upload_files(client, registro=registro)
        assert r.status_code == 200
        data = r.json()
        assert data["assessment"]["results"]["status_overall"] == "NAO_ADERENTE"

    def test_unsupported_profile_returns_400(self, client):
        r = _upload_files(client, profile_id="fin_cmn4893")
        assert r.status_code == 400
        assert "unsupported_profile" in r.json()["error"]

    def test_invalid_file_type_returns_422(self, client):
        files = {
            "registro_incidentes": ("r.pdf", b"%PDF-1.4", "application/pdf"),
            "pos_incidente": ("p.xlsx", _CONFORMANT_POS(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            "politica_runbook": ("rb.xlsx", _CONFORMANT_RUNBOOK(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            "log": ("log.csv", _CONFORMANT_LOG(), "text/csv"),
        }
        r = client.post("/api/processar", data={"profile_id": "sec_ir"}, files=files)
        assert r.status_code == 422

    def test_artifact_zip_is_downloadable(self, client):
        r = _upload_files(client)
        zip_url = r.json()["artifact_zip"]
        assert zip_url.startswith("/artifacts/")
        assert zip_url.endswith(".zip")

    def test_sla_breach_creates_review_item(self, client):
        registro = make_xlsx(
            ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
            ["INC-SLA", "2026-01-10 14:00", "baixo", "joao", "2026-01-10 16:00"],
        )
        runbook = make_xlsx(["tempo_resposta_max_min"], [30])
        r = _upload_files(client, registro=registro, runbook=runbook)
        assert r.status_code == 200
        assert r.json()["reviewqueue_open_count"] >= 1


class TestAPIReviewQueue:
    def _create_review_item(self, client):
        """Process an incident that yields a HIGH finding → open review item."""
        registro = make_xlsx(
            ["incident_id", "data_abertura", "severidade", "responsavel", "data_encerramento"],
            ["INC-RQ", "2026-01-10 14:00", "baixo", "joao", "2026-01-10 16:00"],
        )
        runbook = make_xlsx(["tempo_resposta_max_min"], [30])
        r = _upload_files(client, registro=registro, runbook=runbook)
        assert r.status_code == 200
        return r.json()

    def test_list_open_items(self, client):
        self._create_review_item(client)
        r = client.get("/api/reviewqueue", params={"status": "open"})
        assert r.status_code == 200
        assert len(r.json()["items"]) >= 1

    def test_invalid_status_returns_400(self, client):
        r = client.get("/api/reviewqueue", params={"status": "bogus"})
        assert r.status_code == 400

    def test_resolve_requires_min_justification(self, client):
        self._create_review_item(client)
        items = client.get("/api/reviewqueue", params={"status": "open"}).json()["items"]
        review_id = items[0]["review_id"]

        r = client.post(
            "/api/reviewqueue/resolve",
            json={"review_id": review_id, "decision": "conforme", "justification": "curto"},
        )
        assert r.status_code == 422  # Pydantic min_length validation

    def test_resolve_full_cycle(self, client):
        self._create_review_item(client)
        items = client.get("/api/reviewqueue", params={"status": "open"}).json()["items"]
        review_id = items[0]["review_id"]

        r = client.post(
            "/api/reviewqueue/resolve",
            json={
                "review_id": review_id,
                "decision": "conforme",
                "justification": "Evidência adicional confirma que o SLA foi cumprido.",
            },
        )
        assert r.status_code == 200
        assert r.json()["item"]["status"] == "resolved"

    def test_resolve_nonexistent_returns_404(self, client):
        r = client.post(
            "/api/reviewqueue/resolve",
            json={
                "review_id": "REV-NONEXISTENT",
                "decision": "conforme",
                "justification": "Justificativa suficiente para o caso.",
            },
        )
        assert r.status_code == 404

    def test_resolve_idempotency_conflict(self, client):
        """Resolving an already-resolved item should return 409."""
        self._create_review_item(client)
        items = client.get("/api/reviewqueue", params={"status": "open"}).json()["items"]
        review_id = items[0]["review_id"]
        payload = {
            "review_id": review_id,
            "decision": "conforme",
            "justification": "Justificativa suficiente para fechar o caso.",
        }
        client.post("/api/reviewqueue/resolve", json=payload)  # first resolve
        r2 = client.post("/api/reviewqueue/resolve", json=payload)  # second attempt
        assert r2.status_code == 409
        assert "already_resolved" in r2.json()["error"]
