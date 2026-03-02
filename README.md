# FluxGuard v2.0

Assessment **determinístico** de conformidade operacional para pacotes de evidência de Incident Response (NIST/ISO).

---

## Estrutura do projeto

```
fluxguard/
├── app.py                   # Entry point — FastAPI wiring
├── api/
│   └── routes/
│       ├── profiles.py      # GET /api/profiles, GET /api/normas
│       ├── processar.py     # POST /api/processar
│       └── reviewqueue.py   # GET /api/reviewqueue, POST /api/reviewqueue/resolve
├── engines/
│   ├── parsers.py           # Input parsing — UTC-aware datetimes, XLSX, CSV
│   └── ir_engine.py         # Assessment engine — regras isoladas e testáveis
├── models/
│   └── domain.py            # Pydantic models — único source of truth de schema
├── storage/
│   └── review_store.py      # JSON-backed review queue — persiste entre restarts
├── static/
│   └── index.html           # Dashboard single-file
├── tests/
│   ├── conftest.py
│   └── test_fluxguard.py    # Suite completa — parsers, engine, storage, API
└── artifacts/               # Gerado em runtime
    ├── review_queue.json    # Estado persistido da fila de revisão
    └── IR-*/                # Artefatos por assessment (assessment_record, findings, report, zip)
```

---

## Setup

```bash
pip install fastapi uvicorn openpyxl pydantic httpx pytest pytest-asyncio
uvicorn app:app --reload
```

Acesse: http://127.0.0.1:8000

---

## Testes

```bash
cd fluxguard
pytest tests/ -v
```

Cobertura: parsers (formatos, edge cases, tipos inválidos), engine (cada regra isolada, combinações, falsificabilidade), storage (persistência, corrupção, atomic write), API (perfis, processar, review queue CRUD completo, idempotência 409).

---

## Endpoints

| Método | Path | Descrição |
|--------|------|-----------|
| `GET`  | `/api/profiles` | Lista perfis disponíveis |
| `GET`  | `/api/normas?profile_id=` | Normas de um perfil |
| `POST` | `/api/processar` | Processa pacote de evidências (multipart) |
| `GET`  | `/api/reviewqueue?status=open` | Fila de revisão por status |
| `POST` | `/api/reviewqueue/resolve` | Resolve item da fila |

---

## Decisões de design

### 1. Motor determinístico
Cada regra é uma função pura (`Optional[Finding]`). O engine não tem estado, não faz I/O. Isso torna cada regra unitariamente testável e o motor inteiro auditável.

### 2. UTC end-to-end
Todos os `datetime` internos são `timezone.utc`. Os parsers convertem na borda — nunca há `datetime` naive circulando internamente. Elimina classe de bugs de comparação entre log (UTC explícito) e registros operacionais (horário local implícito).

### 3. Correlação por `correlation_id`
A verificação de timeline filtra logs pelo `correlation_id` do incidente antes de comparar timestamps. Evita falsos positivos em arquivos de log multi-incidente.

### 4. Persistência real da Review Queue
`ReviewStore` grava em JSON com rename atômico (`tmp → path`). A fila sobrevive a restarts. Em produção: substituir por adapter SQLModel/SQLAlchemy sem mudar a interface do store.

### 5. Falsificabilidade explícita
Cada finding ativo no assessment record declara `would_change_if` — a condição de evidência que invalidaria a conclusão. O registro pode ser contestado formalmente.

### 6. Tratamento de erro com HTTP semântico
- `400` — perfil não suportado
- `404` — item não encontrado
- `409` — item já resolvido (idempotência)
- `422` — tipo de arquivo inválido / parse error / justificativa curta
- `500` — erro inesperado do engine

---

## Evolução para produção

1. **Banco de dados**: `ReviewStore` implementa interface simples — basta criar `PostgresReviewStore` (SQLModel).  
2. **Autenticação**: injetar middleware OAuth2/JWT. O campo `resolved_by` já está no schema — substituir `"demo_user"` pelo subject do token.  
3. **Multi-perfil**: adicionar engines em `engines/` e registrá-los por `profile_id` em `processar.py`.  
4. **Timezone por cliente**: `assess_ir_bundle` aceita parâmetro `local_tz`; parsers de registros operacionais passam a receber o fuso do cliente ao invés de assumir UTC.
