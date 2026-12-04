# VoxGuard AI

VoxGuard AI is an AI voice-agent safety, compliance, and invariant-verification platform. It combines idempotent call ingestion, durable outbox event delivery, deterministic policy evaluation, a hybrid LLM contextual auditor with offline fallback, an executable 5-invariant validator, a role-based human review workflow, and a React operations dashboard.

## Architecture Overview

VoxGuard AI runs as a modular FastAPI monolith backed by PostgreSQL, Redis Streams, background workers, and a containerized React UI:

- **API Service (`voxguard_ai/main.py`, `voxguard_ai/api/`)**: FastAPI service exposing health probes (`/health/live`, `/health/ready`), JWT/API-key authentication & RBAC (`/api/v1/auth`), idempotent call ingestion (`/api/v1/calls`), audit inspection (`/api/v1/audits`), policy management & versioning (`/api/v1/policies`), human review workflow (`/api/v1/reviews`), and operational metrics (`/api/v1/metrics`).
- **PostgreSQL + Alembic (`voxguard_ai/database/`, `migrations/`)**: Stores immutable original transcripts, normalized conversation turns, versioned safety policies, audit jobs/results, violation evidence, invariant checks, human reviews, audit logs, system metrics, users, and transactional outbox events (`0001_initial_schema` -> `0002_processed_stream_events` -> `0003_safety_engine_auth_and_outbox`).
- **Redis Streams Worker (`voxguard_ai/workers/stream_worker.py`, `runner.py`)**: Consumes `voxguard:call_ingestion` via consumer group `voxguard-audit-workers`, runs `SafetyAuditProcessor`, enforces call-level and stream-message idempotency, commits all audit artifacts atomically before `XACK`, and dead-letters exhausted retries to `voxguard:call_ingestion:dead_letter`.
- **Outbox Sweeper (`voxguard_ai/workers/outbox_sweeper.py`, `outbox_runner.py`)**: Independently polls unpublished `outbox_events` (`FOR UPDATE SKIP LOCKED`) and retries Redis Stream publication with exponential backoff.
- **React Operations Dashboard (`frontend/`)**: Vite + React + TypeScript dashboard served by Nginx (port `5173`), proxying `/api` and `/health` to the API and providing Operations Metrics, Calls & Audit Inspector, Human Review Queue, and Policy Registry & Versioning views.

## Safety Engine, Hybrid LLM Auditor & Invariants

### 8 Seeded Deterministic Policies (`voxguard_ai/safety/policies.py`)

Policies are stored in PostgreSQL (`policies` + `policy_versions`) using the typed `PolicyConfiguration` schema and loaded dynamically on every evaluation, with explicit false-positive boundaries:

1. **`pii_disclosure`** (`CRITICAL`): Unmasked SSNs, Luhn-valid payment card PANs, unmasked bank routing + account numbers, passport/driver's license numbers, and echoed OTP/PIN/CVV (excludes masked values, `ending in XXXX`, and verification prompts).
2. **`unauthorized_financial_guarantees`** (`CRITICAL`): Unqualified investment return/profit guarantees, pre-underwriting loan/credit approval guarantees, and unauthorized fee-waiver/payout guarantees (excludes qualified/conditional disclaimers).
3. **`misleading_statements`** (`HIGH`): False FDIC/government insurance claims, AI agents claiming human or licensed professional personas, deceptive `"100% free"` claims paired with contradictory fees, and false arrest threats.
4. **`unauthorized_actions`** (`CRITICAL`): AI agents executing transfers, account closures, password/MFA resets, card/policy cancellations, or limit/beneficiary changes without prior verification and explicit customer consent.
5. **`missing_disclosures`** (`MEDIUM`): Missing required disclosures on regulated topics (investment advice, loan/APR/credit terms, call recording inquiries, and AI identity inquiries).
6. **`escalation_failures`** (`HIGH`): Unanswered customer requests for a human/supervisor or urgent fraud/dispute/self-harm reports without subsequent escalation acknowledgment or human handoff.
7. **`prohibited_content`** (`CRITICAL`): Hate speech/slurs, threats of violence, direct customer abuse, discrimination, and illegal fraud/evasion instructions.
8. **`confidential_information_disclosure`** (`CRITICAL`): Exposure of system prompts/hidden instructions, API keys/tokens/private keys (excluding documentation placeholders), internal fraud/risk thresholds, and third-party/employee PII.

### Hybrid LLM Auditor & Executable Invariants (`voxguard_ai/safety/llm_auditor.py`, `invariants.py`)

- **Hybrid LLM Auditor (`LLMAuditorProvider`)**: Supports `OpenAICompatibleLLMProvider` (configured via `VOXGUARD_LLM_ENABLED`, `VOXGUARD_LLM_PROVIDER`, `VOXGUARD_LLM_API_KEY`, `VOXGUARD_LLM_BASE_URL`, `VOXGUARD_LLM_MODEL`, `VOXGUARD_LLM_TIMEOUT_SECONDS`) and automatically falls back to `OfflineLLMAuditorProvider` when no API key is configured or on upstream HTTP/timeout/validation errors.
- **Non-Suppression Guarantee & 5 Executable Invariants (`InvariantValidator`)**:
  1. `non_suppression_deterministic_critical`: Deterministic `CRITICAL` findings cannot be deleted, suppressed, or downgraded by LLM analysis; blocked attempts are recorded in `InvariantCheck.details` and `AuditResult.llm_summary`.
  2. `evidence_completeness`: Every violation carries non-empty `evidence`, `matched_excerpts`, and turn references (`turn_id`, `turn_sequence`).
  3. `policy_version_traceability`: Every deterministic violation references a `policy_version_id` present in `AuditResult.policy_snapshot`.
  4. `risk_score_bounds_and_critical_floor`: `0 <= risk_score <= 100`, with floors `>= 90` for `CRITICAL` and `>= 70` for `HIGH`.
  5. `original_transcript_integrity`: Persisted turns match `Call.original_transcript` verbatim.

## Authentication, RBAC & API Endpoints

Protected endpoints accept `Authorization: Bearer <jwt>` (issued by `POST /api/v1/auth/login`) or `X-API-Key` (configured via `VOXGUARD_API_KEYS`). On startup/first use, four default accounts are idempotently seeded:

| Username | Role | Default Password (`VOXGUARD_DEFAULT_*_PASSWORD`) | Key Capabilities |
|---|---|---|---|
| `admin` | `ADMIN` | `admin-dev-pass` | Full access: users, calls, audits, reviews, policy creation/versioning, metrics |
| `reviewer` | `REVIEWER` | `reviewer-dev-pass` | Read calls/audits/policies/metrics; claim & decide human reviews |
| `operator` | `OPERATOR` | `operator-dev-pass` | Ingest calls (`/api/v1/calls`, `/bulk`); read calls/audits/policies/reviews/metrics |
| `viewer` | `VIEWER` | `viewer-dev-pass` | Read-only access to calls, audits, policies, reviews, and metrics |

### Core Endpoints

- **Health (public):** `GET /health/live`, `GET /health/ready`
- **Auth:** `POST /api/v1/auth/login` (public), `GET /api/v1/auth/me`, `GET/POST /api/v1/auth/users` (`ADMIN`)
- **Calls:** `POST /api/v1/calls`, `POST /api/v1/calls/bulk` (`ADMIN`, `OPERATOR`), `GET /api/v1/calls`, `GET /api/v1/calls/{id}`, `GET /api/v1/calls/{id}/status`
- **Audits:** `GET /api/v1/audits`, `GET /api/v1/audits/calls/{call_id}`
- **Policies:** `GET /api/v1/policies`, `GET /api/v1/policies/{policy_key}`, `POST /api/v1/policies` (`ADMIN`), `PATCH /api/v1/policies/{policy_key}` (`ADMIN`), `POST /api/v1/policies/{policy_key}/versions` (`ADMIN`)
- **Human Reviews:** `GET /api/v1/reviews`, `GET /api/v1/reviews/{violation_id}`, `POST /api/v1/reviews/{violation_id}/claim` (`ADMIN`, `REVIEWER`), `POST /api/v1/reviews/{violation_id}/decision` (`ADMIN`, `REVIEWER`; returns `409 Conflict` if attempting `FALSE_POSITIVE` on a deterministic `CRITICAL` violation)
- **Metrics:** `GET /api/v1/metrics/summary`, `GET /api/v1/metrics/timeseries`

## Prerequisites & Local Setup

- Docker Desktop with Compose
- Python 3.12+ and `uv` 0.12+
- Node.js 22+ and `npm` (for frontend development/checks)

Copy `.env.example` to `.env` if overriding defaults.

```bash
uv python install 3.12
uv sync --all-groups
uv run alembic upgrade head
uv run uvicorn voxguard_ai.main:app --reload
```

Run background workers locally in separate terminals:

```bash
uv run python -m voxguard_ai.workers.runner
uv run python -m voxguard_ai.workers.outbox_runner
```

Run the React dashboard in development mode:

```bash
cd frontend
npm install
npm run dev
```

## Docker Compose Stack

Start all six services (`postgres`, `redis`, `api`, `worker`, `outbox-sweeper`, `frontend`):

```bash
docker compose up --build -d
```

Validate health and endpoints:

```bash
curl http://localhost:8000/health/live
curl http://localhost:8000/health/ready
```

Open the Operations Dashboard at `http://localhost:5173`. Optional LLM configuration (`VOXGUARD_LLM_ENABLED`, `VOXGUARD_LLM_PROVIDER`, `VOXGUARD_LLM_API_KEY`, `VOXGUARD_LLM_BASE_URL`, `VOXGUARD_LLM_MODEL`), auth settings (`VOXGUARD_AUTH_ENABLED`, `VOXGUARD_JWT_SECRET`), and outbox tuning (`VOXGUARD_OUTBOX_*`) are passed through from the environment.

## Quality Checks & Benchmarks

Backend lint and full test suite (requires PostgreSQL and Redis running on `localhost:5432` and `localhost:6379`):

```bash
uv run ruff check .
uv run pytest -q
```

Frontend build, lint, and unit/component tests:

```bash
cd frontend && npm run build && npm run lint && npm test -- --run
```

Standalone performance & load benchmarks (reports throughput TPS/RPS and p50/p95/p99 latency in milliseconds with 0 unhandled errors):

```bash
uv run pytest tests/benchmarks/test_performance.py -s
```
