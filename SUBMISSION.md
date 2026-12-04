**Submission Header:** VoxGuard AI

**Candidate Name:** Edula Ganesh kumar Reddy

**Institution & Roll Identifier:** VIT-AP, 23BCE8969

**GitHub Repository Link:** https://github.com/ganeshedula/Voxguard-ai

**Target Commit Hash:** `e6faa93bc462cf69519cc1ca5aa74e2320b5cfc8`

---

## 1. Problem Definition
AI voice agents in regulated financial and support workflows risk leaking unmasked PII/credentials, making unauthorized guarantees or account actions, skipping disclosures, or failing human escalation. LLM-only auditing is non-deterministic, high-latency, and prone to silent downgrades of critical breaches; naive regex-only filtering triggers excessive false positives and misses conversational context. VoxGuard AI solves this with an idempotent, auditable pipeline combining deterministic policy enforcement, contextual LLM evaluation, immutable evidence provenance, and human review.

## 2. Solution Approach with Use Case
**User Flow:**
1. **Ingest:** An `OPERATOR` submits a multi-turn transcript (`POST /api/v1/calls` or `/bulk`) with `Idempotency-Key`.
2. **Durable Handoff:** The API atomically persists immutable turns and an `OutboxEvent` (`call.accepted`) in PostgreSQL, publishing to Redis Streams (`202 Accepted`).
3. **Hybrid Audit:** `StreamWorker` loads active DB-versioned policies, runs deterministic rules + hybrid LLM analysis (with offline fallback), and validates 5 invariants.
4. **Human Review:** `REVIEWER`/`ADMIN` users triage violations in the dashboard (`409 Conflict` blocks marking deterministic `CRITICAL` findings `FALSE_POSITIVE`).
5. **Governance:** `ADMIN` users version and toggle policies dynamically.

**Decision Trade-Off:** A modular FastAPI monolith with PostgreSQL + Redis Streams outbox was chosen over synchronous inline auditing (which couples API latency to LLM calls) and multi-broker microservices (higher operational complexity).

## 3. User Interface Design
The Vite/React/TypeScript SPA (`frontend/`) provides RBAC-gated views (`ADMIN`, `REVIEWER`, `OPERATOR`, `VIEWER`):
- **Overview (`MetricsOverviewView`):** Throughput, violation counts, and time-series trends.
- **Calls & Audits (`CallsAuditInspectorView`):** Call inspector with risk badges, verbatim transcript highlighting, and 5-invariant check status.
- **Review Queue (`HumanReviewQueueView`):** Filterable triage queue enforcing non-suppression rules.
- **Policies (`PolicyRegistryView`):** Live policy registry and version management.

## 4. System Architecture & Technical Approach
- **Risk Formulation:** For non-suppressed violations $V$ with base weights (`CRITICAL=90`, `HIGH=70`, `MEDIUM=40`, `LOW=15`) and LLM adjustment $\Delta$:
  $$S = \text{clamp}_{[0,100]}\!\left(\max_{v \in V} w(v) + \min(10, 3(|V|-1)) + \Delta\right)$$
  enforcing floors $S \ge 90$ (`CRITICAL`) and $S \ge 70$ (`HIGH`).
- **Primitives & Algorithms:** `DeterministicPolicyEvaluator` uses LRU-cached regexes (`maxsize=512`), Luhn PAN validation (`is_luhn_valid`), placeholder secret filtering (`is_placeholder_secret`), and sentence-span exclusion checks. `OutboxSweeper` polls via `FOR UPDATE SKIP LOCKED`; `StreamWorker` uses Redis `XREADGROUP` and `XPENDING`/`XCLAIM` exponential backoff.

## 5. Invariants, Concurrency & Edge Conditions
**Five Executable Invariants (`InvariantValidator`):**
1. `non_suppression_deterministic_critical`: Blocks LLM suppression/downgrade of deterministic `CRITICAL` findings.
2. `evidence_completeness`: Mandates non-empty evidence, `matched_excerpts`, and turn references.
3. `policy_version_traceability`: Links deterministic violations to `AuditResult.policy_snapshot`.
4. `risk_score_bounds_and_critical_floor`: Enforces $0 \le S \le 100$ and severity floors.
5. `original_transcript_integrity`: Verifies persisted turns match `Call.original_transcript` verbatim.

**Concurrency & Adversarial Coverage:** Unique `idempotency_key` (`IntegrityError` fallback), `Call` row locks (`FOR UPDATE`), and `processed_stream_events` deduplication prevent double-auditing before `XACK`. Unit tests (`60/60` passed) verify edge cases: `"I'm an AI"` contractions, real SSNs/API keys co-occurring with `"masked"`/`"YOUR_API_KEY"`, `"manager"` beside `"supervisor"`, and dollar-prefixed wire transfers.

## 6. Empirical Benchmarks & Performance Metrics
- **Safety Engine Micro-Benchmark** (`tests/benchmarks/test_performance.py::test_deterministic_and_invariant_engine_throughput`; macOS, Python 3.12.14, offline LLM, 200 multi-turn transcripts across 8 templates):
  - **Output:** 250 deterministic findings, 275 violations, 5/5 invariants passed per call, 0 errors.
  - **Performance:** `2773.2` calls/sec (`0.072s` total), `p50 = 0.231 ms`, `p95 = 0.568 ms`, `p99 = 2.696 ms`.
- **API + Worker Benchmark:** `[TBD — requires local PostgreSQL :5432 and Redis :6379 to measure API RPS and StreamWorker TPS]`.

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Offs:** Python regex + rule evaluation trades ML-model expressiveness for sub-millisecond deterministic predictability; per-call DB policy reads trade query overhead for zero-downtime rule updates.
- **10× Scale Bottlenecks & Remediation:** (1) Per-call DB policy loading—add short-TTL versioned in-memory/Redis cache; (2) Single-message `XREADGROUP(..., count=1)` and serial `OutboxSweeper`—batch stream reads, scale `StreamWorker` replicas horizontally, and partition `audit_logs`/`conversation_turns`; (3) External LLM HTTP latency—add bounded concurrency and deterministic fast-path pre-alerting.

## 8. AI Assistance Audit Log (Mandatory)
- **LLM Engines / AI Utilities Used:** `[TBD: list models/tools used]`
- **AI Bug Diagnosis & Fix:** `[TBD: 1 concrete AI-generated bug/flawed assumption, root-cause diagnosis, and fix]`
