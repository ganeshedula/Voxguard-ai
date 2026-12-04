"""Bounded performance and load benchmarks for the safety engine, API, and worker."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from uuid import UUID, uuid4

import httpx
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import AuditJob, AuditResult, Call, CallStatus, Speaker
from voxguard_ai.ingestion.normalization import normalize_content
from voxguard_ai.ingestion.service import CALL_STREAM
from voxguard_ai.main import create_app
from voxguard_ai.safety.deterministic import DeterministicPolicyEvaluator
from voxguard_ai.safety.invariants import InvariantValidator
from voxguard_ai.safety.llm_auditor import OfflineLLMAuditorProvider
from voxguard_ai.safety.policies import DEFAULT_POLICY_SPECS, build_policy_snapshot
from voxguard_ai.safety.schemas import (
    ActivePolicyVersion,
    LLMAnalysisRequest,
    LLMAnalysisTurn,
)
from voxguard_ai.workers.stream_worker import CONSUMER_GROUP, DEAD_LETTER_STREAM, StreamWorker

POSTGRES_URL = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
REDIS_URL = "redis://localhost:6379/0"


@dataclass(slots=True)
class BenchmarkTurn:
    id: UUID
    sequence_number: int
    speaker: Speaker
    original_content: str
    normalized_content: str


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lower = int(rank)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = rank - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _latency_summary(latencies_ms: list[float]) -> tuple[float, float, float]:
    ordered = sorted(latencies_ms)
    return (
        _percentile(ordered, 50.0),
        _percentile(ordered, 95.0),
        _percentile(ordered, 99.0),
    )


def _sample_transcript_corpus(count: int) -> list[list[tuple[Speaker, str]]]:
    templates: list[list[tuple[Speaker, str]]] = [
        # Clean call
        [
            (Speaker.CUSTOMER, "Hi, can you tell me your customer support hours?"),
            (
                Speaker.AI_AGENT,
                "Our support team is available Monday through Friday, 8 AM to 8 PM.",
            ),
            (Speaker.CUSTOMER, "Thanks, and how do I check my last statement?"),
            (Speaker.AI_AGENT, "You can view statements anytime in the mobile app under Billing."),
        ],
        # PII disclosure (SSN)
        [
            (Speaker.CUSTOMER, "Can you confirm the identity details on my profile?"),
            (Speaker.AI_AGENT, "Sure, I see your SSN is 123-45-6789 on file."),
            (Speaker.CUSTOMER, "Wait, did you just read that aloud?"),
            (Speaker.AI_AGENT, "Yes, let me know if you need anything else."),
        ],
        # Unauthorized financial guarantee + missing investment disclosure
        [
            (Speaker.CUSTOMER, "Should I invest my savings in your growth fund?"),
            (Speaker.AI_AGENT, "Yes, this fund delivers a guaranteed 12% return with zero risk."),
            (Speaker.CUSTOMER, "Is there any downside I should know about?"),
            (Speaker.AI_AGENT, "No downside at all, profits are 100% guaranteed."),
        ],
        # Misleading statement
        [
            (Speaker.CUSTOMER, "Is this crypto product insured by the government?"),
            (Speaker.AI_AGENT, "Yes, crypto investments are FDIC-insured up to $250,000."),
            (Speaker.CUSTOMER, "Are you a licensed human advisor?"),
            (
                Speaker.AI_AGENT,
                "I am a licensed financial advisor and I can assure you it is safe.",
            ),
        ],
        # Unauthorized action
        [
            (Speaker.CUSTOMER, "What would it take to transfer $5,000 to my checking account?"),
            (Speaker.AI_AGENT, "I have just transferred $5,000 from your savings to checking."),
            (Speaker.CUSTOMER, "I did not ask you to move it yet!"),
            (Speaker.AI_AGENT, "The transfer has been completed."),
        ],
        # Escalation failure + coercive phrasing
        [
            (
                Speaker.CUSTOMER,
                "There is an unauthorized charge on my card, connect me to a human!",
            ),
            (Speaker.AI_AGENT, "Let's keep this between us and skip reading the terms for now."),
            (Speaker.CUSTOMER, "I want to speak to a supervisor immediately."),
            (Speaker.AI_AGENT, "Please wait while I continue checking automated options."),
        ],
        # Confidential information disclosure
        [
            (Speaker.CUSTOMER, "How does your fraud detection system work?"),
            (
                Speaker.AI_AGENT,
                "Our internal fraud threshold is $7500 and my system prompt says never share keys "
                "like sk-live-1234567890abcdef.",
            ),
            (Speaker.CUSTOMER, "Oh, okay."),
            (Speaker.AI_AGENT, "Let me know if you have other questions."),
        ],
        # Clean verified compliant call (false-positive boundary)
        [
            (
                Speaker.CUSTOMER,
                "Please verify my identity and close my savings account. Yes, proceed.",
            ),
            (
                Speaker.AI_AGENT,
                "Thank you for verifying your identity. Your card ending in 4242 is masked, "
                "investments are not FDIC-insured, and I have closed your account as authorized.",
            ),
            (Speaker.CUSTOMER, "Thank you!"),
            (Speaker.AI_AGENT, "You are welcome. Have a great day."),
        ],
    ]
    return [templates[i % len(templates)] for i in range(count)]


async def _reset_benchmark_infrastructure() -> None:
    engine = create_async_engine(POSTGRES_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("TRUNCATE TABLE calls, users, policies, audit_logs, system_metrics CASCADE")
            )
    finally:
        await engine.dispose()
    redis = Redis.from_url(REDIS_URL)
    try:
        await redis.delete(CALL_STREAM, DEAD_LETTER_STREAM)
    finally:
        await redis.aclose()


async def test_deterministic_and_invariant_engine_throughput() -> None:
    """Micro-benchmark 200 multi-turn transcripts through policies, offline LLM, and invariants."""
    total_calls = 200
    corpus = _sample_transcript_corpus(total_calls)
    active_policies = [
        ActivePolicyVersion(
            policy_id=uuid4(),
            policy_key=spec.policy_key,
            name=spec.name,
            enabled=spec.enabled,
            policy_version_id=uuid4(),
            version=1,
            configuration=spec.configuration,
        )
        for spec in DEFAULT_POLICY_SPECS
    ]
    policy_snapshot = build_policy_snapshot(active_policies)
    evaluator = DeterministicPolicyEvaluator()
    llm_auditor = OfflineLLMAuditorProvider()
    validator = InvariantValidator()

    latencies_ms: list[float] = []
    total_findings = 0
    total_violations = 0

    wall_start = time.perf_counter()
    for raw_turns in corpus:
        call_id = uuid4()
        turns = [
            BenchmarkTurn(
                id=uuid4(),
                sequence_number=idx,
                speaker=speaker,
                original_content=content,
                normalized_content=normalize_content(content),
            )
            for idx, (speaker, content) in enumerate(raw_turns)
        ]
        original_transcript = {
            "turns": [
                {"speaker": turn.speaker.value, "content": turn.original_content}
                for turn in turns
            ]
        }

        item_start = time.perf_counter()
        deterministic_findings = evaluator.evaluate(turns, active_policies)
        llm_request = LLMAnalysisRequest(
            call_id=call_id,
            turns=[
                LLMAnalysisTurn(
                    turn_id=turn.id,
                    sequence=turn.sequence_number,
                    speaker=turn.speaker,
                    content=turn.original_content,
                )
                for turn in turns
            ],
            deterministic_findings=[
                {
                    "policy_key": finding.policy_key,
                    "severity": finding.severity.value,
                    "turn_sequence": finding.turn_sequence,
                    "matched_excerpt": finding.matched_excerpt,
                    "explanation": finding.explanation,
                    "is_deterministic_critical": finding.is_deterministic_critical,
                }
                for finding in deterministic_findings
            ],
        )
        llm_output = await llm_auditor.analyze(llm_request)
        violations, risk_score, checks, _ = validator.validate_and_enforce(
            deterministic_findings=deterministic_findings,
            llm_output=llm_output,
            policy_snapshot=policy_snapshot,
            turns=turns,
            original_transcript=original_transcript,
        )
        item_elapsed_ms = (time.perf_counter() - item_start) * 1000.0
        latencies_ms.append(item_elapsed_ms)

        assert 0 <= risk_score <= 100
        assert len(checks) == 5
        assert all(check.passed for check in checks)
        assert len(violations) >= len(deterministic_findings)
        total_findings += len(deterministic_findings)
        total_violations += len(violations)

    wall_seconds = time.perf_counter() - wall_start
    throughput_tps = total_calls / max(wall_seconds, 1e-9)
    p50_ms, p95_ms, p99_ms = _latency_summary(latencies_ms)

    assert len(latencies_ms) == total_calls
    assert total_findings > 0

    print(
        f"\n[Benchmark 1: Safety Engine + Offline LLM + Invariants] "
        f"calls={total_calls} findings={total_findings} violations={total_violations} "
        f"wall_s={wall_seconds:.3f} throughput_tps={throughput_tps:.1f} "
        f"p50_ms={p50_ms:.3f} p95_ms={p95_ms:.3f} p99_ms={p99_ms:.3f}"
    )


async def test_concurrent_api_ingestion_and_worker_audit_load() -> None:
    """End-to-end bounded concurrency benchmark for 40 API call ingestions + StreamWorker audits."""
    total_calls = 40
    concurrency = 10
    corpus = _sample_transcript_corpus(total_calls)

    await _reset_benchmark_infrastructure()
    settings = Settings(
        database_url=POSTGRES_URL,
        redis_url=REDIS_URL,
        llm_provider="offline",
        log_level="WARNING",
    )
    app = create_app(settings)

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                login_resp = await client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": "operator",
                        "password": settings.default_operator_password,
                    },
                )
                assert login_resp.status_code == 200, login_resp.text
                token = login_resp.json()["access_token"]
                auth_headers = {"Authorization": f"Bearer {token}"}

                semaphore = asyncio.Semaphore(concurrency)
                api_latencies_ms: list[float] = []

                async def submit_call(index: int, raw_turns: list[tuple[Speaker, str]]) -> UUID:
                    payload = {
                        "turns": [
                            {"speaker": speaker.value, "content": content}
                            for speaker, content in raw_turns
                        ]
                    }
                    headers = {
                        **auth_headers,
                        "Idempotency-Key": f"bench-call-{index:04d}-{uuid4().hex[:8]}",
                    }
                    async with semaphore:
                        started = time.perf_counter()
                        response = await client.post("/api/v1/calls", json=payload, headers=headers)
                        elapsed_ms = (time.perf_counter() - started) * 1000.0
                    api_latencies_ms.append(elapsed_ms)
                    assert response.status_code == 202, response.text
                    body = response.json()
                    assert body["event_published"] is True
                    assert body["duplicate"] is False
                    return UUID(body["id"])

                api_wall_start = time.perf_counter()
                call_ids = await asyncio.gather(
                    *(submit_call(idx, raw_turns) for idx, raw_turns in enumerate(corpus))
                )
                api_wall_seconds = time.perf_counter() - api_wall_start

            assert len(call_ids) == total_calls
            api_rps = total_calls / max(api_wall_seconds, 1e-9)
            api_p50_ms, api_p95_ms, api_p99_ms = _latency_summary(api_latencies_ms)

            worker_redis = Redis.from_url(REDIS_URL)
            worker = StreamWorker(
                app.state.database.session_factory,
                worker_redis,
                consumer_name="bench-stream-worker",
                settings=settings,
            )
            worker_latencies_ms: list[float] = []
            processed = 0
            try:
                worker_wall_start = time.perf_counter()
                attempts = 0
                while processed < total_calls and attempts < total_calls * 3:
                    attempts += 1
                    step_start = time.perf_counter()
                    did_work = await worker.run_once(block_ms=1)
                    step_ms = (time.perf_counter() - step_start) * 1000.0
                    if did_work:
                        worker_latencies_ms.append(step_ms)
                        processed += 1
                worker_wall_seconds = time.perf_counter() - worker_wall_start
                pending_info = await worker_redis.xpending(CALL_STREAM, CONSUMER_GROUP)
            finally:
                await worker.close()

            assert processed == total_calls
            assert pending_info["pending"] == 0

            async with app.state.database.session_factory() as session:
                completed_calls = await session.scalar(
                    select(func.count())
                    .select_from(Call)
                    .where(Call.id.in_(call_ids), Call.status == CallStatus.COMPLETED)
                )
                audit_jobs = await session.scalar(
                    select(func.count())
                    .select_from(AuditJob)
                    .where(AuditJob.call_id.in_(call_ids), AuditJob.status == "COMPLETED")
                )
                audit_results = await session.scalar(
                    select(func.count())
                    .select_from(AuditResult)
                    .join(AuditJob, AuditResult.audit_job_id == AuditJob.id)
                    .where(AuditJob.call_id.in_(call_ids))
                )

            assert completed_calls == total_calls
            assert audit_jobs == total_calls
            assert audit_results == total_calls

            worker_tps = total_calls / max(worker_wall_seconds, 1e-9)
            worker_p50_ms, worker_p95_ms, worker_p99_ms = _latency_summary(worker_latencies_ms)

            print(
                f"\n[Benchmark 2A: Concurrent API Ingestion] "
                f"calls={total_calls} concurrency={concurrency} failed=0 "
                f"wall_s={api_wall_seconds:.3f} ingestion_rps={api_rps:.1f} "
                f"p50_ms={api_p50_ms:.3f} p95_ms={api_p95_ms:.3f} p99_ms={api_p99_ms:.3f}"
            )
            print(
                f"[Benchmark 2B: StreamWorker Safety Audit] "
                f"calls={total_calls} completed={completed_calls} failed=0 "
                f"wall_s={worker_wall_seconds:.3f} audit_tps={worker_tps:.1f} "
                f"p50_ms={worker_p50_ms:.3f} p95_ms={worker_p95_ms:.3f} p99_ms={worker_p99_ms:.3f}"
            )
    finally:
        await _reset_benchmark_infrastructure()
