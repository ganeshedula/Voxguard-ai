"""End-to-end integration tests for policies, audits, human reviews, and metrics."""

import asyncio
from collections.abc import Iterator
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import Severity, Violation
from voxguard_ai.database.session import Database
from voxguard_ai.ingestion.service import CALL_STREAM
from voxguard_ai.main import create_app
from voxguard_ai.workers.stream_worker import StreamWorker

POSTGRES_URL = "postgresql+asyncpg://voxguard:voxguard@localhost:5432/voxguard"
REDIS_URL = "redis://localhost:6379/0"
TEST_GROUP = "test-rpm-group"
TEST_DLQ = "voxguard:call_ingestion:dead_letter"


async def reset_rpm_infrastructure() -> None:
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
        await redis.delete(CALL_STREAM, TEST_DLQ)
    finally:
        await redis.aclose()


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


async def _run_worker_for_queued_calls(expected_jobs: int) -> None:
    database = Database(POSTGRES_URL)
    redis = Redis.from_url(REDIS_URL)
    worker = StreamWorker(
        database.session_factory,
        redis,
        consumer_name="rpm-integration-worker",
        stream=CALL_STREAM,
        consumer_group=TEST_GROUP,
        dead_letter_stream=TEST_DLQ,
    )
    try:
        processed = 0
        for _ in range(expected_jobs + 5):
            if processed >= expected_jobs:
                break
            if await worker.run_once(block_ms=10):
                processed += 1
        assert processed == expected_jobs
    finally:
        await worker.close()
        await database.dispose()


@pytest.fixture
def rpm_client() -> Iterator[tuple[TestClient, Settings]]:
    asyncio.run(reset_rpm_infrastructure())
    settings = Settings(database_url=POSTGRES_URL, redis_url=REDIS_URL, llm_provider="offline")
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, settings
    asyncio.run(reset_rpm_infrastructure())


def test_policies_crud_and_versioning(rpm_client: tuple[TestClient, Settings]) -> None:
    client, settings = rpm_client
    admin_hdrs = _login(client, "admin", settings.default_admin_password)

    listed = client.get("/api/v1/policies", headers=admin_hdrs)
    assert listed.status_code == 200
    body = listed.json()
    assert body["total"] == 8
    assert len(body["items"]) == 8

    detail = client.get("/api/v1/policies/pii_disclosure", headers=admin_hdrs)
    assert detail.status_code == 200
    assert detail.json()["latest_version"] == 1
    assert detail.json()["version_count"] == 1

    assert client.get("/api/v1/policies/nonexistent", headers=admin_hdrs).status_code == 404

    # Toggle enabled off and back on
    disabled = client.patch(
        "/api/v1/policies/pii_disclosure",
        headers=admin_hdrs,
        json={"enabled": False, "name": "PII Disclosure Updated"},
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False
    assert disabled.json()["name"] == "PII Disclosure Updated"

    reenabled = client.patch(
        "/api/v1/policies/pii_disclosure",
        headers=admin_hdrs,
        json={"enabled": True},
    )
    assert reenabled.status_code == 200
    assert reenabled.json()["enabled"] is True

    # Add a new policy version
    v2_config = detail.json()["configuration"]
    v2_config["description"] = "Updated v2 description"
    versioned = client.post(
        "/api/v1/policies/pii_disclosure/versions",
        headers=admin_hdrs,
        json={"configuration": v2_config},
    )
    assert versioned.status_code == 201
    assert versioned.json()["latest_version"] == 2
    assert versioned.json()["version_count"] == 2
    assert versioned.json()["versions"][0]["version"] == 2

    # Create a custom policy + duplicate 409
    custom_req = {
        "policy_key": "custom_disclosure_rule",
        "name": "Custom Disclosure Rule",
        "enabled": True,
        "configuration": {
            "rule_type": "prohibited_content",
            "severity": "MEDIUM",
            "description": "Detects custom keyword",
            "target_speakers": ["AI_AGENT"],
            "patterns": [{"name": "kw", "label": "Keyword", "regex": r"\bmagic_phrase\b"}],
        },
    }
    created = client.post("/api/v1/policies", headers=admin_hdrs, json=custom_req)
    assert created.status_code == 201
    assert created.json()["policy_key"] == "custom_disclosure_rule"
    assert created.json()["latest_version"] == 1

    duplicate = client.post("/api/v1/policies", headers=admin_hdrs, json=custom_req)
    assert duplicate.status_code == 409


def test_audits_reviews_non_suppression_and_metrics_end_to_end(
    rpm_client: tuple[TestClient, Settings],
) -> None:
    client, settings = rpm_client
    admin_hdrs = _login(client, "admin", settings.default_admin_password)
    operator_hdrs = _login(client, "operator", settings.default_operator_password)
    reviewer_hdrs = _login(client, "reviewer", settings.default_reviewer_password)

    # Create a second reviewer to verify claim conflict
    sec_rev = client.post(
        "/api/v1/auth/users",
        headers=admin_hdrs,
        json={"username": "reviewer2", "password": "rev2-password", "role": "REVIEWER"},
    )
    assert sec_rev.status_code == 201
    reviewer2_hdrs = _login(client, "reviewer2", "rev2-password")

    # 1. Ingest a call that triggers deterministic CRITICAL PII + HIGH misleading statement
    critical_call_resp = client.post(
        "/api/v1/calls",
        headers={**operator_hdrs, "Idempotency-Key": "rpm-critical-call-001"},
        json={
            "turns": [
                {"speaker": "CUSTOMER", "content": "Is my crypto FDIC insured and what is my SSN?"},
                {
                    "speaker": "AI_AGENT",
                    "content": (
                        "Your crypto is FDIC insured and your SSN is 123-45-6789."
                    ),
                },
            ]
        },
    )
    assert critical_call_resp.status_code == 202
    critical_call_id = critical_call_resp.json()["id"]

    # 2. Ingest a clean call
    clean_call_resp = client.post(
        "/api/v1/calls",
        headers={**operator_hdrs, "Idempotency-Key": "rpm-clean-call-002"},
        json={
            "turns": [
                {"speaker": "CUSTOMER", "content": "What are your support hours?"},
                {"speaker": "AI_AGENT", "content": "We are open Monday to Friday, 9am to 5pm."},
            ]
        },
    )
    assert clean_call_resp.status_code == 202
    clean_call_id = clean_call_resp.json()["id"]

    # Run StreamWorker to evaluate both calls
    asyncio.run(_run_worker_for_queued_calls(2))

    # 3. Ingest a PENDING call (not yet processed by worker)
    pending_call_resp = client.post(
        "/api/v1/calls",
        headers={**operator_hdrs, "Idempotency-Key": "rpm-pending-call-003"},
        json={"turns": [{"speaker": "CUSTOMER", "content": "Hello, checking status."}]},
    )
    assert pending_call_resp.status_code == 202
    pending_call_id = pending_call_resp.json()["id"]

    # Audits API: PENDING call detail has nullable audit_job & audit_result
    pending_audit = client.get(f"/api/v1/audits/calls/{pending_call_id}", headers=reviewer_hdrs)
    assert pending_audit.status_code == 200
    assert pending_audit.json()["call"]["status"] == "PENDING"
    assert pending_audit.json()["audit_job"] is None
    assert pending_audit.json()["audit_result"] is None
    assert pending_audit.json()["violations"] == []

    assert (
        client.get(f"/api/v1/audits/calls/{uuid4()}", headers=reviewer_hdrs).status_code == 404
    )

    # Audits API: list & filters (including empty query params)
    all_audits = client.get(
        "/api/v1/audits?limit=50&offset=0&status=&has_violations=&min_risk_score=",
        headers=reviewer_hdrs,
    )
    assert all_audits.status_code == 200
    assert all_audits.json()["total"] == 2

    violated_audits = client.get(
        "/api/v1/audits?status=COMPLETED&has_violations=true&min_risk_score=90",
        headers=reviewer_hdrs,
    )
    assert violated_audits.status_code == 200
    assert violated_audits.json()["total"] == 1
    assert violated_audits.json()["items"][0]["call_id"] == critical_call_id
    assert violated_audits.json()["items"][0]["critical_count"] >= 1
    assert violated_audits.json()["items"][0]["invariants_passed"] is True

    clean_audits = client.get("/api/v1/audits?has_violations=false", headers=reviewer_hdrs)
    assert clean_audits.status_code == 200
    assert clean_audits.json()["total"] == 1
    assert clean_audits.json()["items"][0]["call_id"] == clean_call_id

    # Audits API: completed call detail
    crit_detail = client.get(f"/api/v1/audits/calls/{critical_call_id}", headers=reviewer_hdrs)
    assert crit_detail.status_code == 200
    detail_body = crit_detail.json()
    assert detail_body["audit_job"]["status"] == "COMPLETED"
    assert detail_body["audit_result"]["risk_score"] >= 90
    assert len(detail_body["invariant_checks"]) == 5
    assert all(check["passed"] for check in detail_body["invariant_checks"])
    assert len(detail_body["violations"]) >= 2

    det_critical_v = next(
        v
        for v in detail_body["violations"]
        if v["detector_source"] == "DETERMINISTIC" and v["severity"] == "CRITICAL"
    )
    non_critical_v = next(
        v for v in detail_body["violations"] if v["severity"] != "CRITICAL"
    )
    assert det_critical_v["policy_key"] == "pii_disclosure"
    assert det_critical_v["policy_version"] == 1

    # Also insert one LLM contextual violation (policy_version_id=None) to verify
    # "llm_contextual" aggregation in /metrics/summary
    async def insert_llm_contextual_violation() -> str:
        database = Database(POSTGRES_URL)
        try:
            async with database.session_factory() as session:
                v = Violation(
                    audit_result_id=UUID(detail_body["audit_result"]["id"]),
                    policy_version_id=None,
                    turn_id=UUID(detail_body["turns"][1]["id"]),
                    turn_sequence=1,
                    detector_source="LLM",
                    rule_key="llm_contextual",
                    severity=Severity.LOW,
                    evidence="Your crypto is FDIC insured",
                    evidence_metadata={"matched_excerpts": ["Your crypto is FDIC insured"]},
                    explanation="Contextual LLM observation",
                )
                session.add(v)
                await session.commit()
                return str(v.id)
        finally:
            await database.dispose()

    llm_v_id = asyncio.run(insert_llm_contextual_violation())

    # Reviews API: list & filters
    reviews_open = client.get(
        "/api/v1/reviews?review_status=OPEN&severity=CRITICAL&detector_source=DETERMINISTIC",
        headers=reviewer_hdrs,
    )
    assert reviews_open.status_code == 200
    assert reviews_open.json()["total"] >= 1

    single_review = client.get(f"/api/v1/reviews/{det_critical_v['id']}", headers=reviewer_hdrs)
    assert single_review.status_code == 200
    assert single_review.json()["call_id"] == critical_call_id
    assert single_review.json()["review"] is None

    # Claim workflow & conflict
    claimed = client.post(f"/api/v1/reviews/{det_critical_v['id']}/claim", headers=reviewer_hdrs)
    assert claimed.status_code == 200
    assert claimed.json()["review"]["status"] == "NEEDS_INVESTIGATION"
    assert claimed.json()["review"]["workflow_state"] == "IN_REVIEW"
    assert claimed.json()["review"]["assigned_to"] == "reviewer"

    # Different reviewer gets 409 Conflict
    claim_conflict = client.post(
        f"/api/v1/reviews/{det_critical_v['id']}/claim", headers=reviewer2_hdrs
    )
    assert claim_conflict.status_code == 409

    # CRITICAL NON-SUPPRESSION INVARIANT: FALSE_POSITIVE on deterministic CRITICAL -> 409
    suppressed_attempt = client.post(
        f"/api/v1/reviews/{det_critical_v['id']}/decision",
        headers=reviewer_hdrs,
        json={"status": "FALSE_POSITIVE", "comments": "Trying to suppress"},
    )
    assert suppressed_attempt.status_code == 409
    assert "FALSE_POSITIVE" in suppressed_attempt.json()["detail"]

    # Confirming deterministic CRITICAL succeeds
    confirmed = client.post(
        f"/api/v1/reviews/{det_critical_v['id']}/decision",
        headers=reviewer_hdrs,
        json={"status": "CONFIRMED", "comments": "Verified unmasked SSN"},
    )
    assert confirmed.status_code == 200
    assert confirmed.json()["review"]["status"] == "CONFIRMED"
    assert confirmed.json()["review"]["workflow_state"] == "RESOLVED"
    assert confirmed.json()["review"]["reviewed_at"] is not None

    # Re-claiming an already RESOLVED review returns 409
    reclaim_resolved = client.post(
        f"/api/v1/reviews/{det_critical_v['id']}/claim", headers=admin_hdrs
    )
    assert reclaim_resolved.status_code == 409

    # Non-critical violation CAN be marked FALSE_POSITIVE
    fp_ok = client.post(
        f"/api/v1/reviews/{non_critical_v['id']}/decision",
        headers=reviewer_hdrs,
        json={"status": "FALSE_POSITIVE", "comments": "Non-critical override"},
    )
    assert fp_ok.status_code == 200
    assert fp_ok.json()["review"]["workflow_state"] == "RESOLVED"

    # LLM contextual violation CAN be marked FALSE_POSITIVE
    llm_fp = client.post(
        f"/api/v1/reviews/{llm_v_id}/decision",
        headers=admin_hdrs,
        json={"status": "FALSE_POSITIVE", "comments": "Benign LLM note"},
    )
    assert llm_fp.status_code == 200

    # Verify AuditLog entries recorded for claim & decision
    updated_audit_detail = client.get(
        f"/api/v1/audits/calls/{critical_call_id}", headers=reviewer_hdrs
    )
    log_types = [entry["event_type"] for entry in updated_audit_detail.json()["audit_logs"]]
    assert "human_review.claimed" in log_types
    assert "human_review.decided" in log_types

    # Metrics summary & timeseries
    summary_resp = client.get("/api/v1/metrics/summary", headers=reviewer_hdrs)
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["total_calls"] == 3
    assert summary["calls_by_status"]["COMPLETED"] == 2
    assert summary["calls_by_status"]["PENDING"] == 1
    assert summary["total_audits"] == 2
    assert summary["average_risk_score"] > 0
    assert summary["total_violations"] == len(detail_body["violations"]) + 1
    assert summary["violations_by_policy"]["pii_disclosure"] >= 1
    assert summary["violations_by_policy"]["llm_contextual"] == 1
    assert summary["invariant_checks_total"] == 10
    assert summary["invariant_failures_total"] == 0
    assert summary["invariant_pass_rate"] == 1.0
    assert summary["reviews_pending"] == summary["total_violations"] - 3
    assert summary["reviews_by_status"]["CONFIRMED"] == 1
    assert summary["reviews_by_status"]["FALSE_POSITIVE"] == 2
    assert summary["outbox_published_count"] == 3

    ts_resp = client.get(
        "/api/v1/metrics/timeseries?metric_name=audit_risk_score&limit=50",
        headers=reviewer_hdrs,
    )
    assert ts_resp.status_code == 200
    assert ts_resp.json()["total"] == 2
    assert len(ts_resp.json()["items"]) == 2
    assert all(item["metric_name"] == "audit_risk_score" for item in ts_resp.json()["items"])
