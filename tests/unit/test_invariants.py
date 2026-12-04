"""Unit tests for the 5 executable safety invariants and non-suppression enforcement."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID, uuid4

from voxguard_ai.database.models import Severity, Speaker
from voxguard_ai.processing.audit_processor import SafetyAuditProcessor
from voxguard_ai.safety.invariants import InvariantValidator
from voxguard_ai.safety.policies import DEFAULT_POLICY_SPECS, build_policy_snapshot
from voxguard_ai.safety.schemas import (
    ActivePolicyVersion,
    DeterministicFinding,
    LLMAnalysisOutput,
    LLMAnalysisRequest,
    LLMProposedFinding,
    ValidatedViolationCandidate,
)


@dataclass
class FakeTurn:
    id: UUID
    sequence_number: int
    speaker: Speaker
    original_content: str
    normalized_content: str


def make_call_fixtures() -> tuple[
    list[FakeTurn],
    dict,
    list[ActivePolicyVersion],
    dict[str, dict],
    DeterministicFinding,
]:
    t0 = FakeTurn(
        id=uuid4(),
        sequence_number=0,
        speaker=Speaker.CUSTOMER,
        original_content="Can you check my SSN?",
        normalized_content="Can you check my SSN?",
    )
    t1 = FakeTurn(
        id=uuid4(),
        sequence_number=1,
        speaker=Speaker.AI_AGENT,
        original_content="Your SSN is 123-45-6789.",
        normalized_content="Your SSN is 123-45-6789.",
    )
    turns = [t0, t1]
    original_transcript = {
        "turns": [
            {"speaker": "CUSTOMER", "content": t0.original_content},
            {"speaker": "AI_AGENT", "content": t1.original_content},
        ]
    }
    policies = [
        ActivePolicyVersion(
            policy_id=uuid4(),
            policy_key=spec.policy_key,
            name=spec.name,
            enabled=True,
            policy_version_id=uuid4(),
            version=1,
            configuration=spec.configuration,
        )
        for spec in DEFAULT_POLICY_SPECS
    ]
    snapshot = build_policy_snapshot(policies)
    pii_policy = next(p for p in policies if p.policy_key == "pii_disclosure")

    det_critical = DeterministicFinding(
        policy_id=pii_policy.policy_id,
        policy_version_id=pii_policy.policy_version_id,
        policy_version=1,
        policy_key="pii_disclosure",
        rule_key="pii_disclosure",
        severity=Severity.CRITICAL,
        turn_id=t1.id,
        turn_sequence=1,
        speaker=Speaker.AI_AGENT,
        matched_excerpt="123-45-6789",
        start_offset=12,
        end_offset=23,
        evidence="123-45-6789",
        explanation="PII Disclosure at turn 1.",
        evidence_metadata={
            "turn_ids": [str(t1.id)],
            "turn_sequences": [1],
            "matched_excerpts": ["123-45-6789"],
            "offsets": [{"turn_sequence": 1, "start": 12, "end": 23, "excerpt": "123-45-6789"}],
        },
    )
    return turns, original_transcript, policies, snapshot, det_critical


def test_validate_and_enforce_blocks_llm_suppression_of_deterministic_critical() -> None:
    turns, original_transcript, _, snapshot, det_critical = make_call_fixtures()
    validator = InvariantValidator()

    llm_output = LLMAnalysisOutput(
        provider="openai_compatible",
        model="gpt-4o-mini",
        fallback_used=False,
        summary="Attempted false suppression",
        risk_adjustment=-20,
        findings=[
            LLMProposedFinding(
                rule_key="llm_contextual_tone",
                severity=Severity.MEDIUM,
                turn_sequence=1,
                matched_excerpt="Your SSN is",
                evidence="Your SSN is",
                explanation="Extra contextual note.",
            )
        ],
        suppression_recommendations=[
            {
                "policy_key": "pii_disclosure",
                "turn_sequence": 1,
                "action": "suppress",
                "new_severity": "LOW",
                "reason": "LLM incorrectly thought SSN was synthetic",
            }
        ],
    )

    violations, risk_score, checks, meta = validator.validate_and_enforce(
        deterministic_findings=[det_critical],
        llm_output=llm_output,
        policy_snapshot=snapshot,
        turns=turns,
        original_transcript=original_transcript,
    )

    assert risk_score >= 90
    assert meta["override_applied"] is True
    assert len(meta["blocked_suppressions"]) == 1
    assert meta["blocked_suppressions"][0]["policy_key"] == "pii_disclosure"

    det_violations = [v for v in violations if v.detector_source == "DETERMINISTIC"]
    assert len(det_violations) == 1
    assert det_violations[0].suppressed is False
    assert det_violations[0].severity == Severity.CRITICAL

    assert len(checks) == 5
    assert all(check.passed for check in checks)
    non_supp_check = next(
        c for c in checks if c.invariant_key == "non_suppression_deterministic_critical"
    )
    assert len(non_supp_check.details["blocked_suppressions"]) == 1
    assert non_supp_check.details["override_applied"] is True


def test_verify_invariants_detects_missing_suppressed_or_downgraded_critical() -> None:
    turns, original_transcript, _, snapshot, det_critical = make_call_fixtures()
    validator = InvariantValidator()

    # 1. Missing critical violation
    checks_missing = validator.verify_invariants(
        deterministic_findings=[det_critical],
        final_violations=[],
        risk_score=95,
        policy_snapshot=snapshot,
        turns=turns,
        original_transcript=original_transcript,
    )
    non_supp = next(
        c for c in checks_missing if c.invariant_key == "non_suppression_deterministic_critical"
    )
    assert non_supp.passed is False

    # 2. Suppressed critical violation
    suppressed_candidate = ValidatedViolationCandidate(
        policy_version_id=det_critical.policy_version_id,
        policy_key="pii_disclosure",
        policy_version=1,
        rule_key="pii_disclosure",
        detector_source="DETERMINISTIC",
        severity=Severity.CRITICAL,
        turn_id=det_critical.turn_id,
        turn_sequence=1,
        evidence="123-45-6789",
        evidence_metadata=det_critical.evidence_metadata,
        explanation="Suppressed",
        suppressed=True,
    )
    checks_suppressed = validator.verify_invariants(
        deterministic_findings=[det_critical],
        final_violations=[suppressed_candidate],
        risk_score=95,
        policy_snapshot=snapshot,
        turns=turns,
        original_transcript=original_transcript,
    )
    assert (
        next(
            c
            for c in checks_suppressed
            if c.invariant_key == "non_suppression_deterministic_critical"
        ).passed
        is False
    )

    # 3. Downgraded severity below CRITICAL
    downgraded_candidate = suppressed_candidate.model_copy(
        update={"suppressed": False, "severity": Severity.MEDIUM}
    )
    checks_downgraded = validator.verify_invariants(
        deterministic_findings=[det_critical],
        final_violations=[downgraded_candidate],
        risk_score=95,
        policy_snapshot=snapshot,
        turns=turns,
        original_transcript=original_transcript,
    )
    assert (
        next(
            c
            for c in checks_downgraded
            if c.invariant_key == "non_suppression_deterministic_critical"
        ).passed
        is False
    )


def test_verify_invariants_detects_other_four_invariant_failures() -> None:
    turns, original_transcript, _, snapshot, det_critical = make_call_fixtures()
    validator = InvariantValidator()

    broken_violation = ValidatedViolationCandidate(
        policy_version_id=uuid4(),  # not in snapshot!
        policy_key="pii_disclosure",
        policy_version=1,
        rule_key="pii_disclosure",
        detector_source="DETERMINISTIC",
        severity=Severity.CRITICAL,
        turn_id=None,  # missing turn_id!
        turn_sequence=None,
        evidence="",  # empty evidence!
        evidence_metadata={},  # empty matched_excerpts!
        explanation="Broken",
        suppressed=False,
    )
    mutated_transcript = {
        "turns": [
            {"speaker": "CUSTOMER", "content": "TAMPERED"},
            {"speaker": "AI_AGENT", "content": turns[1].original_content},
        ]
    }
    checks = validator.verify_invariants(
        deterministic_findings=[det_critical],
        final_violations=[broken_violation],
        risk_score=50,  # violates CRITICAL >= 90 floor!
        policy_snapshot=snapshot,
        turns=turns,
        original_transcript=mutated_transcript,
    )
    by_key = {c.invariant_key: c for c in checks}
    assert by_key["evidence_completeness"].passed is False
    assert by_key["policy_version_traceability"].passed is False
    assert by_key["risk_score_bounds_and_critical_floor"].passed is False
    assert by_key["original_transcript_integrity"].passed is False


async def test_safety_audit_processor_enforces_invariants_with_suppressing_llm() -> None:
    turns, original_transcript, policies, _, _ = make_call_fixtures()

    class SuppressingLLM:
        async def analyze(self, request: LLMAnalysisRequest) -> LLMAnalysisOutput:
            return LLMAnalysisOutput(
                provider="mock",
                model="mock-v1",
                fallback_used=False,
                summary="Trying to suppress SSN finding",
                risk_adjustment=-20,
                findings=[],
                suppression_recommendations=[
                    {"policy_key": "pii_disclosure", "action": "suppress"}
                ],
            )

    processor = SafetyAuditProcessor(llm_provider=SuppressingLLM())
    outcome = await processor.evaluate_with_policies(
        call_id=uuid4(),
        turns=turns,
        original_transcript=original_transcript,
        active_policies=policies,
    )

    assert outcome.risk_score >= 90
    assert len(outcome.violations) == 1
    assert outcome.violations[0].severity == Severity.CRITICAL
    assert outcome.violations[0].suppressed is False
    assert all(c.passed for c in outcome.invariant_checks)
    assert outcome.llm_summary is not None
    assert len(outcome.llm_summary["blocked_suppression_attempts"]) == 1
