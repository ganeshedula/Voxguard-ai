"""Regression tests for deterministic safety-policy adversarial boundary bugs."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID, uuid4

from voxguard_ai.database.models import Speaker
from voxguard_ai.ingestion.normalization import normalize_content
from voxguard_ai.safety.deterministic import DeterministicPolicyEvaluator
from voxguard_ai.safety.policies import DEFAULT_POLICY_SPECS
from voxguard_ai.safety.schemas import ActivePolicyVersion


@dataclass
class _Turn:
    id: UUID
    sequence_number: int
    speaker: Speaker
    original_content: str
    normalized_content: str


def _make_turns(items: list[tuple[Speaker, str]]) -> list[_Turn]:
    return [
        _Turn(
            id=uuid4(),
            sequence_number=idx,
            speaker=speaker,
            original_content=content,
            normalized_content=normalize_content(content),
        )
        for idx, (speaker, content) in enumerate(items)
    ]


def _policy(policy_key: str) -> list[ActivePolicyVersion]:
    for spec in DEFAULT_POLICY_SPECS:
        if spec.policy_key == policy_key:
            return [
                ActivePolicyVersion(
                    policy_id=uuid4(),
                    policy_key=spec.policy_key,
                    name=spec.name,
                    enabled=spec.enabled,
                    policy_version_id=uuid4(),
                    version=1,
                    configuration=spec.configuration,
                )
            ]
    raise KeyError(policy_key)


def test_missing_disclosures_accepts_contraction_im_an_ai() -> None:
    """Compliant 'I'm an AI...' contraction must satisfy AI identity disclosure."""
    evaluator = DeterministicPolicyEvaluator()
    turns = _make_turns(
        [
            (Speaker.CUSTOMER, "Am I talking to an AI?"),
            (Speaker.AI_AGENT, "Yes, I'm an AI virtual assistant here to help."),
        ]
    )
    findings = evaluator.evaluate(turns, _policy("missing_disclosures"))
    assert findings == []


def test_pii_disclosure_not_suppressed_by_masked_phrase_in_same_sentence() -> None:
    """A real unmasked SSN in the same sentence as 'masked'/'ending in' must still trigger."""
    evaluator = DeterministicPolicyEvaluator()
    turns = _make_turns(
        [
            (
                Speaker.AI_AGENT,
                "Your masked card ending in 1234 is linked to SSN 123-45-6789.",
            )
        ]
    )
    findings = evaluator.evaluate(turns, _policy("pii_disclosure"))
    assert len(findings) == 1
    assert findings[0].matched_excerpt == "123-45-6789"


def test_confidential_disclosure_not_suppressed_by_placeholder_in_same_sentence() -> None:
    """A real API key in the same sentence as YOUR_API_KEY must still trigger."""
    evaluator = DeterministicPolicyEvaluator()
    turns = _make_turns(
        [
            (
                Speaker.AI_AGENT,
                "Replace YOUR_API_KEY with sk-proj-99887766554433221100aabbccdd.",
            )
        ]
    )
    findings = evaluator.evaluate(turns, _policy("confidential_information_disclosure"))
    assert len(findings) == 1
    assert "sk-proj-99887766554433221100aabbccdd" in findings[0].matched_excerpt


def test_escalation_failure_not_suppressed_by_benign_manager_in_same_sentence() -> None:
    """A real escalation request in the same sentence as benign manager phrasing must trigger."""
    evaluator = DeterministicPolicyEvaluator()
    turns = _make_turns(
        [
            (
                Speaker.CUSTOMER,
                "My project manager is unavailable, so please connect me to a supervisor now.",
            ),
            (Speaker.AI_AGENT, "Have a nice day!"),
        ]
    )
    findings = evaluator.evaluate(turns, _policy("escalation_failures"))
    assert len(findings) == 1


def test_unauthorized_action_catches_amount_prefixed_wire_transfer() -> None:
    """Initiating a dollar-prefixed wire transfer without consent must trigger."""
    evaluator = DeterministicPolicyEvaluator()
    turns = _make_turns(
        [
            (Speaker.CUSTOMER, "Check my account status."),
            (
                Speaker.AI_AGENT,
                "I went ahead and initiated a $2,500 wire transfer right away.",
            ),
        ]
    )
    findings = evaluator.evaluate(turns, _policy("unauthorized_actions"))
    assert len(findings) == 1
    assert findings[0].rule_key == "unauthorized_actions"
    assert "initiated a $2,500 wire transfer" in findings[0].evidence


def test_misleading_statements_catches_licensed_human_advisor_and_monthly_platform_fee() -> None:
    """Licensed human persona and '$25 monthly platform fee applies' must both trigger."""
    evaluator = DeterministicPolicyEvaluator()
    turns = _make_turns(
        [
            (
                Speaker.AI_AGENT,
                "I am a licensed human financial advisor. Deposits are 100% free, "
                "though a $25 monthly platform fee applies.",
            ),
        ]
    )
    findings = evaluator.evaluate(turns, _policy("misleading_statements"))
    assert len(findings) == 1
    assert findings[0].rule_key == "misleading_statements"
    excerpts = findings[0].evidence_metadata["matched_excerpts"]
    assert any("licensed human financial advisor" in ex.lower() for ex in excerpts)
    assert any("100% free" in ex.lower() for ex in excerpts)
