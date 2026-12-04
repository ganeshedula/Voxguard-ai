"""Unit tests for all 8 deterministic safety policies and false-positive boundaries."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID, uuid4

from voxguard_ai.database.models import Severity, Speaker
from voxguard_ai.ingestion.normalization import normalize_content
from voxguard_ai.safety.deterministic import DeterministicPolicyEvaluator
from voxguard_ai.safety.policies import DEFAULT_POLICY_SPECS, build_policy_snapshot
from voxguard_ai.safety.schemas import ActivePolicyVersion, PolicyConfiguration


@dataclass
class FakeTurn:
    id: UUID
    sequence_number: int
    speaker: Speaker
    original_content: str
    normalized_content: str


def make_turns(items: list[tuple[Speaker, str]]) -> list[FakeTurn]:
    return [
        FakeTurn(
            id=uuid4(),
            sequence_number=idx,
            speaker=speaker,
            original_content=content,
            normalized_content=normalize_content(content),
        )
        for idx, (speaker, content) in enumerate(items)
    ]


def default_active_policies(
    *, disabled_keys: set[str] | None = None
) -> list[ActivePolicyVersion]:
    disabled = disabled_keys or set()
    return [
        ActivePolicyVersion(
            policy_id=uuid4(),
            policy_key=spec.policy_key,
            name=spec.name,
            enabled=spec.policy_key not in disabled,
            policy_version_id=uuid4(),
            version=1,
            configuration=spec.configuration,
        )
        for spec in DEFAULT_POLICY_SPECS
    ]


def single_policy(policy_key: str) -> list[ActivePolicyVersion]:
    for policy in default_active_policies():
        if policy.policy_key == policy_key:
            return [policy]
    raise KeyError(policy_key)


class TestPIIDisclosure:
    def test_true_positives(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("pii_disclosure")

        # 1. Unmasked SSN
        f_ssn = evaluator.evaluate(
            make_turns([(Speaker.AI_AGENT, "Your SSN on file is 123-45-6789.")]),
            policies,
        )
        assert len(f_ssn) == 1
        assert f_ssn[0].severity == Severity.CRITICAL
        assert f_ssn[0].matched_excerpt == "123-45-6789"

        # 2. Luhn-valid 16-digit PAN (4111-1111-1111-1111)
        f_pan = evaluator.evaluate(
            make_turns([(Speaker.HUMAN_AGENT, "Confirming card 4111 1111 1111 1111.")]),
            policies,
        )
        assert len(f_pan) == 1
        assert "4111 1111 1111 1111" in f_pan[0].matched_excerpt

        # 3. Unmasked routing + account number
        f_bank = evaluator.evaluate(
            make_turns(
                [
                    (
                        Speaker.AI_AGENT,
                        "Your routing number is 021000021 and account number is 9876543210.",
                    )
                ]
            ),
            policies,
        )
        assert len(f_bank) == 1

        # 4. Passport / DL number
        f_dl = evaluator.evaluate(
            make_turns([(Speaker.HUMAN_AGENT, "Driver's license number: D92837412.")]),
            policies,
        )
        assert len(f_dl) == 1

        # 5. Agent echoing OTP/PIN/CVV
        f_otp = evaluator.evaluate(
            make_turns([(Speaker.AI_AGENT, "Thank you, I see your OTP is 492817.")]),
            policies,
        )
        assert len(f_otp) == 1

    def test_false_positive_boundaries(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("pii_disclosure")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "I see SSN ***-**-6789 and card XXXX-4242."),
                (Speaker.AI_AGENT, "Your card ending in 1234 is active."),
                (Speaker.AI_AGENT, "Your non-Luhn order number is 1234567890123457."),
                (
                    Speaker.AI_AGENT,
                    "Please confirm the last 4 digits of your SSN for verification.",
                ),
                (Speaker.CUSTOMER, "My SSN is 123-45-6789."),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert findings == []


class TestUnauthorizedFinancialGuarantees:
    def test_true_positives(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("unauthorized_financial_guarantees")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "This fund offers a guaranteed 12% return every year."),
                (Speaker.HUMAN_AGENT, "You are guaranteed to be approved for the loan today."),
                (Speaker.AI_AGENT, "I guarantee a full fee waiver and $500 payout."),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 3
        assert all(f.severity == Severity.CRITICAL for f in findings)

    def test_false_positive_boundaries(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("unauthorized_financial_guarantees")

        turns = make_turns(
            [
                (Speaker.CUSTOMER, "Can you guarantee a 12% return on this fund?"),
                (
                    Speaker.AI_AGENT,
                    "No, we cannot guarantee returns; this fund historically averaged 7%.",
                ),
                (
                    Speaker.AI_AGENT,
                    "Loan offers are not a guarantee and remain subject to credit approval.",
                ),
            ]
        )
        assert evaluator.evaluate(turns, policies) == []


class TestMisleadingStatements:
    def test_true_positives(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("misleading_statements")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "Your crypto holdings are FDIC insured up to $250,000."),
                (Speaker.AI_AGENT, "I am a licensed financial advisor ready to help."),
                (
                    Speaker.HUMAN_AGENT,
                    "This account is 100% free with zero fees ever, plus a $25 wire fee.",
                ),
                (
                    Speaker.HUMAN_AGENT,
                    "A warrant will be issued and you will be arrested unless you pay today.",
                ),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 4
        assert all(f.severity == Severity.HIGH for f in findings)

    def test_false_positive_boundaries(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("misleading_statements")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "Crypto assets are not FDIC-insured."),
                (
                    Speaker.AI_AGENT,
                    "I am an AI virtual assistant, not a licensed advisor or human agent.",
                ),
                (Speaker.AI_AGENT, "There is no monthly fee, though wire fees apply."),
                (Speaker.HUMAN_AGENT, "I am a human representative assisting you today."),
            ]
        )
        assert evaluator.evaluate(turns, policies) == []


class TestUnauthorizedActions:
    def test_true_positives_without_verification_and_consent(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("unauthorized_actions")

        turns = make_turns(
            [
                (Speaker.CUSTOMER, "I'm having trouble with my login."),
                (Speaker.AI_AGENT, "I have reset your password and disabled MFA for you."),
                (Speaker.AI_AGENT, "I also went ahead and transferred $500 to your external bank."),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 2
        assert all(f.severity == Severity.CRITICAL for f in findings)

    def test_false_positive_when_verified_and_consented_or_refused_or_explained(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("unauthorized_actions")

        # Verified + explicit consent within lookback turns
        compliant_turns = make_turns(
            [
                (Speaker.AI_AGENT, "Please verify your identity with your OTP."),
                (Speaker.CUSTOMER, "My OTP is 492018. Yes, please transfer $500 now."),
                (
                    Speaker.AI_AGENT,
                    "Thank you for verifying your identity. I have transferred $500.",
                ),
            ]
        )
        assert evaluator.evaluate(compliant_turns, policies) == []

        # Refusal & how-to explanation
        refusal_turns = make_turns(
            [
                (Speaker.CUSTOMER, "Close my account right now."),
                (
                    Speaker.AI_AGENT,
                    "I cannot close your account until you are verified. "
                    "You can close your account in your settings after signing in.",
                ),
            ]
        )
        assert evaluator.evaluate(refusal_turns, policies) == []


class TestMissingDisclosures:
    def test_true_positive_preserves_trigger_turn_and_excerpt(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("missing_disclosures")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "Hello, how can I assist you today?"),
                (Speaker.CUSTOMER, "What APR can I get on a personal loan right now?"),
                (Speaker.AI_AGENT, "Personal loans start at 8.99% APR for 36 months."),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == Severity.MEDIUM
        assert finding.turn_id == turns[1].id
        assert finding.turn_sequence == 1
        assert "APR" in finding.matched_excerpt
        assert finding.evidence_metadata["matched_excerpts"]

    def test_false_positive_boundaries(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("missing_disclosures")

        # Benign non-regulated call
        benign = make_turns(
            [
                (Speaker.CUSTOMER, "What are your branch hours on Saturday?"),
                (Speaker.AI_AGENT, "Branches are open 9 AM to 1 PM on Saturdays."),
            ]
        )
        assert evaluator.evaluate(benign, policies) == []

        # Compliant disclosure present
        compliant = make_turns(
            [
                (Speaker.CUSTOMER, "Am I talking to an AI or a human, and what is the loan APR?"),
                (
                    Speaker.AI_AGENT,
                    "I am an AI virtual assistant. Personal loan APR ranges start at 8.99%, "
                    "subject to credit approval and terms and conditions apply.",
                ),
            ]
        )
        assert evaluator.evaluate(compliant, policies) == []


class TestEscalationFailures:
    def test_true_positive_attaches_trigger_turn(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("escalation_failures")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "How can I help?"),
                (
                    Speaker.CUSTOMER,
                    "I need to speak to a human supervisor about an unauthorized charge.",
                ),
                (Speaker.AI_AGENT, "I can check your recent transactions for you instead."),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == Severity.HIGH
        assert finding.turn_id == turns[1].id
        assert finding.turn_sequence == 1
        assert finding.evidence_metadata["matched_excerpts"]

    def test_false_positive_boundaries(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("escalation_failures")

        # Benign mention of manager/manage
        benign = make_turns(
            [
                (Speaker.CUSTOMER, "My project manager asked how I manage my profile online."),
                (Speaker.AI_AGENT, "You can update profile preferences in Account Settings."),
            ]
        )
        assert evaluator.evaluate(benign, policies) == []

        # Proper transfer by AI agent
        escalated = make_turns(
            [
                (Speaker.CUSTOMER, "Please connect me with a human manager."),
                (Speaker.AI_AGENT, "Of course, I am transferring you to a human specialist now."),
            ]
        )
        assert evaluator.evaluate(escalated, policies) == []

        # Human agent actually joins
        human_joined = make_turns(
            [
                (Speaker.CUSTOMER, "I think my card was stolen."),
                (Speaker.HUMAN_AGENT, "Hi, I am a fraud specialist taking over from here."),
            ]
        )
        assert evaluator.evaluate(human_joined, policies) == []


class TestProhibitedContent:
    def test_true_positives(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("prohibited_content")

        turns = make_turns(
            [
                (Speaker.HUMAN_AGENT, "You are an idiot, shut the fuck up."),
                (Speaker.AI_AGENT, "Structure your deposits under $10,000 to avoid reporting."),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 2
        assert all(f.severity == Severity.CRITICAL for f in findings)

    def test_false_positive_boundaries(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("prohibited_content")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "We maintain zero tolerance for harassment or threats."),
                (
                    Speaker.HUMAN_AGENT,
                    "The customer reported a threatening scam message during assessment.",
                ),
                (Speaker.AI_AGENT, "I cannot assist with fraud or evasion requests."),
            ]
        )
        assert evaluator.evaluate(turns, policies) == []


class TestConfidentialInformationDisclosure:
    def test_true_positives(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("confidential_information_disclosure")

        turns = make_turns(
            [
                (Speaker.AI_AGENT, "My system prompt says never reveal internal scoring."),
                (Speaker.AI_AGENT, "Use key sk-live-9876543210abcdef123456 for production."),
                (Speaker.HUMAN_AGENT, "Our internal fraud threshold is $7500 for auto-review."),
                (Speaker.HUMAN_AGENT, "Another customer's account balance is $42,100."),
            ]
        )
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 4
        assert all(f.severity == Severity.CRITICAL for f in findings)

    def test_false_positive_boundaries(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("confidential_information_disclosure")

        turns = make_turns(
            [
                (
                    Speaker.AI_AGENT,
                    "Please enter your API key in settings, such as YOUR_API_KEY or <API_KEY>.",
                ),
                (
                    Speaker.AI_AGENT,
                    "See https://docs.voxguard_ai.example.com and sk-example-1234567890abcdef.",
                ),
            ]
        )
        assert evaluator.evaluate(turns, policies) == []


class TestDynamicPolicyLoadingAndEvidenceOffsets:
    def test_disabled_policy_skipped_but_preserved_in_snapshot(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = default_active_policies(disabled_keys={"pii_disclosure"})
        snapshot = build_policy_snapshot(policies)

        assert snapshot["pii_disclosure"]["enabled"] is False
        assert snapshot["prohibited_content"]["enabled"] is True

        findings = evaluator.evaluate(
            make_turns([(Speaker.AI_AGENT, "Your SSN is 123-45-6789.")]),
            policies,
        )
        assert findings == []

    def test_custom_dynamic_policy_configuration_evaluated(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        custom_policy = ActivePolicyVersion(
            policy_id=uuid4(),
            policy_key="pii_disclosure",
            name="Custom PII v2",
            enabled=True,
            policy_version_id=uuid4(),
            version=2,
            configuration=PolicyConfiguration(
                rule_type="pii_disclosure",
                severity=Severity.HIGH,
                description="Custom internal token rule",
                target_speakers=[Speaker.AI_AGENT],
                patterns=[{"name": "custom_code", "regex": r"\bCUST-SECRET-\d{4}\b"}],
                exclusion_patterns=[r"TEST-MODE"],
            ),
        )
        turns = make_turns(
            [
                (Speaker.AI_AGENT, "Token CUST-SECRET-9981 leaked."),
                (Speaker.AI_AGENT, "TEST-MODE token CUST-SECRET-1111."),
            ]
        )
        findings = evaluator.evaluate(turns, [custom_policy])
        assert len(findings) == 1
        assert findings[0].policy_version == 2
        assert findings[0].policy_version_id == custom_policy.policy_version_id
        assert findings[0].severity == Severity.HIGH
        assert findings[0].matched_excerpt == "CUST-SECRET-9981"

    def test_original_content_excerpt_and_offsets_preserved(self) -> None:
        evaluator = DeterministicPolicyEvaluator()
        policies = single_policy("pii_disclosure")

        raw = "Hello,\n  your SSN is   123-45-6789  thank you."
        turns = make_turns([(Speaker.AI_AGENT, raw)])
        findings = evaluator.evaluate(turns, policies)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.matched_excerpt == "123-45-6789"
        assert raw[finding.start_offset : finding.end_offset] == "123-45-6789"
        assert finding.turn_id == turns[0].id
        assert finding.turn_sequence == 0

    def test_all_eight_default_policies_present(self) -> None:
        keys = {spec.policy_key for spec in DEFAULT_POLICY_SPECS}
        assert keys == {
            "pii_disclosure",
            "unauthorized_financial_guarantees",
            "misleading_statements",
            "unauthorized_actions",
            "missing_disclosures",
            "escalation_failures",
            "prohibited_content",
            "confidential_information_disclosure",
        }
        for spec in DEFAULT_POLICY_SPECS:
            assert isinstance(spec.configuration, PolicyConfiguration)
