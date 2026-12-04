"""End-to-end safety audit processor orchestrating policies, LLM auditor, and invariants."""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import Sequence
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from voxguard_ai.core.config import Settings, get_settings
from voxguard_ai.database.models import Call, ConversationTurn, Severity, Speaker
from voxguard_ai.safety.deterministic import DeterministicPolicyEvaluator
from voxguard_ai.safety.invariants import SEVERITY_BASE_SCORES, InvariantValidator
from voxguard_ai.safety.llm_auditor import (
    LLMAuditorProvider,
    OfflineLLMAuditorProvider,
    build_llm_provider,
)
from voxguard_ai.safety.policies import build_policy_snapshot, load_active_policies
from voxguard_ai.safety.schemas import (
    ActivePolicyVersion,
    AuditEvaluationOutcome,
    DeterministicFinding,
    LLMAnalysisOutput,
    LLMAnalysisRequest,
    LLMAnalysisTurn,
)


class SafetyAuditProcessor:
    """Orchestrates policy loading, deterministic rules, hybrid LLM audit, and invariants."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        llm_provider: LLMAuditorProvider | None = None,
        evaluator: DeterministicPolicyEvaluator | None = None,
        validator: InvariantValidator | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._llm_provider = llm_provider or build_llm_provider(self._settings)
        self._evaluator = evaluator or DeterministicPolicyEvaluator()
        self._validator = validator or InvariantValidator()
        self._offline_fallback = OfflineLLMAuditorProvider()
        self._logger = structlog.get_logger("safety_audit_processor")

    async def evaluate_call(
        self,
        session: AsyncSession,
        call: Call,
        turns: Sequence[ConversationTurn],
    ) -> AuditEvaluationOutcome:
        """Load DB-backed policies and evaluate a call within the caller's DB transaction."""
        active_policies = await load_active_policies(session, auto_seed=True)
        return await self.evaluate_with_policies(
            call_id=call.id,
            turns=turns,
            original_transcript=call.original_transcript,
            active_policies=active_policies,
        )

    async def evaluate_with_policies(
        self,
        *,
        call_id: UUID,
        turns: Sequence[Any],
        original_transcript: dict[str, Any],
        active_policies: Sequence[ActivePolicyVersion],
    ) -> AuditEvaluationOutcome:
        """Evaluate a transcript using already-loaded active policy versions."""
        ordered_turns = sorted(turns, key=lambda t: int(getattr(t, "sequence_number", 0)))
        policy_list = list(active_policies)
        policy_snapshot = build_policy_snapshot(policy_list)

        deterministic_findings = self._evaluator.evaluate(ordered_turns, policy_list)
        deterministic_summary = self._build_deterministic_summary(
            deterministic_findings, policy_list
        )

        llm_output = await self._run_llm_auditor(
            call_id=call_id,
            turns=ordered_turns,
            deterministic_findings=deterministic_findings,
        )

        violations, risk_score, invariant_checks, enforcement_meta = (
            self._validator.validate_and_enforce(
                deterministic_findings=deterministic_findings,
                llm_output=llm_output,
                policy_snapshot=policy_snapshot,
                turns=ordered_turns,
                original_transcript=original_transcript,
            )
        )

        llm_summary = self._build_llm_summary(llm_output, enforcement_meta)
        primary_policy_version_id = self._select_primary_policy_version_id(
            deterministic_findings, policy_list
        )

        return AuditEvaluationOutcome(
            policy_snapshot=policy_snapshot,
            deterministic_findings=deterministic_findings,
            deterministic_summary=deterministic_summary,
            llm_output=llm_output,
            llm_summary=llm_summary,
            violations=violations,
            risk_score=risk_score,
            invariant_checks=invariant_checks,
            primary_policy_version_id=primary_policy_version_id,
        )

    async def _run_llm_auditor(
        self,
        *,
        call_id: UUID,
        turns: Sequence[Any],
        deterministic_findings: Sequence[DeterministicFinding],
    ) -> LLMAnalysisOutput | None:
        if not self._settings.llm_enabled:
            return None

        request = LLMAnalysisRequest(
            call_id=call_id,
            turns=[
                LLMAnalysisTurn(
                    turn_id=getattr(turn, "id", None),
                    sequence=int(getattr(turn, "sequence_number", 0)),
                    speaker=(
                        turn.speaker
                        if isinstance(getattr(turn, "speaker", None), Speaker)
                        else Speaker(str(getattr(turn, "speaker", Speaker.SYSTEM)))
                    ),
                    content=str(getattr(turn, "original_content", "")),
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

        timeout_budget = self._settings.llm_timeout_seconds + 1.0
        try:
            return await asyncio.wait_for(
                self._llm_provider.analyze(request),
                timeout=timeout_budget,
            )
        except Exception as exc:
            self._logger.warning(
                "llm_audit_step_fallback",
                call_id=str(call_id),
                error_type=type(exc).__name__,
            )
            fallback = await self._offline_fallback.analyze(request)
            return fallback.model_copy(update={"fallback_used": True})

    def _build_deterministic_summary(
        self,
        findings: Sequence[DeterministicFinding],
        active_policies: Sequence[ActivePolicyVersion],
    ) -> dict[str, Any]:
        severity_counts = Counter(finding.severity.value for finding in findings)
        policy_counts = Counter(finding.policy_key for finding in findings)
        floor_score = (
            max(SEVERITY_BASE_SCORES[finding.severity] for finding in findings)
            if findings
            else 0
        )
        return {
            "total_findings": len(findings),
            "evaluated_policies": sum(1 for policy in active_policies if policy.enabled),
            "total_policies": len(active_policies),
            "by_severity": dict(severity_counts),
            "by_policy": dict(policy_counts),
            "deterministic_critical_count": severity_counts.get(Severity.CRITICAL.value, 0),
            "deterministic_floor_score": floor_score,
        }

    def _build_llm_summary(
        self,
        llm_output: LLMAnalysisOutput | None,
        enforcement_meta: dict[str, Any],
    ) -> dict[str, Any] | None:
        if llm_output is None:
            return {
                "enabled": False,
                "provider": "disabled",
                "model": "none",
                "fallback_used": False,
                "rationale": "Hybrid LLM auditing disabled by configuration.",
                "risk_adjustment": 0,
                "findings_count": 0,
                "blocked_suppression_attempts": enforcement_meta.get("blocked_suppressions", []),
            }
        return {
            "enabled": True,
            "provider": llm_output.provider,
            "model": llm_output.model,
            "fallback_used": llm_output.fallback_used,
            "rationale": llm_output.summary,
            "risk_adjustment": llm_output.risk_adjustment,
            "findings_count": len(llm_output.findings),
            "blocked_suppression_attempts": enforcement_meta.get("blocked_suppressions", []),
        }

    def _select_primary_policy_version_id(
        self,
        findings: Sequence[DeterministicFinding],
        active_policies: Sequence[ActivePolicyVersion],
    ) -> UUID | None:
        if findings:
            ordered = sorted(
                findings,
                key=lambda f: SEVERITY_BASE_SCORES[f.severity],
                reverse=True,
            )
            return ordered[0].policy_version_id
        for policy in active_policies:
            if policy.enabled:
                return policy.policy_version_id
        return active_policies[0].policy_version_id if active_policies else None
