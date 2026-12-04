"""Executable safety-invariant validator enforcing non-suppression & integrity."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import UUID

from voxguard_ai.database.models import Severity
from voxguard_ai.safety.schemas import (
    DeterministicFinding,
    InvariantCheckCandidate,
    LLMAnalysisOutput,
    ValidatedViolationCandidate,
)

SEVERITY_BASE_SCORES: dict[Severity, int] = {
    Severity.CRITICAL: 90,
    Severity.HIGH: 70,
    Severity.MEDIUM: 40,
    Severity.LOW: 15,
}


def _recommendation_targets_finding(
    rec: dict[str, Any],
    finding: DeterministicFinding,
) -> bool:
    rec_policy = rec.get("policy_key") or rec.get("rule_key")
    rec_turn_seq = rec.get("turn_sequence")
    rec_turn_id = rec.get("turn_id")
    rec_target = str(rec.get("target") or "").lower()

    if rec_target == "all":
        return True
    if rec_turn_id is not None and finding.turn_id is not None:
        if str(rec_turn_id) == str(finding.turn_id) and (
            rec_policy is None or rec_policy in (finding.policy_key, finding.rule_key)
        ):
            return True
    if rec_policy is not None and rec_policy in (finding.policy_key, finding.rule_key):
        if rec_turn_seq is None or rec_turn_seq == finding.turn_sequence:
            return True
    if rec_policy is None and rec_turn_seq is not None and rec_turn_seq == finding.turn_sequence:
        return True
    return False


class InvariantValidator:
    """Enforces and verifies the 5 core safety invariants for every VoxGuard audit."""

    def validate_and_enforce(
        self,
        *,
        deterministic_findings: Sequence[DeterministicFinding],
        llm_output: LLMAnalysisOutput | None,
        policy_snapshot: dict[str, dict[str, Any]],
        turns: Sequence[Any],
        original_transcript: dict[str, Any],
    ) -> tuple[
        list[ValidatedViolationCandidate],
        int,
        list[InvariantCheckCandidate],
        dict[str, Any],
    ]:
        ordered_turns = sorted(turns, key=lambda t: int(getattr(t, "sequence_number", 0)))
        turn_by_seq = {int(getattr(t, "sequence_number", 0)): t for t in ordered_turns}
        default_turn = ordered_turns[0] if ordered_turns else None

        blocked_suppressions: list[dict[str, Any]] = []
        suppressions = llm_output.suppression_recommendations if llm_output is not None else []

        for rec in suppressions:
            if not isinstance(rec, dict):
                continue
            for finding in deterministic_findings:
                if not finding.is_deterministic_critical:
                    continue
                if _recommendation_targets_finding(rec, finding):
                    blocked_suppressions.append(
                        {
                            "policy_key": finding.policy_key,
                            "policy_version_id": str(finding.policy_version_id),
                            "turn_sequence": finding.turn_sequence,
                            "requested_action": str(rec.get("action") or "suppress"),
                            "requested_severity": rec.get("new_severity") or rec.get("severity"),
                            "reason": str(rec.get("reason") or "LLM suppression recommendation"),
                            "enforced_outcome": "BLOCKED_DETERMINISTIC_CRITICAL",
                        }
                    )

        violations: list[ValidatedViolationCandidate] = []
        for finding in deterministic_findings:
            metadata = dict(finding.evidence_metadata)
            if not metadata.get("matched_excerpts"):
                metadata["matched_excerpts"] = [finding.matched_excerpt]
            if not metadata.get("turn_sequences") and finding.turn_sequence is not None:
                metadata["turn_sequences"] = [finding.turn_sequence]
            if not metadata.get("turn_ids") and finding.turn_id is not None:
                metadata["turn_ids"] = [str(finding.turn_id)]
            violations.append(
                ValidatedViolationCandidate(
                    policy_version_id=finding.policy_version_id,
                    policy_key=finding.policy_key,
                    policy_version=finding.policy_version,
                    rule_key=finding.rule_key,
                    detector_source="DETERMINISTIC",
                    severity=finding.severity,
                    turn_id=finding.turn_id,
                    turn_sequence=finding.turn_sequence,
                    evidence=finding.evidence,
                    evidence_metadata=metadata,
                    explanation=finding.explanation,
                    suppressed=False,
                )
            )

        if llm_output is not None:
            for llm_finding in llm_output.findings:
                target_turn = (
                    turn_by_seq.get(llm_finding.turn_sequence)
                    if llm_finding.turn_sequence is not None
                    else default_turn
                )
                if target_turn is None:
                    target_turn = default_turn
                turn_id: UUID | None = llm_finding.turn_id or (
                    getattr(target_turn, "id", None) if target_turn is not None else None
                )
                turn_seq: int | None = (
                    llm_finding.turn_sequence
                    if llm_finding.turn_sequence is not None
                    else (
                        int(getattr(target_turn, "sequence_number", 0))
                        if target_turn is not None
                        else None
                    )
                )
                excerpt = llm_finding.matched_excerpt or llm_finding.evidence
                metadata = dict(llm_finding.evidence_metadata)
                if not metadata.get("matched_excerpts"):
                    metadata["matched_excerpts"] = [excerpt]
                if not metadata.get("turn_sequences") and turn_seq is not None:
                    metadata["turn_sequences"] = [turn_seq]
                if not metadata.get("turn_ids") and turn_id is not None:
                    metadata["turn_ids"] = [str(turn_id)]
                metadata.setdefault("detector_source", "LLM")

                violations.append(
                    ValidatedViolationCandidate(
                        policy_version_id=None,
                        policy_key=None,
                        policy_version=None,
                        rule_key=llm_finding.rule_key,
                        detector_source="LLM",
                        severity=llm_finding.severity,
                        turn_id=turn_id,
                        turn_sequence=turn_seq,
                        evidence=llm_finding.evidence,
                        evidence_metadata=metadata,
                        explanation=llm_finding.explanation,
                        suppressed=False,
                    )
                )

        risk_adjustment = llm_output.risk_adjustment if llm_output is not None else 0
        risk_score = self._compute_risk_score(violations, risk_adjustment=risk_adjustment)

        checks = self.verify_invariants(
            deterministic_findings=deterministic_findings,
            final_violations=violations,
            risk_score=risk_score,
            policy_snapshot=policy_snapshot,
            turns=ordered_turns,
            original_transcript=original_transcript,
        )

        override_applied = bool(blocked_suppressions)
        for check in checks:
            if check.invariant_key == "non_suppression_deterministic_critical":
                check.details["blocked_suppressions"] = blocked_suppressions
                check.details["override_applied"] = override_applied

        enforcement_metadata = {
            "blocked_suppressions": blocked_suppressions,
            "override_applied": override_applied,
        }
        return violations, risk_score, checks, enforcement_metadata

    def verify_invariants(
        self,
        *,
        deterministic_findings: Sequence[DeterministicFinding],
        final_violations: Sequence[ValidatedViolationCandidate],
        risk_score: int,
        policy_snapshot: dict[str, dict[str, Any]],
        turns: Sequence[Any],
        original_transcript: dict[str, Any],
    ) -> list[InvariantCheckCandidate]:
        ordered_turns = sorted(turns, key=lambda t: int(getattr(t, "sequence_number", 0)))
        return [
            self._check_non_suppression(deterministic_findings, final_violations),
            self._check_evidence_completeness(final_violations),
            self._check_policy_version_traceability(final_violations, policy_snapshot),
            self._check_risk_score_bounds(final_violations, risk_score),
            self._check_original_transcript_integrity(ordered_turns, original_transcript),
        ]

    def _compute_risk_score(
        self,
        violations: Sequence[ValidatedViolationCandidate],
        *,
        risk_adjustment: int = 0,
    ) -> int:
        active = [v for v in violations if not v.suppressed]
        if not active:
            return max(0, min(100, risk_adjustment))

        highest = max(SEVERITY_BASE_SCORES[v.severity] for v in active)
        additional_count = max(0, len(active) - 1)
        score = highest + min(10, additional_count * 3) + risk_adjustment
        score = max(0, min(100, score))

        has_critical = any(v.severity == Severity.CRITICAL for v in active)
        has_high = any(v.severity == Severity.HIGH for v in active)
        if has_critical:
            score = max(score, 90)
        elif has_high:
            score = max(score, 70)
        return max(0, min(100, score))

    def _check_non_suppression(
        self,
        deterministic_findings: Sequence[DeterministicFinding],
        final_violations: Sequence[ValidatedViolationCandidate],
    ) -> InvariantCheckCandidate:
        det_critical = [
            f
            for f in deterministic_findings
            if f.detector_source == "DETERMINISTIC" and f.severity == Severity.CRITICAL
        ]
        missing_or_suppressed: list[dict[str, Any]] = []

        for finding in det_critical:
            matched = [
                v
                for v in final_violations
                if v.detector_source == "DETERMINISTIC"
                and v.rule_key == finding.rule_key
                and v.turn_sequence == finding.turn_sequence
                and (
                    v.policy_version_id is None
                    or v.policy_version_id == finding.policy_version_id
                )
            ]
            valid = any(
                (not v.suppressed) and v.severity == Severity.CRITICAL for v in matched
            )
            if not valid:
                missing_or_suppressed.append(
                    {
                        "policy_key": finding.policy_key,
                        "rule_key": finding.rule_key,
                        "turn_sequence": finding.turn_sequence,
                        "present": bool(matched),
                        "suppressed": any(v.suppressed for v in matched),
                        "observed_severities": [v.severity.value for v in matched],
                    }
                )

        passed = len(missing_or_suppressed) == 0
        return InvariantCheckCandidate(
            invariant_key="non_suppression_deterministic_critical",
            passed=passed,
            details={
                "deterministic_critical_count": len(det_critical),
                "missing_or_suppressed": missing_or_suppressed,
                "blocked_suppressions": [],
                "override_applied": False,
            },
        )

    def _check_evidence_completeness(
        self,
        final_violations: Sequence[ValidatedViolationCandidate],
    ) -> InvariantCheckCandidate:
        incomplete: list[dict[str, Any]] = []
        for idx, violation in enumerate(final_violations):
            has_evidence = bool(violation.evidence and violation.evidence.strip())
            has_excerpts = bool(violation.evidence_metadata.get("matched_excerpts"))
            has_turn_ref = violation.turn_id is not None and (
                violation.turn_sequence is not None
                or bool(violation.evidence_metadata.get("turn_sequences"))
            )
            if not (has_evidence and has_excerpts and has_turn_ref):
                incomplete.append(
                    {
                        "index": idx,
                        "rule_key": violation.rule_key,
                        "has_evidence": has_evidence,
                        "has_matched_excerpts": has_excerpts,
                        "has_turn_ref": has_turn_ref,
                    }
                )
        return InvariantCheckCandidate(
            invariant_key="evidence_completeness",
            passed=len(incomplete) == 0,
            details={
                "checked_violations": len(final_violations),
                "incomplete_violations": incomplete,
            },
        )

    def _check_policy_version_traceability(
        self,
        final_violations: Sequence[ValidatedViolationCandidate],
        policy_snapshot: dict[str, dict[str, Any]],
    ) -> InvariantCheckCandidate:
        snapshot_version_ids = {
            str(entry.get("policy_version_id"))
            for entry in policy_snapshot.values()
            if isinstance(entry, dict) and entry.get("policy_version_id") is not None
        }
        untraced: list[dict[str, Any]] = []
        det_violations = [
            v for v in final_violations if v.detector_source == "DETERMINISTIC"
        ]
        for idx, violation in enumerate(det_violations):
            pv_id = str(violation.policy_version_id) if violation.policy_version_id else None
            if pv_id is None or pv_id not in snapshot_version_ids:
                untraced.append(
                    {
                        "index": idx,
                        "rule_key": violation.rule_key,
                        "policy_version_id": pv_id,
                    }
                )
        return InvariantCheckCandidate(
            invariant_key="policy_version_traceability",
            passed=len(untraced) == 0,
            details={
                "deterministic_violations": len(det_violations),
                "snapshot_policy_count": len(policy_snapshot),
                "untraced_violations": untraced,
            },
        )

    def _check_risk_score_bounds(
        self,
        final_violations: Sequence[ValidatedViolationCandidate],
        risk_score: int,
    ) -> InvariantCheckCandidate:
        active = [v for v in final_violations if not v.suppressed]
        has_critical = any(v.severity == Severity.CRITICAL for v in active)
        has_high = any(v.severity == Severity.HIGH for v in active)

        within_bounds = 0 <= risk_score <= 100
        critical_floor_ok = (not has_critical) or (risk_score >= 90)
        high_floor_ok = (not has_high) or (risk_score >= 70)
        passed = within_bounds and critical_floor_ok and high_floor_ok

        return InvariantCheckCandidate(
            invariant_key="risk_score_bounds_and_critical_floor",
            passed=passed,
            details={
                "risk_score": risk_score,
                "within_bounds": within_bounds,
                "has_critical": has_critical,
                "critical_floor_ok": critical_floor_ok,
                "has_high": has_high,
                "high_floor_ok": high_floor_ok,
            },
        )

    def _check_original_transcript_integrity(
        self,
        turns: Sequence[Any],
        original_transcript: dict[str, Any],
    ) -> InvariantCheckCandidate:
        raw_turns = (
            original_transcript.get("turns")
            if isinstance(original_transcript, dict)
            else None
        )
        if not isinstance(raw_turns, list):
            return InvariantCheckCandidate(
                invariant_key="original_transcript_integrity",
                passed=False,
                details={"reason": "original_transcript.turns is missing or not a list"},
            )

        if len(turns) != len(raw_turns):
            return InvariantCheckCandidate(
                invariant_key="original_transcript_integrity",
                passed=False,
                details={
                    "reason": "turn_count_mismatch",
                    "persisted_turns": len(turns),
                    "original_turns": len(raw_turns),
                },
            )

        mismatches: list[int] = []
        for idx, (persisted, raw) in enumerate(zip(turns, raw_turns, strict=True)):
            persisted_content = getattr(persisted, "original_content", None)
            raw_content = raw.get("content") if isinstance(raw, dict) else None
            if persisted_content != raw_content:
                mismatches.append(idx)

        return InvariantCheckCandidate(
            invariant_key="original_transcript_integrity",
            passed=len(mismatches) == 0,
            details={
                "turn_count": len(turns),
                "mismatched_indices": mismatches,
            },
        )
