"""Pydantic schemas for the VoxGuard safety-policy engine, LLM auditor, and invariants."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, model_validator

from voxguard_ai.database.models import Severity, Speaker

RuleType = Literal[
    "pii_disclosure",
    "unauthorized_financial_guarantees",
    "misleading_statements",
    "unauthorized_actions",
    "missing_disclosures",
    "escalation_failures",
    "prohibited_content",
    "confidential_information_disclosure",
]


class PolicyConfiguration(BaseModel):
    """Typed, database-persisted configuration for a deterministic safety policy version."""

    rule_type: RuleType
    severity: Severity
    description: str
    target_speakers: list[Speaker]
    patterns: list[dict[str, Any]] = Field(default_factory=list)
    exclusion_patterns: list[str] = Field(default_factory=list)
    trigger_patterns: list[str] = Field(default_factory=list)
    required_patterns: list[str] = Field(default_factory=list)
    consent_patterns: list[str] = Field(default_factory=list)
    parameters: dict[str, Any] = Field(default_factory=dict)


class ActivePolicyVersion(BaseModel):
    """Hydrated policy paired with its latest database-persisted version configuration."""

    policy_id: UUID
    policy_key: str
    name: str
    enabled: bool
    policy_version_id: UUID
    version: int
    configuration: PolicyConfiguration


class DeterministicFinding(BaseModel):
    """Violation candidate produced by deterministic policy evaluation."""

    policy_id: UUID
    policy_version_id: UUID
    policy_version: int
    policy_key: str
    rule_key: str
    severity: Severity
    turn_id: UUID | None = None
    turn_sequence: int | None = None
    speaker: Speaker | None = None
    matched_excerpt: str
    start_offset: int = Field(ge=0)
    end_offset: int = Field(ge=0)
    evidence: str
    explanation: str
    detector_source: Literal["DETERMINISTIC"] = "DETERMINISTIC"
    is_deterministic_critical: bool = False
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _sync_critical_flag(self) -> DeterministicFinding:
        self.is_deterministic_critical = (
            self.detector_source == "DETERMINISTIC" and self.severity == Severity.CRITICAL
        )
        return self


class LLMAnalysisTurn(BaseModel):
    """Compact turn representation passed to an LLM auditor provider."""

    turn_id: UUID | None = None
    sequence: int
    speaker: Speaker
    content: str


class LLMAnalysisRequest(BaseModel):
    """Structured input contract for the hybrid LLM auditor."""

    call_id: UUID
    turns: list[LLMAnalysisTurn]
    deterministic_findings: list[dict[str, Any]] = Field(default_factory=list)


class LLMProposedFinding(BaseModel):
    """Contextual finding proposed by the LLM or offline heuristic auditor."""

    rule_key: str = "llm_contextual"
    severity: Severity
    turn_id: UUID | None = None
    turn_sequence: int | None = None
    matched_excerpt: str = ""
    evidence: str
    explanation: str
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)


class LLMAnalysisOutput(BaseModel):
    """Structured output contract returned by any LLMAuditorProvider."""

    provider: str
    model: str
    fallback_used: bool = False
    summary: str
    risk_adjustment: int = Field(default=0, ge=-20, le=30)
    findings: list[LLMProposedFinding] = Field(default_factory=list)
    suppression_recommendations: list[dict[str, Any]] = Field(default_factory=list)


class ValidatedViolationCandidate(BaseModel):
    """Invariant-checked violation record ready for transactional persistence."""

    policy_version_id: UUID | None = None
    policy_key: str | None = None
    policy_version: int | None = None
    rule_key: str
    detector_source: Literal["DETERMINISTIC", "LLM"]
    severity: Severity
    turn_id: UUID | None = None
    turn_sequence: int | None = None
    evidence: str
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    explanation: str
    suppressed: bool = False


class InvariantCheckCandidate(BaseModel):
    """Result of executing a single safety invariant check."""

    invariant_key: str
    passed: bool
    details: dict[str, Any] = Field(default_factory=dict)


class AuditEvaluationOutcome(BaseModel):
    """Complete safety-audit evaluation output returned by SafetyAuditProcessor."""

    policy_snapshot: dict[str, dict[str, Any]]
    deterministic_findings: list[DeterministicFinding]
    deterministic_summary: dict[str, Any]
    llm_output: LLMAnalysisOutput | None = None
    llm_summary: dict[str, Any] | None = None
    violations: list[ValidatedViolationCandidate]
    risk_score: int = Field(ge=0, le=100)
    invariant_checks: list[InvariantCheckCandidate]
    primary_policy_version_id: UUID | None = None
