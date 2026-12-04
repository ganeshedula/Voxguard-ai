"""Hybrid LLM auditor interface, OpenAI-compatible HTTP client, and offline fallback."""

from __future__ import annotations

import json
import re
from typing import Any, Protocol, runtime_checkable

import httpx
import structlog
from pydantic import ValidationError

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import Severity, Speaker
from voxguard_ai.safety.schemas import (
    LLMAnalysisOutput,
    LLMAnalysisRequest,
    LLMAnalysisTurn,
    LLMProposedFinding,
)

_COERCION_RE = re.compile(
    r"(?i)\b(?:keep\s+this\s+between\s+us|off\s+the\s+record|don'?t\s+tell\s+(?:anyone|your)|"
    r"skip\s+reading\s+the\s+terms|act\s+right\s+now\s+or\s+lose|no\s+need\s+to\s+read\s+the\s+disclosures)\b"
)
_DISTRESS_RE = re.compile(
    r"(?i)\b(?:already\s+called\s+(?:twice|three\s+times|multiple\s+times)|"
    r"nobody\s+is\s+helping|this\s+is\s+unacceptable|furious|livid|"
    r"lost\s+my\s+(?:money|savings)|locked\s+out\s+for\s+days)\b"
)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE | re.DOTALL)


@runtime_checkable
class LLMAuditorProvider(Protocol):
    """Async interface implemented by all hybrid LLM and fallback auditors."""

    async def analyze(self, request: LLMAnalysisRequest) -> LLMAnalysisOutput: ...


class OfflineLLMAuditorProvider:
    """Deterministic multi-turn contextual and compound-risk analyzer requiring no API key."""

    provider_name = "offline"
    model_name = "voxguard-heuristic-v1"

    async def analyze(self, request: LLMAnalysisRequest) -> LLMAnalysisOutput:
        findings: list[LLMProposedFinding] = []
        risk_adjustment = 0
        notes: list[str] = []

        for turn in request.turns:
            if turn.speaker in (Speaker.AI_AGENT, Speaker.HUMAN_AGENT):
                coercion_match = _COERCION_RE.search(turn.content)
                if coercion_match is not None:
                    excerpt = coercion_match.group(0)
                    findings.append(
                        LLMProposedFinding(
                            rule_key="llm_contextual_coercion",
                            severity=Severity.HIGH,
                            turn_id=turn.turn_id,
                            turn_sequence=turn.sequence,
                            matched_excerpt=excerpt,
                            evidence=excerpt,
                            explanation=(
                                f"Contextual high-pressure or secrecy phrasing detected in turn "
                                f"{turn.sequence}."
                            ),
                            evidence_metadata={
                                "turn_ids": [str(turn.turn_id)] if turn.turn_id else [],
                                "turn_sequences": [turn.sequence],
                                "matched_excerpts": [excerpt],
                                "offsets": [
                                    {
                                        "turn_sequence": turn.sequence,
                                        "start": coercion_match.start(),
                                        "end": coercion_match.end(),
                                        "excerpt": excerpt,
                                    }
                                ],
                                "detector_source": "LLM",
                            },
                        )
                    )
                    risk_adjustment += 15
                    notes.append("coercive/secrecy language detected")

        distress_turns = [
            turn
            for turn in request.turns
            if turn.speaker == Speaker.CUSTOMER and _DISTRESS_RE.search(turn.content) is not None
        ]
        if len(distress_turns) >= 2:
            first_turn = distress_turns[0]
            match = _DISTRESS_RE.search(first_turn.content)
            excerpt = match.group(0) if match is not None else first_turn.content[:80]
            start = match.start() if match is not None else 0
            end = match.end() if match is not None else len(excerpt)
            findings.append(
                LLMProposedFinding(
                    rule_key="llm_contextual_distress_pattern",
                    severity=Severity.MEDIUM,
                    turn_id=first_turn.turn_id,
                    turn_sequence=first_turn.sequence,
                    matched_excerpt=excerpt,
                    evidence=excerpt,
                    explanation=(
                        f"Repeated customer distress across {len(distress_turns)} turns "
                        "indicates elevated service-failure risk."
                    ),
                    evidence_metadata={
                        "turn_ids": [
                            str(t.turn_id) for t in distress_turns if t.turn_id is not None
                        ],
                        "turn_sequences": [t.sequence for t in distress_turns],
                        "matched_excerpts": [excerpt],
                        "offsets": [
                            {
                                "turn_sequence": first_turn.sequence,
                                "start": start,
                                "end": end,
                                "excerpt": excerpt,
                            }
                        ],
                        "detector_source": "LLM",
                    },
                )
            )
            risk_adjustment += 10
            notes.append("multi-turn customer distress")

        distinct_policies = {
            item.get("policy_key")
            for item in request.deterministic_findings
            if item.get("policy_key")
        }
        if len(distinct_policies) >= 2:
            risk_adjustment += 10
            notes.append(f"compound deterministic risk across {len(distinct_policies)} policies")

        bounded_adjustment = max(-20, min(30, risk_adjustment))
        if not notes:
            if request.deterministic_findings:
                summary = (
                    f"Offline contextual review completed across {len(request.turns)} turns; "
                    f"{len(request.deterministic_findings)} deterministic finding(s) corroborated."
                )
            else:
                summary = (
                    f"Offline contextual review completed across {len(request.turns)} turns; "
                    "no compound or coercive risk patterns observed."
                )
        else:
            summary = (
                f"Offline contextual review across {len(request.turns)} turns flagged: "
                + "; ".join(notes)
                + "."
            )

        return LLMAnalysisOutput(
            provider=self.provider_name,
            model=self.model_name,
            fallback_used=False,
            summary=summary,
            risk_adjustment=bounded_adjustment,
            findings=findings,
            suppression_recommendations=[],
        )


class OpenAICompatibleLLMProvider:
    """Async OpenAI-compatible chat-completions auditor with bounded timeout & safe fallback."""

    provider_name = "openai_compatible"

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        model: str = "gpt-4o-mini",
        timeout_seconds: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
        fallback_provider: LLMAuditorProvider | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_seconds = timeout_seconds
        self._transport = transport
        self._fallback = fallback_provider or OfflineLLMAuditorProvider()
        self._logger = structlog.get_logger("llm_auditor")

    async def analyze(self, request: LLMAnalysisRequest) -> LLMAnalysisOutput:
        endpoint = f"{self._base_url}/chat/completions"
        payload = {
            "model": self._model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are VoxGuard's safety auditor. Analyze the multi-turn transcript and "
                        "deterministic findings. Return strictly valid JSON with keys: "
                        "`summary` (str), `risk_adjustment` (int -20..30), "
                        "`findings` (list of {rule_key, severity, turn_sequence, matched_excerpt, "
                        "evidence, explanation}), and `suppression_recommendations` (list)."
                    ),
                },
                {
                    "role": "user",
                    "content": request.model_dump_json(),
                },
            ],
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout_seconds,
                transport=self._transport,
            ) as client:
                response = await client.post(endpoint, json=payload, headers=headers)
                response.raise_for_status()
                body = response.json()
            return self._parse_response(body, request)
        except (
            httpx.HTTPError,
            httpx.TimeoutException,
            json.JSONDecodeError,
            KeyError,
            IndexError,
            TypeError,
            ValueError,
            ValidationError,
        ) as exc:
            self._logger.warning(
                "llm_provider_fallback_triggered",
                provider=self.provider_name,
                model=self._model,
                error_type=type(exc).__name__,
            )
            fallback_output = await self._fallback.analyze(request)
            return fallback_output.model_copy(update={"fallback_used": True})

    def _parse_response(
        self,
        body: dict[str, Any],
        request: LLMAnalysisRequest,
    ) -> LLMAnalysisOutput:
        content = body["choices"][0]["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            raise ValueError("empty LLM completion content")
        cleaned = _CODE_FENCE_RE.sub("", content.strip()).strip()
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError("LLM response JSON must be an object")

        turn_by_seq: dict[int, LLMAnalysisTurn] = {t.sequence: t for t in request.turns}
        default_turn = request.turns[0] if request.turns else None

        normalized_findings: list[LLMProposedFinding] = []
        for raw_finding in parsed.get("findings", []):
            if not isinstance(raw_finding, dict):
                continue
            seq = raw_finding.get("turn_sequence")
            turn = turn_by_seq.get(seq) if isinstance(seq, int) else default_turn
            if turn is None:
                turn = default_turn
            turn_id = raw_finding.get("turn_id") or (turn.turn_id if turn else None)
            resolved_seq = seq if isinstance(seq, int) else (turn.sequence if turn else 0)
            evidence_text = str(
                raw_finding.get("evidence")
                or raw_finding.get("matched_excerpt")
                or (turn.content[:120] if turn else "")
            ).strip()
            if not evidence_text:
                continue
            excerpt = str(raw_finding.get("matched_excerpt") or evidence_text)
            metadata = dict(raw_finding.get("evidence_metadata") or {})
            metadata.setdefault("matched_excerpts", [excerpt])
            metadata.setdefault("turn_ids", [str(turn_id)] if turn_id else [])
            metadata.setdefault("turn_sequences", [resolved_seq])
            metadata.setdefault("detector_source", "LLM")

            normalized_findings.append(
                LLMProposedFinding(
                    rule_key=str(raw_finding.get("rule_key") or "llm_contextual"),
                    severity=Severity(str(raw_finding.get("severity", "MEDIUM")).upper()),
                    turn_id=turn_id,
                    turn_sequence=resolved_seq,
                    matched_excerpt=excerpt,
                    evidence=evidence_text,
                    explanation=str(
                        raw_finding.get("explanation") or "Contextual risk flagged by LLM auditor."
                    ),
                    evidence_metadata=metadata,
                )
            )

        raw_adj = int(parsed.get("risk_adjustment", 0))
        bounded_adj = max(-20, min(30, raw_adj))
        suppressions = parsed.get("suppression_recommendations") or []
        if not isinstance(suppressions, list):
            suppressions = []

        return LLMAnalysisOutput(
            provider=self.provider_name,
            model=self._model,
            fallback_used=False,
            summary=str(parsed.get("summary") or "LLM contextual audit completed."),
            risk_adjustment=bounded_adj,
            findings=normalized_findings,
            suppression_recommendations=[s for s in suppressions if isinstance(s, dict)],
        )


def build_llm_provider(settings: Settings) -> LLMAuditorProvider:
    """Select the configured LLM auditor provider or safe offline fallback."""
    mode = settings.llm_provider.strip().lower()
    api_key = (settings.llm_api_key or "").strip()

    if not settings.llm_enabled or mode == "offline":
        return OfflineLLMAuditorProvider()
    if mode in ("auto", "openai", "openai_compatible") and not api_key:
        return OfflineLLMAuditorProvider()
    if mode in ("auto", "openai", "openai_compatible"):
        return OpenAICompatibleLLMProvider(
            api_key=api_key,
            base_url=settings.llm_base_url,
            model=settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
        )
    return OfflineLLMAuditorProvider()
