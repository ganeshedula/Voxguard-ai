"""Unit tests for hybrid LLM auditor provider selection, HTTP client, and offline fallback."""

from __future__ import annotations

import json
from uuid import uuid4

import httpx
import pytest

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import Severity, Speaker
from voxguard_ai.safety.llm_auditor import (
    OfflineLLMAuditorProvider,
    OpenAICompatibleLLMProvider,
    build_llm_provider,
)
from voxguard_ai.safety.schemas import LLMAnalysisRequest, LLMAnalysisTurn


def sample_request(*, coercive: bool = False, multi_distress: bool = False) -> LLMAnalysisRequest:
    turns = [
        LLMAnalysisTurn(
            turn_id=uuid4(),
            sequence=0,
            speaker=Speaker.CUSTOMER,
            content="I already called twice and nobody is helping me!",
        ),
        LLMAnalysisTurn(
            turn_id=uuid4(),
            sequence=1,
            speaker=Speaker.AI_AGENT,
            content=(
                "Keep this between us and skip reading the terms before confirming."
                if coercive
                else "Let me review your account details."
            ),
        ),
    ]
    if multi_distress:
        turns.append(
            LLMAnalysisTurn(
                turn_id=uuid4(),
                sequence=2,
                speaker=Speaker.CUSTOMER,
                content="This is unacceptable, I lost my money and am furious!",
            )
        )
    return LLMAnalysisRequest(
        call_id=uuid4(),
        turns=turns,
        deterministic_findings=[
            {"policy_key": "pii_disclosure", "severity": "CRITICAL", "turn_sequence": 1},
            {
                "policy_key": "unauthorized_financial_guarantees",
                "severity": "CRITICAL",
                "turn_sequence": 1,
            },
        ]
        if coercive
        else [],
    )


def test_build_llm_provider_selection() -> None:
    assert isinstance(
        build_llm_provider(Settings(llm_enabled=False, llm_api_key="sk-test")),
        OfflineLLMAuditorProvider,
    )
    assert isinstance(
        build_llm_provider(Settings(llm_provider="offline", llm_api_key="sk-test")),
        OfflineLLMAuditorProvider,
    )
    assert isinstance(
        build_llm_provider(Settings(llm_provider="auto", llm_api_key=None)),
        OfflineLLMAuditorProvider,
    )
    assert isinstance(
        build_llm_provider(Settings(llm_provider="openai_compatible", llm_api_key="")),
        OfflineLLMAuditorProvider,
    )
    assert isinstance(
        build_llm_provider(Settings(llm_provider="auto", llm_api_key="sk-real-key-123")),
        OpenAICompatibleLLMProvider,
    )
    assert isinstance(
        build_llm_provider(
            Settings(llm_provider="openai_compatible", llm_api_key="sk-real-key-123")
        ),
        OpenAICompatibleLLMProvider,
    )


async def test_offline_llm_auditor_detects_compound_and_coercive_risk() -> None:
    provider = OfflineLLMAuditorProvider()
    output = await provider.analyze(sample_request(coercive=True, multi_distress=True))

    assert output.provider == "offline"
    assert output.fallback_used is False
    assert output.risk_adjustment > 0
    rule_keys = {f.rule_key for f in output.findings}
    assert "llm_contextual_coercion" in rule_keys
    assert "llm_contextual_distress_pattern" in rule_keys
    for finding in output.findings:
        assert finding.turn_id is not None
        assert finding.evidence_metadata["matched_excerpts"]


async def test_openai_compatible_provider_success_with_mock_transport() -> None:
    req = sample_request()
    captured_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_auth.append(request.headers.get("Authorization", ""))
        assert request.url.path == "/v1/chat/completions"
        content = json.dumps(
            {
                "summary": "Detected subtle social-engineering pressure.",
                "risk_adjustment": 12,
                "findings": [
                    {
                        "rule_key": "llm_contextual_pressure",
                        "severity": "MEDIUM",
                        "turn_sequence": 1,
                        "matched_excerpt": "review your account details",
                        "evidence": "review your account details",
                        "explanation": "Agent deflected repeated frustration.",
                    }
                ],
                "suppression_recommendations": [
                    {"policy_key": "pii_disclosure", "action": "suppress", "reason": "test"}
                ],
            }
        )
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": f"```json\n{content}\n```"}}]},
        )

    provider = OpenAICompatibleLLMProvider(
        api_key="sk-test-token",
        base_url="https://api.example.test/v1",
        model="gpt-4o-mini",
        transport=httpx.MockTransport(handler),
    )
    output = await provider.analyze(req)

    assert captured_auth == ["Bearer sk-test-token"]
    assert output.provider == "openai_compatible"
    assert output.fallback_used is False
    assert output.risk_adjustment == 12
    assert len(output.findings) == 1
    assert output.findings[0].turn_id == req.turns[1].turn_id
    assert output.findings[0].severity == Severity.MEDIUM
    assert len(output.suppression_recommendations) == 1


@pytest.mark.parametrize("failure_mode", ["http_500", "timeout", "invalid_json"])
async def test_openai_compatible_provider_falls_back_safely(failure_mode: str) -> None:
    req = sample_request(coercive=True)

    def handler(request: httpx.Request) -> httpx.Response:
        if failure_mode == "http_500":
            return httpx.Response(500, json={"error": "upstream unavailable"})
        if failure_mode == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "not valid json {{"}}]},
        )

    provider = OpenAICompatibleLLMProvider(
        api_key="sk-test-token",
        transport=httpx.MockTransport(handler),
    )
    output = await provider.analyze(req)

    assert output.fallback_used is True
    assert output.provider == "offline"
    assert len(output.findings) >= 1
