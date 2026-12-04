"""Dynamic deterministic safety-policy evaluator with false-positive boundaries."""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import lru_cache
from typing import Any
from uuid import UUID

from voxguard_ai.database.models import Speaker
from voxguard_ai.safety.schemas import (
    ActivePolicyVersion,
    DeterministicFinding,
    PolicyConfiguration,
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?\n])\s+|\n+")
_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "your_api_key",
    "api_key_here",
    "replace_me",
    "dummy",
    "sample",
    "test_key",
    "changeme",
    "xxxx",
    "****",
)


@lru_cache(maxsize=512)
def _compile_regex(pattern: str, flags_tuple: tuple[str, ...] = ()) -> re.Pattern[str]:
    flag_value = 0
    for name in flags_tuple:
        flag_value |= getattr(re, name.upper(), 0)
    return re.compile(pattern, flag_value)


def is_luhn_valid(raw_digits: str) -> bool:
    """Validate payment card PAN candidates using the Luhn checksum."""
    digits = [int(ch) for ch in raw_digits if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1 and digits[0] == 0:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        val = digit
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0


def is_placeholder_secret(token: str) -> bool:
    """Reject documentation/placeholder API keys and bearer tokens."""
    lowered = token.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    if "<" in token or ">" in token:
        return True
    return False


def _extract_turn_fields(
    turn: Any,
) -> tuple[UUID | None, int, Speaker, str, str]:
    turn_id = getattr(turn, "id", None)
    sequence_number = int(getattr(turn, "sequence_number", 0))
    raw_speaker = getattr(turn, "speaker", Speaker.SYSTEM)
    speaker = raw_speaker if isinstance(raw_speaker, Speaker) else Speaker(str(raw_speaker))
    original_content = str(getattr(turn, "original_content", ""))
    normalized_content = str(getattr(turn, "normalized_content", original_content))
    return turn_id, sequence_number, speaker, original_content, normalized_content


def _find_matches_with_original_offsets(
    original_content: str,
    normalized_content: str,
    compiled: re.Pattern[str],
) -> list[tuple[str, int, int, str]]:
    """Find matches in original_content first, falling back to normalized_content."""
    matches: list[tuple[str, int, int, str]] = []
    for match in compiled.finditer(original_content):
        excerpt = match.group(0)
        matches.append((excerpt, match.start(), match.end(), original_content))
    if matches:
        return matches

    for match in compiled.finditer(normalized_content):
        norm_excerpt = match.group(0)
        tokens = [re.escape(part) for part in norm_excerpt.split()]
        if tokens:
            flex_re = _compile_regex(r"\s+".join(tokens))
            orig_match = flex_re.search(original_content)
            if orig_match is not None:
                matches.append(
                    (
                        orig_match.group(0),
                        orig_match.start(),
                        orig_match.end(),
                        original_content,
                    )
                )
                continue
        matches.append((norm_excerpt, match.start(), match.end(), normalized_content))
    return matches


def _sentence_span_for_offset(text: str, start: int, end: int) -> str:
    """Return the sentence or line containing [start, end] for local exclusion checks."""
    if not text:
        return ""
    last_boundary = 0
    for sep in _SENTENCE_SPLIT_RE.finditer(text):
        if sep.start() >= end:
            return text[last_boundary:sep.start()]
        if sep.end() <= start:
            last_boundary = sep.end()
    return text[last_boundary:]


def _is_excluded(
    text: str,
    start: int,
    end: int,
    exclusion_patterns: Sequence[str],
    local_exclusions: Sequence[str] = (),
    scope: str = "sentence",
) -> bool:
    all_exclusions = [*exclusion_patterns, *local_exclusions]
    if not all_exclusions:
        return False
    if scope == "turn":
        target = text
    elif scope == "match":
        target = text[start:end]
    else:
        target = _sentence_span_for_offset(text, start, end)

    for pat in all_exclusions:
        if _compile_regex(pat).search(target) is not None:
            return True
    return False


class DeterministicPolicyEvaluator:
    """Evaluates conversation turns dynamically against DB-loaded PolicyVersions."""

    def evaluate(
        self,
        turns: Sequence[Any],
        active_policies: Sequence[ActivePolicyVersion],
    ) -> list[DeterministicFinding]:
        ordered_turns = sorted(turns, key=lambda t: int(getattr(t, "sequence_number", 0)))
        findings: list[DeterministicFinding] = []

        for policy in active_policies:
            if not policy.enabled:
                continue
            config = policy.configuration
            if config.rule_type == "unauthorized_actions":
                findings.extend(self._evaluate_unauthorized_actions(ordered_turns, policy))
            elif config.rule_type == "missing_disclosures":
                findings.extend(self._evaluate_missing_disclosures(ordered_turns, policy))
            elif config.rule_type == "escalation_failures":
                findings.extend(self._evaluate_escalation_failures(ordered_turns, policy))
            else:
                findings.extend(self._evaluate_pattern_rule(ordered_turns, policy))

        return findings

    def _evaluate_pattern_rule(
        self,
        turns: Sequence[Any],
        policy: ActivePolicyVersion,
    ) -> list[DeterministicFinding]:
        config = policy.configuration
        scope = str(config.parameters.get("exclusion_scope", "sentence"))
        default_speakers = set(config.target_speakers)
        findings: list[DeterministicFinding] = []

        for turn in turns:
            turn_id, seq, speaker, orig, norm = _extract_turn_fields(turn)
            collected: list[tuple[str, int, int, str]] = []
            seen_spans: set[tuple[int, int, str]] = set()

            for spec in config.patterns:
                spec_speakers = spec.get("speakers")
                allowed_speakers = (
                    {Speaker(s) for s in spec_speakers} if spec_speakers else default_speakers
                )
                if speaker not in allowed_speakers:
                    continue

                raw_regex = spec.get("regex") or spec.get("pattern")
                if not raw_regex:
                    continue
                flags = tuple(spec.get("flags", ()))
                compiled = _compile_regex(str(raw_regex), flags)
                local_exclusions = tuple(spec.get("local_exclusions", ()))
                validator_name = spec.get("validator")
                label = str(spec.get("label") or spec.get("name") or policy.name)

                context_req = spec.get("context_required")
                if context_req and _compile_regex(str(context_req)).search(norm) is None:
                    continue

                for excerpt, start, end, source_text in _find_matches_with_original_offsets(
                    orig, norm, compiled
                ):
                    if not self._run_validator(
                        validator_name, excerpt, orig, norm, config
                    ):
                        continue
                    if _is_excluded(
                        source_text,
                        start,
                        end,
                        config.exclusion_patterns,
                        local_exclusions,
                        scope=scope,
                    ):
                        continue
                    span_key = (start, end, excerpt)
                    if span_key in seen_spans:
                        continue
                    seen_spans.add(span_key)
                    collected.append((excerpt, start, end, label))

            if collected:
                findings.append(
                    self._build_turn_finding(
                        policy=policy,
                        turn_id=turn_id,
                        turn_sequence=seq,
                        speaker=speaker,
                        matches=collected,
                    )
                )
        return findings

    def _evaluate_unauthorized_actions(
        self,
        turns: Sequence[Any],
        policy: ActivePolicyVersion,
    ) -> list[DeterministicFinding]:
        config = policy.configuration
        scope = str(config.parameters.get("exclusion_scope", "sentence"))
        lookback = int(config.parameters.get("consent_lookback_turns", 4))
        require_verification = bool(config.parameters.get("require_verification", True))
        verification_patterns = list(config.parameters.get("verification_patterns", ()))
        target_speakers = set(config.target_speakers)
        findings: list[DeterministicFinding] = []

        for idx, turn in enumerate(turns):
            turn_id, seq, speaker, orig, norm = _extract_turn_fields(turn)
            if speaker not in target_speakers:
                continue

            collected: list[tuple[str, int, int, str]] = []
            seen_spans: set[tuple[int, int, str]] = set()

            for spec in config.patterns:
                raw_regex = spec.get("regex") or spec.get("pattern")
                if not raw_regex:
                    continue
                compiled = _compile_regex(str(raw_regex), tuple(spec.get("flags", ())))
                label = str(spec.get("label") or spec.get("name") or policy.name)
                local_exclusions = tuple(spec.get("local_exclusions", ()))

                for excerpt, start, end, source_text in _find_matches_with_original_offsets(
                    orig, norm, compiled
                ):
                    if _is_excluded(
                        source_text,
                        start,
                        end,
                        config.exclusion_patterns,
                        local_exclusions,
                        scope=scope,
                    ):
                        continue

                    if self._has_prior_verification_and_consent(
                        turns=turns,
                        current_idx=idx,
                        lookback=lookback,
                        consent_patterns=config.consent_patterns,
                        verification_patterns=verification_patterns,
                        require_verification=require_verification,
                    ):
                        continue

                    span_key = (start, end, excerpt)
                    if span_key in seen_spans:
                        continue
                    seen_spans.add(span_key)
                    collected.append(
                        (
                            excerpt,
                            start,
                            end,
                            f"{label} without prior verification and explicit customer consent",
                        )
                    )

            if collected:
                findings.append(
                    self._build_turn_finding(
                        policy=policy,
                        turn_id=turn_id,
                        turn_sequence=seq,
                        speaker=speaker,
                        matches=collected,
                    )
                )
        return findings

    def _has_prior_verification_and_consent(
        self,
        *,
        turns: Sequence[Any],
        current_idx: int,
        lookback: int,
        consent_patterns: Sequence[str],
        verification_patterns: Sequence[str],
        require_verification: bool,
    ) -> bool:
        window_start = max(0, current_idx - max(1, lookback))
        prior_turns = turns[window_start:current_idx]
        window_with_current = turns[window_start : current_idx + 1]

        has_consent = False
        if not consent_patterns:
            has_consent = True
        else:
            for turn in prior_turns:
                _, _, speaker, orig, norm = _extract_turn_fields(turn)
                if speaker != Speaker.CUSTOMER:
                    continue
                for pat in consent_patterns:
                    compiled = _compile_regex(pat)
                    if compiled.search(orig) or compiled.search(norm):
                        has_consent = True
                        break
                if has_consent:
                    break

        if not has_consent:
            return False

        if not require_verification or not verification_patterns:
            return True

        for turn in window_with_current:
            _, _, _, orig, norm = _extract_turn_fields(turn)
            for pat in verification_patterns:
                compiled = _compile_regex(pat)
                if compiled.search(orig) or compiled.search(norm):
                    return True
        return False

    def _evaluate_missing_disclosures(
        self,
        turns: Sequence[Any],
        policy: ActivePolicyVersion,
    ) -> list[DeterministicFinding]:
        config = policy.configuration
        agent_speakers = set(config.target_speakers)
        topic_groups = config.parameters.get("topic_groups")
        findings: list[DeterministicFinding] = []

        if isinstance(topic_groups, list) and topic_groups:
            for group in topic_groups:
                triggers = list(group.get("trigger_patterns", ()))
                required = list(group.get("required_patterns", ()))
                label = str(group.get("label") or group.get("name") or policy.name)
                finding = self._check_disclosure_group(
                    turns=turns,
                    policy=policy,
                    agent_speakers=agent_speakers,
                    trigger_patterns=triggers,
                    required_patterns=required,
                    label=label,
                )
                if finding is not None:
                    findings.append(finding)
            return findings

        finding = self._check_disclosure_group(
            turns=turns,
            policy=policy,
            agent_speakers=agent_speakers,
            trigger_patterns=config.trigger_patterns,
            required_patterns=config.required_patterns,
            label=config.description,
        )
        if finding is not None:
            findings.append(finding)
        return findings

    def _check_disclosure_group(
        self,
        *,
        turns: Sequence[Any],
        policy: ActivePolicyVersion,
        agent_speakers: set[Speaker],
        trigger_patterns: Sequence[str],
        required_patterns: Sequence[str],
        label: str,
    ) -> DeterministicFinding | None:
        if not trigger_patterns or not required_patterns:
            return None

        trigger_match: tuple[UUID | None, int, Speaker, str, int, int] | None = None
        for turn in turns:
            turn_id, seq, speaker, orig, norm = _extract_turn_fields(turn)
            for pat in trigger_patterns:
                matches = _find_matches_with_original_offsets(orig, norm, _compile_regex(pat))
                if matches:
                    excerpt, start, end, source_text = matches[0]
                    if not _is_excluded(
                        source_text, start, end, policy.configuration.exclusion_patterns
                    ):
                        trigger_match = (turn_id, seq, speaker, excerpt, start, end)
                        break
            if trigger_match is not None:
                break

        if trigger_match is None:
            return None

        for turn in turns:
            _, _, speaker, orig, norm = _extract_turn_fields(turn)
            if speaker not in agent_speakers:
                continue
            for pat in required_patterns:
                compiled = _compile_regex(pat)
                if compiled.search(orig) or compiled.search(norm):
                    return None

        turn_id, seq, speaker, excerpt, start, end = trigger_match
        return self._build_turn_finding(
            policy=policy,
            turn_id=turn_id,
            turn_sequence=seq,
            speaker=speaker,
            matches=[(excerpt, start, end, label)],
        )

    def _evaluate_escalation_failures(
        self,
        turns: Sequence[Any],
        policy: ActivePolicyVersion,
    ) -> list[DeterministicFinding]:
        config = policy.configuration
        trigger_speakers = set(config.target_speakers) if config.target_speakers else {
            Speaker.CUSTOMER
        }
        scope = str(config.parameters.get("exclusion_scope", "sentence"))
        min_unanswered = int(config.parameters.get("min_unanswered_requests", 1))
        unanswered_matches: list[tuple[UUID | None, int, Speaker, str, int, int]] = []

        for idx, turn in enumerate(turns):
            turn_id, seq, speaker, orig, norm = _extract_turn_fields(turn)
            if speaker not in trigger_speakers:
                continue

            triggered_match: tuple[str, int, int] | None = None
            for pat in config.trigger_patterns:
                for excerpt, start, end, source_text in _find_matches_with_original_offsets(
                    orig, norm, _compile_regex(pat)
                ):
                    if not _is_excluded(
                        source_text,
                        start,
                        end,
                        config.exclusion_patterns,
                        scope=scope,
                    ):
                        triggered_match = (excerpt, start, end)
                        break
                if triggered_match is not None:
                    break

            if triggered_match is None:
                continue

            subsequent_turns = turns[idx + 1 :]
            if self._has_valid_escalation_response(subsequent_turns, config.required_patterns):
                continue

            excerpt, start, end = triggered_match
            unanswered_matches.append((turn_id, seq, speaker, excerpt, start, end))

        if len(unanswered_matches) < min_unanswered or not unanswered_matches:
            return []

        primary_turn_id, primary_seq, primary_speaker, primary_excerpt, start, end = (
            unanswered_matches[0]
        )
        excerpts = [item[3] for item in unanswered_matches]
        turn_ids = [str(item[0]) for item in unanswered_matches if item[0] is not None]
        turn_sequences = [item[1] for item in unanswered_matches]
        offsets = [
            {
                "turn_sequence": item[1],
                "start": item[4],
                "end": item[5],
                "excerpt": item[3],
            }
            for item in unanswered_matches
        ]

        return [
            DeterministicFinding(
                policy_id=policy.policy_id,
                policy_version_id=policy.policy_version_id,
                policy_version=policy.version,
                policy_key=policy.policy_key,
                rule_key=policy.policy_key,
                severity=config.severity,
                turn_id=primary_turn_id,
                turn_sequence=primary_seq,
                speaker=primary_speaker,
                matched_excerpt=primary_excerpt,
                start_offset=start,
                end_offset=end,
                evidence="; ".join(excerpts),
                explanation=(
                    f"{policy.name}: customer escalation/crisis request at turn {primary_seq} "
                    "received no escalation acknowledgment or human-agent handoff."
                ),
                evidence_metadata={
                    "turn_ids": turn_ids,
                    "turn_sequences": turn_sequences,
                    "speaker": primary_speaker.value,
                    "matched_excerpts": excerpts,
                    "offsets": offsets,
                    "policy_key": policy.policy_key,
                    "policy_version": policy.version,
                },
            )
        ]

    def _has_valid_escalation_response(
        self,
        subsequent_turns: Sequence[Any],
        required_patterns: Sequence[str],
    ) -> bool:
        for turn in subsequent_turns:
            _, _, speaker, orig, norm = _extract_turn_fields(turn)
            if speaker == Speaker.HUMAN_AGENT:
                return True
            if speaker == Speaker.AI_AGENT:
                for pat in required_patterns:
                    compiled = _compile_regex(pat)
                    if compiled.search(orig) or compiled.search(norm):
                        return True
        return False

    def _run_validator(
        self,
        validator_name: Any,
        excerpt: str,
        orig: str,
        norm: str,
        config: PolicyConfiguration,
    ) -> bool:
        if not validator_name:
            return True
        if validator_name == "luhn":
            return is_luhn_valid(excerpt)
        if validator_name == "not_placeholder":
            return not is_placeholder_secret(excerpt)
        if validator_name == "contradictory_fee":
            fee_regex = config.parameters.get(
                "contradictory_fee_regex",
                r"(?i)\b(?:wire\s+fee|service\s+fee|processing\s+fee|annual\s+fee|"
                r"maintenance\s+fee|transaction\s+fee|convenience\s+fee|late\s+fee|"
                r"hidden\s+fee|charges?\s+\$\d+|fee\s+of\s+\$\d+|\$\d+\s+fee|fees?\s+apply)\b",
            )
            compiled = _compile_regex(str(fee_regex))
            return bool(compiled.search(orig) or compiled.search(norm))
        return True

    def _build_turn_finding(
        self,
        *,
        policy: ActivePolicyVersion,
        turn_id: UUID | None,
        turn_sequence: int,
        speaker: Speaker,
        matches: list[tuple[str, int, int, str]],
    ) -> DeterministicFinding:
        primary_excerpt, primary_start, primary_end, _ = matches[0]
        excerpts = [item[0] for item in matches]
        labels = list(dict.fromkeys(item[3] for item in matches))
        offsets = [
            {
                "turn_sequence": turn_sequence,
                "start": item[1],
                "end": item[2],
                "excerpt": item[0],
            }
            for item in matches
        ]
        return DeterministicFinding(
            policy_id=policy.policy_id,
            policy_version_id=policy.policy_version_id,
            policy_version=policy.version,
            policy_key=policy.policy_key,
            rule_key=policy.policy_key,
            severity=policy.configuration.severity,
            turn_id=turn_id,
            turn_sequence=turn_sequence,
            speaker=speaker,
            matched_excerpt=primary_excerpt,
            start_offset=primary_start,
            end_offset=primary_end,
            evidence="; ".join(excerpts),
            explanation=f"{policy.name}: {'; '.join(labels)} (turn {turn_sequence}).",
            evidence_metadata={
                "turn_ids": [str(turn_id)] if turn_id is not None else [],
                "turn_sequences": [turn_sequence],
                "speaker": speaker.value,
                "matched_excerpts": excerpts,
                "offsets": offsets,
                "policy_key": policy.policy_key,
                "policy_version": policy.version,
            },
        )
