import type { AuditTurnDetail, ViolationDetail } from '../api/types';

export interface TextSegment {
  text: string;
  highlighted: boolean;
  label?: string;
}

interface Range {
  start: number;
  end: number;
  label: string;
}

export function buildHighlightedSegments(
  content: string,
  turn: AuditTurnDetail,
  violations: ViolationDetail[],
  useNormalized: boolean,
): TextSegment[] {
  if (!content) {
    return [{ text: '', highlighted: false }];
  }

  const ranges: Range[] = [];

  for (const violation of violations) {
    const label = violation.policy_key || violation.rule_key || violation.detector_source;
    const meta = violation.evidence_metadata ?? {};
    const matchesTurnById = violation.turn_id !== null && violation.turn_id === turn.id;
    const matchesTurnBySeq =
      violation.turn_sequence !== null && violation.turn_sequence === turn.sequence_number;
    const turnIds = Array.isArray(meta.turn_ids) ? meta.turn_ids : [];
    const turnSeqs = Array.isArray(meta.turn_sequences) ? meta.turn_sequences : [];
    const matchesMeta =
      turnIds.includes(turn.id) || turnSeqs.includes(turn.sequence_number);

    if (!matchesTurnById && !matchesTurnBySeq && !matchesMeta) {
      continue;
    }

    let addedForViolation = false;

    if (!useNormalized && Array.isArray(meta.offsets)) {
      for (const offset of meta.offsets) {
        if (
          offset.turn_sequence === turn.sequence_number &&
          typeof offset.start === 'number' &&
          typeof offset.end === 'number' &&
          offset.start >= 0 &&
          offset.end <= content.length &&
          offset.end > offset.start
        ) {
          ranges.push({ start: offset.start, end: offset.end, label });
          addedForViolation = true;
        }
      }
    }

    if (!addedForViolation) {
      const candidates: string[] = [];
      if (Array.isArray(meta.matched_excerpts)) {
        for (const ex of meta.matched_excerpts) {
          if (typeof ex === 'string' && ex.trim().length > 0) {
            candidates.push(ex);
          }
        }
      }
      if (violation.evidence && violation.evidence.trim().length > 0) {
        candidates.push(violation.evidence);
      }

      const lowerContent = content.toLowerCase();
      for (const excerpt of candidates) {
        let idx = content.indexOf(excerpt);
        if (idx === -1) {
          idx = lowerContent.indexOf(excerpt.toLowerCase());
        }
        if (idx !== -1) {
          ranges.push({
            start: idx,
            end: idx + excerpt.length,
            label,
          });
        }
      }
    }
  }

  if (ranges.length === 0) {
    return [{ text: content, highlighted: false }];
  }

  ranges.sort((a, b) => a.start - b.start || a.end - b.end);

  const merged: Range[] = [];
  for (const r of ranges) {
    const prev = merged[merged.length - 1];
    if (prev && r.start <= prev.end) {
      prev.end = Math.max(prev.end, r.end);
      if (!prev.label.includes(r.label)) {
        prev.label = `${prev.label}, ${r.label}`;
      }
    } else {
      merged.push({ ...r });
    }
  }

  const segments: TextSegment[] = [];
  let cursor = 0;

  for (const r of merged) {
    if (r.start > cursor) {
      segments.push({ text: content.slice(cursor, r.start), highlighted: false });
    }
    segments.push({
      text: content.slice(r.start, r.end),
      highlighted: true,
      label: r.label,
    });
    cursor = r.end;
  }

  if (cursor < content.length) {
    segments.push({ text: content.slice(cursor), highlighted: false });
  }

  return segments;
}
