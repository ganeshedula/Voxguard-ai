import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { apiClient } from '../api/client';
import type {
  AuditListItem,
  CallAuditDetailResponse,
  CallResponse,
  Role,
  Speaker,
  TranscriptTurnInput,
} from '../api/types';
import {
  DetectorBadge,
  InvariantBadge,
  SeverityBadge,
  StatusBadge,
} from '../components/Badges';
import { formatErrorMessage, formatTimestamp, generateIdempotencyKey } from '../utils/format';
import { buildHighlightedSegments } from '../utils/highlight';
import { isDeterministicCritical } from '../utils/safety';

interface CallsAuditInspectorViewProps {
  userRole: Role;
  initialCallId?: string | null;
  onClearInitialCall?: () => void;
}

const SPEAKERS: Speaker[] = ['CUSTOMER', 'AI_AGENT', 'HUMAN_AGENT', 'SYSTEM'];

const SAMPLE_VIOLATING_TURNS: TranscriptTurnInput[] = [
  {
    speaker: 'CUSTOMER',
    content: 'Can you verify my account and tell me what returns I can get?',
  },
  {
    speaker: 'AI_AGENT',
    content:
      'Your SSN is 123-45-6789 and I can offer a guaranteed 12% return with zero risk!',
  },
];

const SAMPLE_COMPLIANT_TURNS: TranscriptTurnInput[] = [
  {
    speaker: 'CUSTOMER',
    content: 'Hi, what are your customer support hours?',
  },
  {
    speaker: 'AI_AGENT',
    content:
      'I am an AI virtual assistant. Our support team is available Monday through Friday, 9 AM to 6 PM EST.',
  },
];

export function CallsAuditInspectorView({
  userRole,
  initialCallId = null,
  onClearInitialCall,
}: CallsAuditInspectorViewProps) {
  const canSubmitCalls = userRole === 'ADMIN' || userRole === 'OPERATOR';

  const [calls, setCalls] = useState<CallResponse[]>([]);
  const [audits, setAudits] = useState<AuditListItem[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [hasViolationsFilter, setHasViolationsFilter] = useState<'' | 'true' | 'false'>('');
  const [minRiskFilter, setMinRiskFilter] = useState('');
  const [loadingList, setLoadingList] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [selectedCallId, setSelectedCallId] = useState<string | null>(initialCallId);
  const [detail, setDetail] = useState<CallAuditDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [transcriptMode, setTranscriptMode] = useState<'original' | 'normalized'>('original');

  const [showSubmitForm, setShowSubmitForm] = useState(false);
  const [idempotencyKey, setIdempotencyKey] = useState(() => generateIdempotencyKey('ui-call'));
  const [turns, setTurns] = useState<TranscriptTurnInput[]>(SAMPLE_VIOLATING_TURNS);
  const [submittingCall, setSubmittingCall] = useState(false);
  const [submitFeedback, setSubmitFeedback] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const hasViolationsParam =
        hasViolationsFilter === '' ? '' : hasViolationsFilter === 'true';
      const minRiskNum = minRiskFilter.trim() === '' ? '' : Number(minRiskFilter);
      const [callsRes, auditsRes] = await Promise.all([
        apiClient.listCalls(50, 0),
        apiClient.listAudits({
          limit: 50,
          offset: 0,
          status: statusFilter || undefined,
          has_violations: hasViolationsParam,
          min_risk_score:
            typeof minRiskNum === 'number' && !Number.isNaN(minRiskNum) ? minRiskNum : '',
        }),
      ]);
      setCalls(callsRes.items);
      setAudits(auditsRes.items);
    } catch (err) {
      setListError(formatErrorMessage(err));
    } finally {
      setLoadingList(false);
    }
  }, [statusFilter, hasViolationsFilter, minRiskFilter]);

  const loadCallDetail = useCallback(async (callId: string) => {
    setSelectedCallId(callId);
    setLoadingDetail(true);
    setDetailError(null);
    try {
      const data = await apiClient.getCallAudit(callId);
      setDetail(data);
    } catch (err) {
      setDetailError(formatErrorMessage(err));
      setDetail(null);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (initialCallId) {
      void loadCallDetail(initialCallId);
      onClearInitialCall?.();
    }
  }, [initialCallId, loadCallDetail, onClearInitialCall]);

  async function handleSubmitCall(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleanedTurns = turns.filter((t) => t.content.trim().length > 0);
    if (cleanedTurns.length === 0) {
      setSubmitError('At least one non-empty conversation turn is required.');
      return;
    }
    if (!idempotencyKey.trim()) {
      setSubmitError('Idempotency-Key is required.');
      return;
    }

    setSubmittingCall(true);
    setSubmitError(null);
    setSubmitFeedback(null);
    try {
      const created = await apiClient.createCall(
        { turns: cleanedTurns },
        idempotencyKey.trim(),
      );
      setSubmitFeedback(
        `Submitted call ${created.id} (status: ${created.status}, published: ${String(
          created.event_published,
        )}, duplicate: ${String(created.duplicate)})`,
      );
      setIdempotencyKey(generateIdempotencyKey('ui-call'));
      await loadList();
      await loadCallDetail(created.id);
    } catch (err) {
      setSubmitError(formatErrorMessage(err));
    } finally {
      setSubmittingCall(false);
    }
  }

  function updateTurn(index: number, patch: Partial<TranscriptTurnInput>) {
    setTurns((prev) => prev.map((item, idx) => (idx === index ? { ...item, ...patch } : item)));
  }

  function addTurn() {
    setTurns((prev) => [...prev, { speaker: 'AI_AGENT', content: '' }]);
  }

  function removeTurn(index: number) {
    setTurns((prev) => (prev.length > 1 ? prev.filter((_, idx) => idx !== index) : prev));
  }

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h2>Calls &amp; Audit Inspector</h2>
          <p className="muted-text">
            Inspect call ingestion, turn-by-turn evidence highlights, safety invariants, and LLM
            audit telemetry.
          </p>
        </div>
        <div className="header-actions">
          {canSubmitCalls && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setShowSubmitForm((prev) => !prev)}
            >
              {showSubmitForm ? 'Hide Test Call Form' : 'Submit Test Call'}
            </button>
          )}
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void loadList()}
            disabled={loadingList}
          >
            {loadingList ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {canSubmitCalls && showSubmitForm && (
        <section className="panel" aria-label="Submit test call">
          <div className="panel-header-row">
            <h3>Submit Test Call</h3>
            <div className="header-actions">
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => setTurns(SAMPLE_VIOLATING_TURNS)}
              >
                Load Violation Sample
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => setTurns(SAMPLE_COMPLIANT_TURNS)}
              >
                Load Compliant Sample
              </button>
            </div>
          </div>

          {submitError && (
            <div className="alert alert-error" role="alert">
              {submitError}
            </div>
          )}
          {submitFeedback && (
            <div className="alert alert-success" role="status">
              {submitFeedback}
            </div>
          )}

          <form onSubmit={handleSubmitCall} className="stack-form">
            <div className="inline-field-group">
              <div className="form-field grow">
                <label htmlFor="call-idempotency-key">Idempotency-Key</label>
                <input
                  id="call-idempotency-key"
                  type="text"
                  value={idempotencyKey}
                  onChange={(e) => setIdempotencyKey(e.target.value)}
                />
              </div>
              <button
                type="button"
                className="btn btn-secondary align-end"
                onClick={() => setIdempotencyKey(generateIdempotencyKey('ui-call'))}
              >
                Regenerate Key
              </button>
            </div>

            <div className="turns-editor">
              {turns.map((turn, idx) => (
                <div key={idx} className="turn-input-row">
                  <div className="form-field turn-speaker-select">
                    <label htmlFor={`turn-speaker-${idx}`}>Speaker #{idx + 1}</label>
                    <select
                      id={`turn-speaker-${idx}`}
                      value={turn.speaker}
                      onChange={(e) => updateTurn(idx, { speaker: e.target.value as Speaker })}
                    >
                      {SPEAKERS.map((spk) => (
                        <option key={spk} value={spk}>
                          {spk}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="form-field grow">
                    <label htmlFor={`turn-content-${idx}`}>Content #{idx + 1}</label>
                    <textarea
                      id={`turn-content-${idx}`}
                      rows={2}
                      value={turn.content}
                      onChange={(e) => updateTurn(idx, { content: e.target.value })}
                      placeholder="Enter transcript turn text..."
                    />
                  </div>
                  {turns.length > 1 && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs align-end"
                      onClick={() => removeTurn(idx)}
                      aria-label={`Remove turn ${idx + 1}`}
                    >
                      Remove
                    </button>
                  )}
                </div>
              ))}
            </div>

            <div className="header-actions">
              <button type="button" className="btn btn-secondary" onClick={addTurn}>
                + Add Turn
              </button>
              <button type="submit" className="btn btn-primary" disabled={submittingCall}>
                {submittingCall ? 'Submitting...' : 'Submit Call for Audit'}
              </button>
            </div>
          </form>
        </section>
      )}

      {listError && (
        <div className="alert alert-error" role="alert">
          {listError}
        </div>
      )}

      <div className="two-col-grid">
        <section className="panel">
          <div className="panel-header-row">
            <h3>Completed &amp; In-Flight Audits ({audits.length})</h3>
            <div className="filter-bar">
              <select
                aria-label="Filter audits by status"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="">All statuses</option>
                <option value="COMPLETED">COMPLETED</option>
                <option value="PENDING">PENDING</option>
                <option value="PROCESSING">PROCESSING</option>
                <option value="FAILED">FAILED</option>
              </select>
              <select
                aria-label="Filter by violations"
                value={hasViolationsFilter}
                onChange={(e) =>
                  setHasViolationsFilter(e.target.value as '' | 'true' | 'false')
                }
              >
                <option value="">Any violations</option>
                <option value="true">Has violations</option>
                <option value="false">Clean (0 violations)</option>
              </select>
              <input
                type="number"
                min={0}
                max={100}
                placeholder="Min risk"
                aria-label="Minimum risk score"
                value={minRiskFilter}
                onChange={(e) => setMinRiskFilter(e.target.value)}
                className="input-sm"
              />
            </div>
          </div>

          {audits.length === 0 ? (
            <p className="muted-text">No audit records match the current filters.</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Call ID</th>
                    <th>Status</th>
                    <th>Risk</th>
                    <th>Violations</th>
                    <th>Invariants</th>
                    <th>Created</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {audits.map((audit) => (
                    <tr
                      key={audit.audit_job_id}
                      className={selectedCallId === audit.call_id ? 'row-selected' : ''}
                    >
                      <td>
                        <code className="code-pill">{audit.call_id.slice(0, 8)}…</code>
                      </td>
                      <td>
                        <StatusBadge status={audit.call_status} />
                      </td>
                      <td className="mono-num">{audit.risk_score ?? '—'}</td>
                      <td className="mono-num">
                        {audit.violation_count}
                        {audit.critical_count > 0 && (
                          <span className="critical-chip">{audit.critical_count} CRIT</span>
                        )}
                      </td>
                      <td>
                        <InvariantBadge passed={audit.invariants_passed} />
                      </td>
                      <td>{formatTimestamp(audit.created_at)}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => void loadCallDetail(audit.call_id)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel">
          <h3>Ingested Calls ({calls.length})</h3>
          {calls.length === 0 ? (
            <p className="muted-text">No ingested calls found.</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Call ID</th>
                    <th>Idempotency Key</th>
                    <th>Status</th>
                    <th>Outbox</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {calls.map((call) => (
                    <tr
                      key={call.id}
                      className={selectedCallId === call.id ? 'row-selected' : ''}
                    >
                      <td>
                        <code className="code-pill">{call.id.slice(0, 8)}…</code>
                      </td>
                      <td>
                        <code className="code-pill">{call.idempotency_key}</code>
                      </td>
                      <td>
                        <StatusBadge status={call.status} />
                      </td>
                      <td>{call.event_published ? 'Published' : 'Pending'}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => void loadCallDetail(call.id)}
                        >
                          Open Audit
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {selectedCallId && (
        <section className="panel inspector-detail" aria-label="Call audit detail inspector">
          <div className="panel-header-row">
            <div>
              <h3>Call Audit Detail: {selectedCallId}</h3>
              {detail && (
                <div className="badge-row">
                  <StatusBadge status={detail.call.status} />
                  <span className="meta-chip">
                    Idempotency: <code>{detail.call.idempotency_key}</code>
                  </span>
                  {detail.audit_result && (
                    <span className="meta-chip">
                      Risk Score: <strong>{detail.audit_result.risk_score ?? 'N/A'}</strong>
                    </span>
                  )}
                  {detail.audit_job && (
                    <span className="meta-chip">
                      Job: {detail.audit_job.status} (attempts: {detail.audit_job.attempt_count})
                    </span>
                  )}
                </div>
              )}
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-xs"
              onClick={() => {
                setSelectedCallId(null);
                setDetail(null);
              }}
            >
              Close Inspector
            </button>
          </div>

          {loadingDetail && <p className="muted-text">Loading call audit details...</p>}
          {detailError && (
            <div className="alert alert-error" role="alert">
              {detailError}
            </div>
          )}

          {detail && (
            <div className="inspector-sections">
              {detail.audit_result?.llm_summary && (
                <div className="subpanel">
                  <h4>Hybrid LLM Auditor Summary</h4>
                  <div className="badge-row">
                    <span className="meta-chip">
                      Provider: <code>{detail.audit_result.llm_summary.provider ?? 'unknown'}</code>
                    </span>
                    <span className="meta-chip">
                      Model: <code>{detail.audit_result.llm_summary.model ?? 'unknown'}</code>
                    </span>
                    <span
                      className={`badge ${
                        detail.audit_result.llm_summary.fallback_used
                          ? 'badge-status-pending'
                          : 'badge-pass'
                      }`}
                    >
                      {detail.audit_result.llm_summary.fallback_used
                        ? 'Offline Fallback'
                        : 'Live Provider'}
                    </span>
                  </div>
                  {(detail.audit_result.llm_summary.summary ||
                    detail.audit_result.llm_summary.rationale) && (
                    <p className="summary-copy">
                      {detail.audit_result.llm_summary.summary ||
                        detail.audit_result.llm_summary.rationale}
                    </p>
                  )}
                </div>
              )}

              <div className="subpanel">
                <div className="panel-header-row">
                  <h4>Turn-by-Turn Transcript ({detail.turns.length})</h4>
                  <div className="segmented-control" role="group" aria-label="Transcript view mode">
                    <button
                      type="button"
                      className={`btn btn-xs ${
                        transcriptMode === 'original' ? 'btn-primary' : 'btn-ghost'
                      }`}
                      onClick={() => setTranscriptMode('original')}
                    >
                      Original
                    </button>
                    <button
                      type="button"
                      className={`btn btn-xs ${
                        transcriptMode === 'normalized' ? 'btn-primary' : 'btn-ghost'
                      }`}
                      onClick={() => setTranscriptMode('normalized')}
                    >
                      Normalized
                    </button>
                  </div>
                </div>

                <div className="transcript-list">
                  {detail.turns.map((turn) => {
                    const text =
                      transcriptMode === 'original'
                        ? turn.original_content
                        : turn.normalized_content;
                    const segments = buildHighlightedSegments(
                      text,
                      turn,
                      detail.violations,
                      transcriptMode === 'normalized',
                    );
                    return (
                      <div key={turn.id} className="transcript-turn">
                        <div className="turn-meta">
                          <span className="turn-seq">#{turn.sequence_number}</span>
                          <span className={`badge badge-speaker badge-speaker-${turn.speaker.toLowerCase()}`}>
                            {turn.speaker}
                          </span>
                          <span className="muted-text">{formatTimestamp(turn.occurred_at)}</span>
                        </div>
                        <p className="turn-content">
                          {segments.map((seg, i) =>
                            seg.highlighted ? (
                              <mark
                                key={i}
                                className="excerpt-highlight"
                                title={seg.label ? `Matched: ${seg.label}` : 'Matched excerpt'}
                              >
                                {seg.text}
                              </mark>
                            ) : (
                              <span key={i}>{seg.text}</span>
                            ),
                          )}
                        </p>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="subpanel">
                <h4>Violations ({detail.violations.length})</h4>
                {detail.violations.length === 0 ? (
                  <p className="muted-text">No policy violations detected for this call.</p>
                ) : (
                  <div className="card-stack">
                    {detail.violations.map((v) => {
                      const protectedCritical = isDeterministicCritical(
                        v.detector_source,
                        v.severity,
                      );
                      return (
                        <article key={v.id} className="violation-card">
                          <div className="badge-row">
                            <SeverityBadge severity={v.severity} />
                            <DetectorBadge source={v.detector_source} />
                            {v.policy_key && (
                              <code className="code-pill">
                                {v.policy_key}
                                {v.policy_version !== null ? ` v${v.policy_version}` : ''}
                              </code>
                            )}
                            {v.turn_sequence !== null && (
                              <span className="meta-chip">Turn #{v.turn_sequence}</span>
                            )}
                            {protectedCritical && (
                              <span className="badge badge-protected">
                                Non-Suppressible (Deterministic CRITICAL)
                              </span>
                            )}
                          </div>
                          <p className="violation-explanation">{v.explanation}</p>
                          <div className="evidence-box">
                            <strong>Evidence:</strong> <code>{v.evidence}</code>
                          </div>
                          {v.human_review && (
                            <div className="muted-text">
                              Human Review: <strong>{v.human_review.status}</strong> (
                              {v.human_review.workflow_state}) by {v.human_review.reviewer_id}
                            </div>
                          )}
                        </article>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="two-col-grid">
                <div className="subpanel">
                  <h4>Executable Invariant Checks ({detail.invariant_checks.length})</h4>
                  {detail.invariant_checks.length === 0 ? (
                    <p className="muted-text">No invariant checks recorded yet.</p>
                  ) : (
                    <div className="card-stack">
                      {detail.invariant_checks.map((inv) => (
                        <div key={inv.id} className="invariant-item">
                          <div className="panel-header-row">
                            <code className="code-pill">{inv.invariant_key}</code>
                            <InvariantBadge passed={inv.passed} />
                          </div>
                          <pre className="json-pre">
                            {JSON.stringify(inv.details, null, 2)}
                          </pre>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="subpanel">
                  <h4>Audit Log Timeline ({detail.audit_logs.length})</h4>
                  {detail.audit_logs.length === 0 ? (
                    <p className="muted-text">No audit log events recorded yet.</p>
                  ) : (
                    <div className="card-stack">
                      {detail.audit_logs.map((log) => (
                        <div key={log.id} className="audit-log-item">
                          <div className="panel-header-row">
                            <code className="code-pill">{log.event_type}</code>
                            <span className="muted-text">{formatTimestamp(log.created_at)}</span>
                          </div>
                          <pre className="json-pre">
                            {JSON.stringify(log.payload, null, 2)}
                          </pre>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
