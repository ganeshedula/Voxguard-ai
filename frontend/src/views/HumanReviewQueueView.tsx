import { useCallback, useEffect, useState } from 'react';
import { apiClient } from '../api/client';
import type { ReviewItemResponse, ReviewStatus, Role } from '../api/types';
import { DetectorBadge, SeverityBadge } from '../components/Badges';
import { formatErrorMessage, formatTimestamp } from '../utils/format';
import { isDeterministicCritical } from '../utils/safety';

interface HumanReviewQueueViewProps {
  userRole: Role;
  onInspectCall?: (callId: string) => void;
}

const REVIEW_STATUSES: ReviewStatus[] = [
  'CONFIRMED',
  'FALSE_POSITIVE',
  'NEEDS_INVESTIGATION',
];

export function HumanReviewQueueView({
  userRole,
  onInspectCall,
}: HumanReviewQueueViewProps) {
  const canReview = userRole === 'ADMIN' || userRole === 'REVIEWER';

  const [items, setItems] = useState<ReviewItemResponse[]>([]);
  const [severityFilter, setSeverityFilter] = useState('');
  const [detectorFilter, setDetectorFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [busyViolationId, setBusyViolationId] = useState<string | null>(null);

  const [selectedDecisions, setSelectedDecisions] = useState<Record<string, ReviewStatus>>({});
  const [commentsByViolation, setCommentsByViolation] = useState<Record<string, string>>({});

  const loadReviews = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listReviews({
        limit: 50,
        offset: 0,
        severity: severityFilter || undefined,
        detector_source: detectorFilter || undefined,
        review_status: statusFilter || undefined,
      });
      setItems(res.items);
      setSelectedDecisions((prev) => {
        const next = { ...prev };
        for (const item of res.items) {
          const vid = item.violation.id;
          if (!next[vid]) {
            const nonSuppressible = isDeterministicCritical(
              item.violation.detector_source,
              item.violation.severity,
            );
            const existing = item.review?.status;
            if (existing && !(nonSuppressible && existing === 'FALSE_POSITIVE')) {
              next[vid] = existing;
            } else {
              next[vid] = 'CONFIRMED';
            }
          }
        }
        return next;
      });
      setCommentsByViolation((prev) => {
        const next = { ...prev };
        for (const item of res.items) {
          const vid = item.violation.id;
          if (next[vid] === undefined && item.review?.comments) {
            next[vid] = item.review.comments;
          }
        }
        return next;
      });
    } catch (err) {
      setError(formatErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [severityFilter, detectorFilter, statusFilter]);

  useEffect(() => {
    void loadReviews();
  }, [loadReviews]);

  async function handleClaim(violationId: string) {
    setBusyViolationId(violationId);
    setActionError(null);
    setActionSuccess(null);
    try {
      const updated = await apiClient.claimReview(violationId);
      setItems((prev) =>
        prev.map((item) => (item.violation.id === violationId ? updated : item)),
      );
      setActionSuccess(
        `Claimed violation ${violationId.slice(0, 8)}… (${updated.review?.workflow_state ?? 'IN_REVIEW'}).`,
      );
    } catch (err) {
      setActionError(formatErrorMessage(err));
    } finally {
      setBusyViolationId(null);
    }
  }

  async function handleSubmitDecision(item: ReviewItemResponse) {
    const vid = item.violation.id;
    const chosenStatus = selectedDecisions[vid] ?? 'CONFIRMED';

    if (
      isDeterministicCritical(item.violation.detector_source, item.violation.severity) &&
      chosenStatus === 'FALSE_POSITIVE'
    ) {
      setActionError(
        'Deterministic CRITICAL findings cannot be suppressed per safety invariant.',
      );
      return;
    }

    setBusyViolationId(vid);
    setActionError(null);
    setActionSuccess(null);
    try {
      const updated = await apiClient.submitReviewDecision(vid, {
        status: chosenStatus,
        comments: commentsByViolation[vid]?.trim() || null,
      });
      setItems((prev) => prev.map((entry) => (entry.violation.id === vid ? updated : entry)));
      setActionSuccess(
        `Recorded ${chosenStatus} decision for violation ${vid.slice(0, 8)}….`,
      );
    } catch (err) {
      setActionError(formatErrorMessage(err));
    } finally {
      setBusyViolationId(null);
    }
  }

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h2>Human Review Queue</h2>
          <p className="muted-text">
            Triage flagged violations, claim open items, and record audit determinations.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadReviews()}
          disabled={loading}
        >
          {loading ? 'Refreshing...' : 'Refresh Queue'}
        </button>
      </div>

      <section className="panel">
        <div className="filter-bar">
          <div className="form-field">
            <label htmlFor="review-severity-filter">Severity</label>
            <select
              id="review-severity-filter"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="">All severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </div>

          <div className="form-field">
            <label htmlFor="review-detector-filter">Detector Source</label>
            <select
              id="review-detector-filter"
              value={detectorFilter}
              onChange={(e) => setDetectorFilter(e.target.value)}
            >
              <option value="">All sources</option>
              <option value="DETERMINISTIC">DETERMINISTIC</option>
              <option value="LLM">LLM</option>
            </select>
          </div>

          <div className="form-field">
            <label htmlFor="review-status-filter">Review Status</label>
            <select
              id="review-status-filter"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="CONFIRMED">CONFIRMED</option>
              <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
              <option value="NEEDS_INVESTIGATION">NEEDS_INVESTIGATION</option>
            </select>
          </div>
        </div>
      </section>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}
      {actionError && (
        <div className="alert alert-error" role="alert">
          {actionError}
        </div>
      )}
      {actionSuccess && (
        <div className="alert alert-success" role="status">
          {actionSuccess}
        </div>
      )}

      {!loading && items.length === 0 ? (
        <section className="panel">
          <p className="muted-text">No review items match the selected filters.</p>
        </section>
      ) : (
        <div className="card-stack">
          {items.map((item) => {
            const v = item.violation;
            const review = item.review;
            const nonSuppressible = isDeterministicCritical(v.detector_source, v.severity);
            const currentChoice = selectedDecisions[v.id] ?? 'CONFIRMED';
            const isBusy = busyViolationId === v.id;

            return (
              <article
                key={v.id}
                className="panel review-card"
                aria-label={`Review violation ${v.policy_key ?? v.id}`}
              >
                <div className="panel-header-row">
                  <div className="badge-row">
                    <SeverityBadge severity={v.severity} />
                    <DetectorBadge source={v.detector_source} />
                    {v.policy_key && (
                      <code className="code-pill">
                        {v.policy_key}
                        {v.policy_version !== null ? ` v${v.policy_version}` : ''}
                      </code>
                    )}
                    {nonSuppressible && (
                      <span className="badge badge-protected">
                        Non-Suppressible Invariant
                      </span>
                    )}
                    <span className="badge badge-workflow">
                      {review ? `${review.workflow_state} (${review.status})` : 'OPEN'}
                    </span>
                  </div>

                  <div className="header-actions">
                    {onInspectCall && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-xs"
                        onClick={() => onInspectCall(item.call_id)}
                      >
                        Inspect Call ({item.call_id.slice(0, 8)}…)
                      </button>
                    )}
                  </div>
                </div>

                <p className="violation-explanation">{v.explanation}</p>
                <div className="evidence-box">
                  <strong>Evidence:</strong> <code>{v.evidence}</code>
                  {v.turn_sequence !== null && (
                    <span className="muted-text"> (Turn #{v.turn_sequence})</span>
                  )}
                </div>

                {review && (
                  <div className="review-meta-line">
                    <span>
                      Assigned to: <strong>{review.assigned_to ?? 'Unassigned'}</strong>
                    </span>
                    <span>
                      Reviewer: <strong>{review.reviewer_id}</strong>
                    </span>
                    <span>Updated: {formatTimestamp(review.updated_at)}</span>
                  </div>
                )}

                {canReview ? (
                  <div className="review-controls">
                    {nonSuppressible && (
                      <div className="invariant-guard-notice" role="note">
                        Deterministic CRITICAL findings cannot be suppressed per safety invariant.
                      </div>
                    )}

                    <div className="decision-radio-group" role="radiogroup" aria-label={`Decision for ${v.id}`}>
                      {REVIEW_STATUSES.map((statusOption) => {
                        const isFalsePositiveBlocked =
                          nonSuppressible && statusOption === 'FALSE_POSITIVE';
                        const radioId = `decision-${v.id}-${statusOption}`;
                        return (
                          <label
                            key={statusOption}
                            htmlFor={radioId}
                            className={`radio-pill ${
                              isFalsePositiveBlocked ? 'radio-pill-disabled' : ''
                            }`}
                          >
                            <input
                              id={radioId}
                              type="radio"
                              name={`decision-${v.id}`}
                              value={statusOption}
                              checked={currentChoice === statusOption}
                              disabled={isFalsePositiveBlocked || isBusy}
                              onChange={() =>
                                setSelectedDecisions((prev) => ({
                                  ...prev,
                                  [v.id]: statusOption,
                                }))
                              }
                            />
                            <span>{statusOption}</span>
                          </label>
                        );
                      })}
                    </div>

                    <div className="review-action-row">
                      <input
                        type="text"
                        aria-label={`Comments for ${v.id}`}
                        className="grow"
                        placeholder="Reviewer comments (optional)..."
                        value={commentsByViolation[v.id] ?? ''}
                        disabled={isBusy}
                        onChange={(e) =>
                          setCommentsByViolation((prev) => ({
                            ...prev,
                            [v.id]: e.target.value,
                          }))
                        }
                      />
                      <button
                        type="button"
                        className="btn btn-secondary"
                        disabled={isBusy || review?.workflow_state === 'RESOLVED'}
                        onClick={() => void handleClaim(v.id)}
                      >
                        Claim
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={isBusy}
                        onClick={() => void handleSubmitDecision(item)}
                      >
                        Submit Decision
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="muted-text">
                    Read-only view for role {userRole}. Only ADMIN or REVIEWER can claim or submit
                    decisions.
                  </p>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
