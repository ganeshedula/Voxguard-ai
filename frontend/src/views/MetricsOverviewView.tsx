import { useCallback, useEffect, useState } from 'react';
import { apiClient } from '../api/client';
import type { MetricTimeseriesPoint, MetricsSummaryResponse } from '../api/types';
import { SeverityBadge } from '../components/Badges';
import { formatErrorMessage, formatPercent, formatTimestamp } from '../utils/format';

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export function MetricsOverviewView() {
  const [summary, setSummary] = useState<MetricsSummaryResponse | null>(null);
  const [timeseries, setTimeseries] = useState<MetricTimeseriesPoint[]>([]);
  const [metricFilter, setMetricFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadMetrics = useCallback(async (selectedMetric: string) => {
    setLoading(true);
    setError(null);
    try {
      const [summaryData, seriesData] = await Promise.all([
        apiClient.getMetricsSummary(),
        apiClient.getMetricsTimeseries({
          metric_name: selectedMetric.trim() || undefined,
          limit: 50,
        }),
      ]);
      setSummary(summaryData);
      setTimeseries(seriesData.items);
    } catch (err) {
      setError(formatErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadMetrics(metricFilter);
  }, [loadMetrics, metricFilter]);

  if (loading && !summary) {
    return (
      <section className="panel" aria-busy="true">
        <p className="muted-text">Loading operations metrics...</p>
      </section>
    );
  }

  if (error && !summary) {
    return (
      <section className="panel">
        <div className="alert alert-error" role="alert">
          {error}
        </div>
        <button type="button" className="btn btn-secondary" onClick={() => void loadMetrics(metricFilter)}>
          Retry
        </button>
      </section>
    );
  }

  if (!summary) {
    return null;
  }

  const maxSeverityCount = Math.max(
    1,
    ...SEVERITY_ORDER.map((sev) => summary.violations_by_severity[sev] ?? 0),
  );

  const policyEntries = Object.entries(summary.violations_by_policy).sort(
    ([, a], [, b]) => b - a,
  );
  const maxPolicyCount = Math.max(1, ...policyEntries.map(([, count]) => count));

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h2>Operations Metrics Overview</h2>
          <p className="muted-text">
            Real-time audit throughput, safety invariant compliance, and outbox health.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadMetrics(metricFilter)}
          disabled={loading}
        >
          {loading ? 'Refreshing...' : 'Refresh Metrics'}
        </button>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      <div className="kpi-grid" aria-label="Key performance indicators">
        <div className="kpi-card">
          <span className="kpi-label">Total Calls</span>
          <strong className="kpi-value" data-testid="kpi-total-calls">
            {summary.total_calls}
          </strong>
          <span className="kpi-sub">
            {Object.entries(summary.calls_by_status)
              .map(([k, v]) => `${k}: ${v}`)
              .join(' · ') || 'No status breakdown'}
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">Total Audits</span>
          <strong className="kpi-value" data-testid="kpi-total-audits">
            {summary.total_audits}
          </strong>
          <span className="kpi-sub">Completed audit jobs</span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">Avg Risk Score</span>
          <strong className="kpi-value" data-testid="kpi-avg-risk">
            {summary.average_risk_score.toFixed(1)}
          </strong>
          <span className="kpi-sub">Scale 0 – 100</span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">Total Violations</span>
          <strong className="kpi-value" data-testid="kpi-total-violations">
            {summary.total_violations}
          </strong>
          <span className="kpi-sub">Across all evaluated policies</span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">Invariant Pass Rate</span>
          <strong className="kpi-value" data-testid="kpi-invariant-pass-rate">
            {formatPercent(summary.invariant_pass_rate)}
          </strong>
          <span className="kpi-sub">
            {summary.invariant_checks_total} checks · {summary.invariant_failures_total} failed
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">Pending Reviews</span>
          <strong className="kpi-value" data-testid="kpi-pending-reviews">
            {summary.reviews_pending}
          </strong>
          <span className="kpi-sub">
            {Object.entries(summary.reviews_by_status)
              .map(([k, v]) => `${k}: ${v}`)
              .join(' · ') || 'No resolved reviews yet'}
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">Outbox Pending</span>
          <strong className="kpi-value" data-testid="kpi-outbox-pending">
            {summary.outbox_pending_count}
          </strong>
          <span className="kpi-sub">Published: {summary.outbox_published_count}</span>
        </div>
      </div>

      <div className="two-col-grid">
        <section className="panel">
          <h3>Severity Distribution</h3>
          <div className="bar-list">
            {SEVERITY_ORDER.map((severity) => {
              const count = summary.violations_by_severity[severity] ?? 0;
              const widthPct = Math.round((count / maxSeverityCount) * 100);
              return (
                <div key={severity} className="bar-row">
                  <div className="bar-row-label">
                    <SeverityBadge severity={severity} />
                    <span className="mono-num">{count}</span>
                  </div>
                  <div className="bar-track">
                    <div
                      className={`bar-fill bar-fill-${severity.toLowerCase()}`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        <section className="panel">
          <h3>Violations by Policy</h3>
          {policyEntries.length === 0 ? (
            <p className="muted-text">No policy violations recorded yet.</p>
          ) : (
            <div className="bar-list">
              {policyEntries.map(([policyKey, count]) => {
                const widthPct = Math.round((count / maxPolicyCount) * 100);
                return (
                  <div key={policyKey} className="bar-row">
                    <div className="bar-row-label">
                      <code className="code-pill">{policyKey}</code>
                      <span className="mono-num">{count}</span>
                    </div>
                    <div className="bar-track">
                      <div className="bar-fill bar-fill-policy" style={{ width: `${widthPct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <div className="panel-header-row">
          <h3>Recent System Metric Timeseries</h3>
          <div className="inline-filter">
            <label htmlFor="metric-name-filter">Filter metric</label>
            <select
              id="metric-name-filter"
              value={metricFilter}
              onChange={(e) => setMetricFilter(e.target.value)}
            >
              <option value="">All metrics</option>
              <option value="audit_completed_total">audit_completed_total</option>
              <option value="audit_risk_score">audit_risk_score</option>
              <option value="audit_violations_total">audit_violations_total</option>
              <option value="invariant_checks_failed_total">invariant_checks_failed_total</option>
              <option value="outbox_sweeper_published_total">outbox_sweeper_published_total</option>
              <option value="outbox_sweeper_failed_total">outbox_sweeper_failed_total</option>
            </select>
          </div>
        </div>

        {timeseries.length === 0 ? (
          <p className="muted-text">No timeseries metric points available for this filter.</p>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Metric Name</th>
                  <th>Value</th>
                  <th>Recorded At</th>
                </tr>
              </thead>
              <tbody>
                {timeseries.map((point) => (
                  <tr key={point.id}>
                    <td>
                      <code className="code-pill">{point.metric_name}</code>
                    </td>
                    <td className="mono-num">{point.value}</td>
                    <td>{formatTimestamp(point.recorded_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
