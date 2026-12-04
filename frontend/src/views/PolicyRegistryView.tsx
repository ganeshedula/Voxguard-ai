import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { apiClient } from '../api/client';
import type {
  PolicyConfiguration,
  PolicyDetail,
  PolicySummary,
  Role,
} from '../api/types';
import { SeverityBadge } from '../components/Badges';
import { formatErrorMessage, formatTimestamp } from '../utils/format';

interface PolicyRegistryViewProps {
  userRole: Role;
}

export function PolicyRegistryView({ userRole }: PolicyRegistryViewProps) {
  const isAdmin = userRole === 'ADMIN';

  const [policies, setPolicies] = useState<PolicySummary[]>([]);
  const [selectedPolicy, setSelectedPolicy] = useState<PolicyDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [configDraft, setConfigDraft] = useState('');
  const [savingVersion, setSavingVersion] = useState(false);
  const [togglingKey, setTogglingKey] = useState<string | null>(null);

  const loadPolicies = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listPolicies();
      setPolicies(res.items);
    } catch (err) {
      setError(formatErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  const inspectPolicy = useCallback(async (policyKey: string) => {
    setDetailLoading(true);
    setActionError(null);
    try {
      const detail = await apiClient.getPolicy(policyKey);
      setSelectedPolicy(detail);
      setConfigDraft(JSON.stringify(detail.configuration, null, 2));
    } catch (err) {
      setActionError(formatErrorMessage(err));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  async function handleToggleEnabled(policy: PolicySummary) {
    setTogglingKey(policy.policy_key);
    setActionError(null);
    setActionSuccess(null);
    try {
      const updated = await apiClient.updatePolicy(policy.policy_key, {
        enabled: !policy.enabled,
      });
      setPolicies((prev) =>
        prev.map((p) => (p.policy_key === policy.policy_key ? updated : p)),
      );
      if (selectedPolicy?.policy_key === policy.policy_key) {
        setSelectedPolicy(updated);
      }
      setActionSuccess(
        `Policy "${policy.policy_key}" is now ${updated.enabled ? 'enabled' : 'disabled'}.`,
      );
    } catch (err) {
      setActionError(formatErrorMessage(err));
    } finally {
      setTogglingKey(null);
    }
  }

  async function handlePublishVersion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedPolicy) return;

    let parsedConfig: PolicyConfiguration;
    try {
      parsedConfig = JSON.parse(configDraft) as PolicyConfiguration;
    } catch {
      setActionError('Configuration must be valid JSON.');
      return;
    }

    setSavingVersion(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const updated = await apiClient.createPolicyVersion(selectedPolicy.policy_key, {
        configuration: parsedConfig,
      });
      setSelectedPolicy(updated);
      setConfigDraft(JSON.stringify(updated.configuration, null, 2));
      setPolicies((prev) =>
        prev.map((p) => (p.policy_key === selectedPolicy.policy_key ? updated : p)),
      );
      setActionSuccess(
        `Published version v${updated.latest_version} for "${updated.policy_key}".`,
      );
    } catch (err) {
      setActionError(formatErrorMessage(err));
    } finally {
      setSavingVersion(false);
    }
  }

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h2>Policy Registry &amp; Versioning</h2>
          <p className="muted-text">
            Manage deterministic safety policies, toggle activation status, and publish immutable
            configuration versions.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadPolicies()}
          disabled={loading}
        >
          {loading ? 'Refreshing...' : 'Refresh Policies'}
        </button>
      </div>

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

      <div className="two-col-grid">
        <section className="panel">
          <h3>Registered Policies ({policies.length})</h3>
          {policies.length === 0 && !loading ? (
            <p className="muted-text">No policies found.</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Policy</th>
                    <th>Severity</th>
                    <th>Version</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {policies.map((policy) => (
                    <tr
                      key={policy.id}
                      className={
                        selectedPolicy?.policy_key === policy.policy_key ? 'row-selected' : ''
                      }
                    >
                      <td>
                        <div className="policy-cell">
                          <strong>{policy.name}</strong>
                          <code className="code-pill">{policy.policy_key}</code>
                        </div>
                      </td>
                      <td>
                        <SeverityBadge severity={policy.configuration.severity} />
                      </td>
                      <td className="mono-num">
                        v{policy.latest_version} ({policy.version_count} total)
                      </td>
                      <td>
                        <span
                          className={`badge ${
                            policy.enabled ? 'badge-pass' : 'badge-status-failed'
                          }`}
                        >
                          {policy.enabled ? 'ENABLED' : 'DISABLED'}
                        </span>
                      </td>
                      <td>
                        <div className="header-actions">
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => void inspectPolicy(policy.policy_key)}
                          >
                            Versions
                          </button>
                          {isAdmin && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              disabled={togglingKey === policy.policy_key}
                              onClick={() => void handleToggleEnabled(policy)}
                            >
                              {policy.enabled ? 'Disable' : 'Enable'}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel" aria-label="Policy version inspector">
          <h3>Policy Version History &amp; Editor</h3>
          {detailLoading && <p className="muted-text">Loading policy version history...</p>}
          {!detailLoading && !selectedPolicy && (
            <p className="muted-text">
              Select a policy and click &ldquo;Versions&rdquo; to inspect its history and
              configuration.
            </p>
          )}

          {selectedPolicy && (
            <div className="stack-form">
              <div className="badge-row">
                <code className="code-pill">{selectedPolicy.policy_key}</code>
                <SeverityBadge severity={selectedPolicy.configuration.severity} />
                <span className="meta-chip">Latest: v{selectedPolicy.latest_version}</span>
              </div>
              <p className="muted-text">{selectedPolicy.configuration.description}</p>

              {isAdmin && (
                <form onSubmit={handlePublishVersion} className="stack-form">
                  <div className="form-field">
                    <label htmlFor="policy-config-json">
                      Publish New PolicyVersion Configuration (JSON)
                    </label>
                    <textarea
                      id="policy-config-json"
                      rows={10}
                      className="json-textarea"
                      value={configDraft}
                      onChange={(e) => setConfigDraft(e.target.value)}
                    />
                  </div>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={savingVersion}
                  >
                    {savingVersion
                      ? 'Publishing...'
                      : `Publish Version v${selectedPolicy.latest_version + 1}`}
                  </button>
                </form>
              )}

              <div className="card-stack">
                <h4>Version History ({selectedPolicy.versions.length})</h4>
                {selectedPolicy.versions.map((ver) => (
                  <div key={ver.id} className="invariant-item">
                    <div className="panel-header-row">
                      <strong>Version v{ver.version}</strong>
                      <span className="muted-text">{formatTimestamp(ver.created_at)}</span>
                    </div>
                    <pre className="json-pre">
                      {JSON.stringify(ver.configuration, null, 2)}
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
