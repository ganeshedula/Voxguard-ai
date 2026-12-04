import { useState, type FormEvent } from 'react';
import { apiClient } from '../api/client';
import type { UserInfo } from '../api/types';
import { formatErrorMessage } from '../utils/format';

interface LoginViewProps {
  onLoginSuccess: (user: UserInfo) => void;
}

const DEMO_ACCOUNTS: Array<{ label: string; username: string; password: string }> = [
  { label: 'Admin', username: 'admin', password: 'admin-dev-pass' },
  { label: 'Reviewer', username: 'reviewer', password: 'reviewer-dev-pass' },
  { label: 'Operator', username: 'operator', password: 'operator-dev-pass' },
  { label: 'Viewer', username: 'viewer', password: 'viewer-dev-pass' },
];

export function LoginView({ onLoginSuccess }: LoginViewProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!username.trim() || !password) {
      setError('Username and password are required.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const response = await apiClient.login({ username: username.trim(), password });
      onLoginSuccess(response.user);
    } catch (err) {
      setError(formatErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  function applyDemoAccount(account: { username: string; password: string }) {
    setUsername(account.username);
    setPassword(account.password);
    setError(null);
  }

  return (
    <div className="login-shell">
      <div className="login-card">
        <div className="login-header">
          <div className="brand-mark" aria-hidden="true">
            VG
          </div>
          <div>
            <h1>VoxGuard AI</h1>
            <p className="muted-text">Voice Safety Audit &amp; Governance Console</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="stack-form" aria-label="Sign in form">
          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          <div className="form-field">
            <label htmlFor="login-username">Username</label>
            <input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. admin"
              disabled={submitting}
            />
          </div>

          <div className="form-field">
            <label htmlFor="login-password">Password</label>
            <input
              id="login-password"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              disabled={submitting}
            />
          </div>

          <button type="submit" className="btn btn-primary btn-full" disabled={submitting}>
            {submitting ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        <div className="demo-fill-section">
          <span className="demo-fill-label">Local Dev Role Quick-Fill:</span>
          <div className="demo-fill-buttons">
            {DEMO_ACCOUNTS.map((acct) => (
              <button
                key={acct.username}
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => applyDemoAccount(acct)}
                disabled={submitting}
              >
                {acct.label}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
