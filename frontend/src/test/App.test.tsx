import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { setStoredSession } from '../api/client';
import {
  ADMIN_USER,
  MOCK_AUDITS_LIST,
  MOCK_CALLS_LIST,
  MOCK_METRICS_SUMMARY,
  MOCK_METRICS_TIMESERIES,
  MOCK_POLICIES_LIST,
  MOCK_REVIEWS_LIST,
  OPERATOR_USER,
} from './fixtures';

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('App Authentication and RBAC', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('logs in, stores JWT in sessionStorage, renders role badge, and signs out', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/login')) {
        return mockJsonResponse({
          access_token: 'jwt-token-admin',
          token_type: 'bearer',
          expires_in: 28800,
          user: ADMIN_USER,
        });
      }
      if (url.endsWith('/api/v1/metrics/summary')) {
        return mockJsonResponse(MOCK_METRICS_SUMMARY);
      }
      if (url.includes('/api/v1/metrics/timeseries')) {
        return mockJsonResponse(MOCK_METRICS_TIMESERIES);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    render(<App />);

    await user.type(screen.getByLabelText(/username/i), 'admin');
    await user.type(screen.getByLabelText(/password/i), 'admin-dev-pass');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    expect(await screen.findByTestId('current-username')).toHaveTextContent('admin');
    expect(screen.getByText('ADMIN')).toBeInTheDocument();
    expect(window.sessionStorage.getItem('voxguard_jwt_token')).toBe('jwt-token-admin');
    expect(fetchMock).toHaveBeenCalled();

    await user.click(screen.getByRole('button', { name: /sign out/i }));
    expect(await screen.findByRole('button', { name: /sign in/i })).toBeInTheDocument();
    expect(window.sessionStorage.getItem('voxguard_jwt_token')).toBeNull();
  });

  it('shows clear error feedback on failed login', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      mockJsonResponse({ detail: 'Invalid username or password' }, 401),
    );

    const user = userEvent.setup();
    render(<App />);

    await user.type(screen.getByLabelText(/username/i), 'admin');
    await user.type(screen.getByLabelText(/password/i), 'wrong');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password');
  });

  it('resets session to login screen when an authenticated request returns 401', async () => {
    setStoredSession('expired-token', ADMIN_USER);
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      mockJsonResponse({ detail: 'Token expired' }, 401),
    );

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument();
    });
    expect(screen.getByRole('alert')).toHaveTextContent(/session expired/i);
    expect(window.sessionStorage.getItem('voxguard_jwt_token')).toBeNull();
  });

  it('enforces RBAC UI gating for OPERATOR role across views', async () => {
    setStoredSession('operator-token', OPERATOR_USER);
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/metrics/summary')) return mockJsonResponse(MOCK_METRICS_SUMMARY);
      if (url.includes('/api/v1/metrics/timeseries')) return mockJsonResponse(MOCK_METRICS_TIMESERIES);
      if (url.includes('/api/v1/calls')) return mockJsonResponse(MOCK_CALLS_LIST);
      if (url.includes('/api/v1/audits')) return mockJsonResponse(MOCK_AUDITS_LIST);
      if (url.includes('/api/v1/reviews')) return mockJsonResponse(MOCK_REVIEWS_LIST);
      if (url.includes('/api/v1/policies')) return mockJsonResponse(MOCK_POLICIES_LIST);
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByText('OPERATOR')).toBeInTheDocument();

    // Operator CAN submit test calls
    await user.click(screen.getByRole('button', { name: /calls & audits/i }));
    expect(await screen.findByRole('button', { name: /submit test call/i })).toBeInTheDocument();

    // Operator CANNOT claim/decide reviews
    await user.click(screen.getByRole('button', { name: /review queue/i }));
    expect(
      (await screen.findAllByText(/read-only view for role operator/i)).length,
    ).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: /^claim$/i })).not.toBeInTheDocument();

    // Operator CANNOT enable/disable policies
    await user.click(screen.getByRole('button', { name: /^policies$/i }));
    expect(await screen.findByText('PII Disclosure')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /disable/i })).not.toBeInTheDocument();
  });
});
