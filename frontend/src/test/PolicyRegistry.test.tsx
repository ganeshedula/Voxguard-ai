import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PolicyRegistryView } from '../views/PolicyRegistryView';
import { MOCK_POLICIES_LIST, MOCK_POLICY_DETAIL } from './fixtures';

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('PolicyRegistryView', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('lists policies, inspects versions, toggles enabled, and publishes a new version for ADMIN', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/policies' && method === 'GET') {
        return mockJsonResponse(MOCK_POLICIES_LIST);
      }
      if (url === '/api/v1/policies/pii_disclosure' && method === 'GET') {
        return mockJsonResponse(MOCK_POLICY_DETAIL);
      }
      if (url === '/api/v1/policies/pii_disclosure' && method === 'PATCH') {
        return mockJsonResponse({ ...MOCK_POLICY_DETAIL, enabled: false });
      }
      if (url === '/api/v1/policies/pii_disclosure/versions' && method === 'POST') {
        return mockJsonResponse(
          {
            ...MOCK_POLICY_DETAIL,
            latest_version: 2,
            version_count: 2,
            versions: [
              {
                id: 'pv-2',
                version: 2,
                configuration: MOCK_POLICY_DETAIL.configuration,
                created_at: '2026-12-04T10:15:00Z',
              },
              ...MOCK_POLICY_DETAIL.versions,
            ],
          },
          201,
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const user = userEvent.setup();
    render(<PolicyRegistryView userRole="ADMIN" />);

    expect(await screen.findByText('PII Disclosure')).toBeInTheDocument();

    // Toggle enabled
    await user.click(screen.getByRole('button', { name: /disable/i }));
    expect(await screen.findByText(/policy "pii_disclosure" is now disabled/i)).toBeInTheDocument();

    // Inspect versions and publish v2
    await user.click(screen.getByRole('button', { name: /versions/i }));
    expect(await screen.findByText(/version history \(1\)/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /publish version v2/i }));
    expect(await screen.findByText(/published version v2/i)).toBeInTheDocument();
  });

  it('hides toggle and publish controls for non-ADMIN roles', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url === '/api/v1/policies') return mockJsonResponse(MOCK_POLICIES_LIST);
      if (url === '/api/v1/policies/pii_disclosure') return mockJsonResponse(MOCK_POLICY_DETAIL);
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    render(<PolicyRegistryView userRole="VIEWER" />);

    expect(await screen.findByText('PII Disclosure')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /disable/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /versions/i }));
    expect(await screen.findByText(/version history \(1\)/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /publish version/i })).not.toBeInTheDocument();
  });
});
