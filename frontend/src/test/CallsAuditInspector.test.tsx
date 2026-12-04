import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CallsAuditInspectorView } from '../views/CallsAuditInspectorView';
import {
  MOCK_AUDITS_LIST,
  MOCK_CALLS_LIST,
  MOCK_CALL_AUDIT_DETAIL,
} from './fixtures';

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('CallsAuditInspectorView', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('submits a test call with Idempotency-Key and opens call audit detail with highlighted evidence', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.startsWith('/api/v1/calls') && method === 'POST') {
        return mockJsonResponse(
          {
            id: 'call-1111-aaaa',
            status: 'PENDING',
            idempotency_key: 'custom-key-01',
            event_published: true,
            duplicate: false,
          },
          202,
        );
      }
      if (url.startsWith('/api/v1/calls')) {
        return mockJsonResponse(MOCK_CALLS_LIST);
      }
      if (url.startsWith('/api/v1/audits/calls/call-1111-aaaa')) {
        return mockJsonResponse(MOCK_CALL_AUDIT_DETAIL);
      }
      if (url.startsWith('/api/v1/audits')) {
        return mockJsonResponse(MOCK_AUDITS_LIST);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const user = userEvent.setup();
    render(<CallsAuditInspectorView userRole="OPERATOR" />);

    expect(await screen.findByText('demo-call-001')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /submit test call/i }));
    const keyInput = screen.getByLabelText(/idempotency-key/i);
    await user.clear(keyInput);
    await user.type(keyInput, 'custom-key-01');
    await user.click(screen.getByRole('button', { name: /submit call for audit/i }));

    expect(await screen.findByText(/submitted call call-1111-aaaa/i)).toBeInTheDocument();

    const postCall = fetchMock.mock.calls.find(
      ([u, opts]) => String(u) === '/api/v1/calls' && opts?.method === 'POST',
    );
    expect(postCall).toBeDefined();
    const sentHeaders = postCall?.[1]?.headers as Headers;
    expect(sentHeaders.get('Idempotency-Key')).toBe('custom-key-01');

    // Verify detail inspector sections: highlighted excerpt, non-suppression badge, invariants, audit logs, LLM summary
    expect(await screen.findByText(/call audit detail: call-1111-aaaa/i)).toBeInTheDocument();
    const markEl = document.querySelector('mark.excerpt-highlight');
    expect(markEl).not.toBeNull();
    expect(markEl?.textContent).toBe('123-45-6789');

    expect(
      screen.getByText(/non-suppressible \(deterministic critical\)/i),
    ).toBeInTheDocument();
    expect(screen.getByText('non_suppression_deterministic_critical')).toBeInTheDocument();
    expect(screen.getByText('audit_job.completed')).toBeInTheDocument();
    expect(screen.getByText(/high-risk pii disclosure confirmed/i)).toBeInTheDocument();

    // Toggle normalized transcript view
    await user.click(screen.getByRole('button', { name: /^normalized$/i }));
    expect(screen.getByText(/Sure, your SSN is/)).toBeInTheDocument();
  });

  it('hides Submit Test Call button for VIEWER role', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith('/api/v1/calls')) return mockJsonResponse(MOCK_CALLS_LIST);
      if (url.startsWith('/api/v1/audits')) return mockJsonResponse(MOCK_AUDITS_LIST);
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<CallsAuditInspectorView userRole="VIEWER" />);
    expect(await screen.findByText('demo-call-001')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /submit test call/i })).not.toBeInTheDocument();
  });
});
