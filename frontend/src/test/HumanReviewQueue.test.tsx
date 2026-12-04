import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HumanReviewQueueView } from '../views/HumanReviewQueueView';
import { MOCK_REVIEWS_LIST } from './fixtures';

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('HumanReviewQueueView', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('disables FALSE_POSITIVE for DETERMINISTIC CRITICAL violations and allows claim/decision', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.startsWith('/api/v1/reviews/viol-crit-1/claim') && method === 'POST') {
        return mockJsonResponse({
          ...MOCK_REVIEWS_LIST.items[0],
          review: {
            id: 'rev-1',
            status: 'NEEDS_INVESTIGATION',
            workflow_state: 'IN_REVIEW',
            reviewer_id: 'reviewer',
            assigned_to: 'reviewer',
            comments: null,
            reviewed_at: null,
            updated_at: '2026-12-04T10:05:00Z',
          },
        });
      }
      if (url.startsWith('/api/v1/reviews/viol-crit-1/decision') && method === 'POST') {
        return mockJsonResponse({
          ...MOCK_REVIEWS_LIST.items[0],
          review: {
            id: 'rev-1',
            status: 'CONFIRMED',
            workflow_state: 'RESOLVED',
            reviewer_id: 'reviewer',
            assigned_to: 'reviewer',
            comments: 'Confirmed SSN leak',
            reviewed_at: '2026-12-04T10:06:00Z',
            updated_at: '2026-12-04T10:06:00Z',
          },
        });
      }
      if (url.startsWith('/api/v1/reviews')) {
        return mockJsonResponse(MOCK_REVIEWS_LIST);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const user = userEvent.setup();
    render(<HumanReviewQueueView userRole="REVIEWER" />);

    expect(
      await screen.findByText(/deterministic critical findings cannot be suppressed per safety invariant/i),
    ).toBeInTheDocument();

    // Deterministic CRITICAL violation has FALSE_POSITIVE disabled
    const critFalsePositiveRadio = document.getElementById(
      'decision-viol-crit-1-FALSE_POSITIVE',
    ) as HTMLInputElement;
    expect(critFalsePositiveRadio).toBeDisabled();

    // Non-critical LLM violation allows FALSE_POSITIVE
    const llmFalsePositiveRadio = document.getElementById(
      'decision-viol-llm-2-FALSE_POSITIVE',
    ) as HTMLInputElement;
    expect(llmFalsePositiveRadio).not.toBeDisabled();

    // Claim and submit CONFIRMED decision on viol-crit-1
    const claimButtons = screen.getAllByRole('button', { name: /^claim$/i });
    await user.click(claimButtons[0]);
    expect(await screen.findByText(/claimed violation viol-cri/i)).toBeInTheDocument();

    const commentInput = screen.getByLabelText(/comments for viol-crit-1/i);
    await user.type(commentInput, 'Confirmed SSN leak');
    const submitButtons = screen.getAllByRole('button', { name: /submit decision/i });
    await user.click(submitButtons[0]);

    expect(await screen.findByText(/recorded confirmed decision/i)).toBeInTheDocument();
  });

  it('surfaces backend 409 conflict errors gracefully', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/claim') && init?.method === 'POST') {
        return mockJsonResponse(
          { detail: 'Review is already claimed by another reviewer' },
          409,
        );
      }
      if (url.startsWith('/api/v1/reviews')) {
        return mockJsonResponse(MOCK_REVIEWS_LIST);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    render(<HumanReviewQueueView userRole="REVIEWER" />);

    const claimButtons = await screen.findAllByRole('button', { name: /^claim$/i });
    await user.click(claimButtons[0]);

    expect(await screen.findByRole('alert')).toHaveTextContent(
      /conflict \(409\): review is already claimed by another reviewer/i,
    );
  });
});
