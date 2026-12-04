import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MetricsOverviewView } from '../views/MetricsOverviewView';
import { MOCK_METRICS_SUMMARY, MOCK_METRICS_TIMESERIES } from './fixtures';

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('MetricsOverviewView', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders KPI cards, severity distribution, policy breakdown, and timeseries', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/metrics/summary')) {
        return mockJsonResponse(MOCK_METRICS_SUMMARY);
      }
      if (url.includes('/api/v1/metrics/timeseries')) {
        return mockJsonResponse(MOCK_METRICS_TIMESERIES);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    render(<MetricsOverviewView />);

    expect(await screen.findByTestId('kpi-total-calls')).toHaveTextContent('42');
    expect(screen.getByTestId('kpi-total-audits')).toHaveTextContent('39');
    expect(screen.getByTestId('kpi-avg-risk')).toHaveTextContent('48.5');
    expect(screen.getByTestId('kpi-total-violations')).toHaveTextContent('12');
    expect(screen.getByTestId('kpi-invariant-pass-rate')).toHaveTextContent('100.0%');
    expect(screen.getByTestId('kpi-pending-reviews')).toHaveTextContent('5');
    expect(screen.getByTestId('kpi-outbox-pending')).toHaveTextContent('2');

    expect(screen.getByText('pii_disclosure')).toBeInTheDocument();
    expect(screen.getByText('unauthorized_financial_guarantees')).toBeInTheDocument();
    const timeseriesTable = screen.getByRole('table');
    expect(within(timeseriesTable).getByText('audit_risk_score')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/filter metric/i), 'audit_risk_score');
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining('metric_name=audit_risk_score'),
      expect.any(Object),
    );
  });
});
