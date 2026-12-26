import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  fetchLogEvent: vi.fn(),
  analyzeLogReferenceStream: vi.fn(),
}));

vi.mock('react-i18next', () => ({
  initReactI18next: { type: '3rdParty', init: () => undefined },
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  return { ...actual, ...apiMocks };
});

import LogDetailPage from './LogDetailPage';

function renderDetail(reference = 'trace-1') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/logs/${reference}`]}>
        <Routes>
          <Route path="/logs/:traceId" element={<LogDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  apiMocks.fetchLogEvent.mockResolvedValue({
    id: 'evt-1',
    trace_id: 'trace-1',
    timestamp: '2026-07-17T10:00:00Z',
    client_ip: '203.0.113.9',
    method: 'POST',
    uri: '/api/login',
    action: 'block',
    category: 'sqli',
    severity: 'high',
    status_code: 403,
    message: 'union select blocked',
  });
});

afterEach(() => {
  cleanup();
});

describe('LogDetailPage', () => {
  it('returns to the same filters without carrying unrelated query parameters', async () => {
    renderDetail('trace-1?kind=all&category=api-security&action=block&site_id=shop%2Fa&search=abc&limit=100&before_id=old');
    const backLink = await screen.findByRole('link', { name: 'logs.backToLogs' });
    const href = new URL(backLink.getAttribute('href')!, 'https://example.test');
    expect(href.pathname).toBe('/logs');
    expect(Object.fromEntries(href.searchParams)).toEqual({
      kind: 'all', category: 'api_security', action: 'block', site_id: 'shop/a', search: 'abc',
    });
  });

  it('preserves a route reference containing a literal percent sign', async () => {
    renderDetail('trace%25ref');
    await waitFor(() => expect(apiMocks.fetchLogEvent).toHaveBeenCalledWith('trace%ref'));
  });
  it('loads event by route reference', async () => {
    renderDetail('trace-1');
    await waitFor(() => expect(apiMocks.fetchLogEvent).toHaveBeenCalledWith('trace-1'));
    expect(await screen.findByText('/api/login')).toBeTruthy();
    expect(screen.getByText('union select blocked')).toBeTruthy();
    expect(screen.getByText('203.0.113.9')).toBeTruthy();
  });

  it('shows available evidence, keeps operations signals and runs analysis only on request', async () => {
    apiMocks.fetchLogEvent.mockResolvedValueOnce({
      id: 'event-23',
      trace_id: 'trace-23',
      timestamp: '2026-07-17T10:00:00Z',
      client_ip: '203.0.113.10',
      method: 'GET',
      uri: '/api/reports',
      action: 'block',
      status_code: 403,
      user_agent: 'Test client',
      metadata: { semantic_anomaly_score: 0.72 },
    });
    apiMocks.analyzeLogReferenceStream.mockResolvedValueOnce({
      log_id: 'event-23', risk: 'low', summary: 'Report ready', ai_used: true, evidence: [], recommended_actions: [],
    });
    renderDetail('trace-23');
    expect(await screen.findByText('logs.viewSecurity')).toBeTruthy();
    expect(screen.getByText('Test client')).toBeTruthy();
    expect(screen.queryByText('logs.payload')).toBeNull();
    expect(screen.getByText('0.72')).toBeTruthy();
    expect(apiMocks.analyzeLogReferenceStream).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'ai.run' }));
    expect(await screen.findByText('Report ready')).toBeTruthy();
    expect(apiMocks.analyzeLogReferenceStream.mock.calls[0][0]).toBe('trace-23');
    expect(screen.getByRole('button', { name: 'ai.reanalyze' })).toBeTruthy();
  });

  it('shows error state when event is missing', async () => {
    apiMocks.fetchLogEvent.mockRejectedValue(new Error('not found'));
    renderDetail('missing');
    await waitFor(() => expect(apiMocks.fetchLogEvent).toHaveBeenCalledWith('missing'));
    expect(await screen.findByText('not found')).toBeTruthy();
  });
});
