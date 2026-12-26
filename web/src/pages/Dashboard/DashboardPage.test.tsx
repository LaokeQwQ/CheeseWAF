import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  fetchLogs: vi.fn(),
  fetchMonitorSummary: vi.fn(),
  fetchSites: vi.fn(),
  reclaimSystemResources: vi.fn(),
}));

const toastMocks = vi.hoisted(() => ({
  error: vi.fn(),
  success: vi.fn(),
  warning: vi.fn(),
}));

vi.mock('sonner', () => ({
  toast: toastMocks,
  Toaster: () => null,
}));

vi.mock('react-i18next', () => ({
  initReactI18next: { type: '3rdParty', init: () => undefined },
  useTranslation: () => ({ t: (key: string, opts?: Record<string, unknown>) => (opts ? `${key}:${JSON.stringify(opts)}` : key) }),
}));

vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  return { ...actual, ...apiMocks };
});

import { TooltipProvider } from '@/components/ui';
import DashboardPage from './DashboardPage';

function log(partial: Record<string, unknown>) {
  return {
    id: String(Math.random()),
    timestamp: new Date().toISOString(),
    client_ip: '1.1.1.1',
    method: 'GET',
    uri: '/',
    action: 'pass',
    category: '',
    severity: '',
    status_code: 200,
    latency: 2_000_000,
    message: '',
    ...partial,
  };
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <TooltipProvider>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </TooltipProvider>
    </QueryClientProvider>,
  );
  return client;
}

beforeEach(() => {
  vi.clearAllMocks();
  apiMocks.fetchMonitorSummary.mockResolvedValue({
    snapshot: {
      requests: 500,
      blocked: 20,
      sites: 2,
      process_count: 2,
      memory_alloc: 4 * 1024 * 1024,
      host: { cpu_percent: 12, memory_percent: 40, disk_percent: 55, swap_percent: 5, cpu_count: 4, load1: 0.5 },
    },
    alerts: [],
  });
  apiMocks.fetchLogs.mockImplementation(async (query: { start?: string; end?: string; limit?: number }) => {
    const now = Date.now();
    return {
      items: [
        log({ action: 'block', category: 'sqli', timestamp: new Date(now - 10_000).toISOString(), latency: 5_000_000 }),
        log({ action: 'block', category: 'xss', timestamp: new Date(now - 20_000).toISOString() }),
        log({ action: 'pass', timestamp: new Date(now - 5_000).toISOString() }),
        log({ action: 'pass', timestamp: new Date(now - 2_000).toISOString() }),
      ].slice(0, query.limit ?? 100),
      total: 4,
    };
  });
  apiMocks.fetchSites.mockResolvedValue([
    { id: 's1', name: 'one', domains: ['a.com'], upstreams: ['127.0.0.1:1'], enabled: true },
    { id: 's2', name: 'two', domains: ['b.com'], upstreams: ['127.0.0.1:2'], enabled: false },
  ]);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('DashboardPage', () => {
  it('loads monitor, logs, and sites then shows period block totals', async () => {
    renderPage();
    await waitFor(() => expect(apiMocks.fetchMonitorSummary).toHaveBeenCalled());
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalled());
    await waitFor(() => expect(apiMocks.fetchSites).toHaveBeenCalled());
    expect(await screen.findByText('dashboard.title')).toBeTruthy();
    const blocks = screen.getByText('dashboard.totalBlocked').closest('article');
    await waitFor(() => expect(blocks?.querySelector('strong')?.textContent).toBe('2'));
    expect(blocks?.querySelector('em')?.textContent).toBe('50%');
    expect(screen.getByText('dashboard.sites')).toBeTruthy();
  });

  it('distinguishes window totals from the latest page without fetching extra log pages', async () => {
    apiMocks.fetchLogs.mockImplementation(async ({ limit }) => ({
      items: [log({ action: 'block' }), log({})],
      total: limit === 180 ? 600 : 8000,
    }));
    renderPage();
    const requests = screen.getByText('dashboard.totalRequests').closest('article');
    await waitFor(() => expect(requests?.querySelector('strong')?.textContent).toBe((8000).toLocaleString()));

    await waitFor(() => expect(screen.getAllByText('dashboard.sampleBlocked')).toHaveLength(2));
    const sample = screen.getAllByText('dashboard.sampleBlocked');
    const blocks = sample[0].closest('article');
    expect(blocks?.querySelector('strong')?.textContent).toBe('1');
    expect(blocks?.querySelector('em')?.textContent).toContain('dashboard.sampleSize');
    expect(screen.getByText('dashboard.responseSpeed').closest('article')?.textContent).toContain('dashboard.sampleSize');
    expect(screen.getByText('dashboard.liveRequests').parentElement?.querySelector('strong')?.textContent).toBe('600');
    expect(sample[1].parentElement?.querySelector('strong')?.textContent).toBe('1');
    expect(screen.getByText('dashboard.liveRate').parentElement?.querySelector('strong')?.textContent).toBe('10/s');
    expect(apiMocks.fetchLogs).toHaveBeenCalledTimes(2);
  });

  it('does not invent totals or a request rate from an inconsistent log page', async () => {
    apiMocks.fetchLogs.mockResolvedValue({ items: [log({})], total: 0 });
    renderPage();
    await screen.findByText('dashboard.noSampleSecurityEvents');
    for (const metric of ['totalRequests', 'liveRequests', 'liveRate']) {
      expect(screen.getByText('dashboard.' + metric).parentElement?.querySelector('strong')?.textContent).toBe('—');
    }
  });

  it('distinguishes a complete empty window from unavailable data', async () => {
    apiMocks.fetchLogs.mockResolvedValue({ items: [], total: 0 });
    renderPage();
    const requests = screen.getByText('dashboard.totalRequests').closest('article');
    await waitFor(() => expect(requests?.querySelector('strong')?.textContent).toBe('0'));
    expect(screen.getByText('dashboard.totalBlocked').closest('article')?.querySelector('strong')?.textContent).toBe('0');
    expect(screen.queryByText('dashboard.sampleBlocked')).toBeNull();
    expect(screen.getByText('dashboard.responseSpeed').closest('article')?.querySelector('strong')?.textContent).toBe('—');
  });

  it('ignores realtime invalidations while paused, allows manual refresh, then resumes', async () => {
    const client = renderPage();
    await screen.findByText('50%', { selector: '.metric-card em' });
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.pauseAutoRefresh' }));
    vi.clearAllMocks();
    await act(async () => { await client.invalidateQueries(); });
    expect(apiMocks.fetchLogs).not.toHaveBeenCalled();
    expect(apiMocks.fetchMonitorSummary).not.toHaveBeenCalled();
    expect(apiMocks.fetchSites).not.toHaveBeenCalled();

    fireEvent.click(screen.getAllByRole('button', { name: 'dashboard.manualRefresh' })[0]);
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledTimes(2));
    expect(apiMocks.fetchMonitorSummary).toHaveBeenCalledTimes(1);
    expect(apiMocks.fetchSites).toHaveBeenCalledTimes(1);
    await act(async () => { await client.invalidateQueries(); });
    expect(apiMocks.fetchLogs).toHaveBeenCalledTimes(2);
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.resumeAutoRefresh' }));
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledTimes(4));
  });

  it('defers realtime refreshes in hidden tabs until they become visible', async () => {
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    const client = renderPage();
    await screen.findByText('50%', { selector: '.metric-card em' });
    hidden.mockReturnValue(true);
    fireEvent(document, new Event('visibilitychange'));
    vi.clearAllMocks();
    await act(async () => { await client.invalidateQueries(); });
    expect(apiMocks.fetchLogs).not.toHaveBeenCalled();
    expect(apiMocks.fetchMonitorSummary).not.toHaveBeenCalled();
    hidden.mockReturnValue(false);
    fireEvent(document, new Event('visibilitychange'));
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledTimes(2));
    expect(apiMocks.fetchMonitorSummary).toHaveBeenCalledTimes(1);
  });

  it('reclaims memory through mutation and reports success', async () => {
    apiMocks.reclaimSystemResources.mockResolvedValue({
      ok: true,
      actions: [{ name: 'gc', ok: true }, { name: 'trim', ok: true }],
    });
    renderPage();
    await waitFor(() => expect(apiMocks.fetchMonitorSummary).toHaveBeenCalled());
    await screen.findByText('dashboard.resources');
    const memoryBtn = screen.getByText('dashboard.reclaimMemory').closest('button');
    expect(memoryBtn).toBeTruthy();
    fireEvent.click(memoryBtn!);
    await waitFor(() => expect(apiMocks.reclaimSystemResources).toHaveBeenCalled());
    expect(apiMocks.reclaimSystemResources.mock.calls[0]?.[0]).toBe('memory');
    expect(toastMocks.success).toHaveBeenCalled();
  });

  it('does not report cached monitor data as online after a failed refresh', async () => {
    const client = renderPage();
    await waitFor(() => expect(screen.getByRole('status').getAttribute('data-state')).toBe('online'));
    apiMocks.fetchMonitorSummary.mockRejectedValue(new Error('connection unavailable'));
    await client.refetchQueries({ queryKey: ['monitor-summary'] });
    await waitFor(() => expect(screen.getByRole('status').getAttribute('data-state')).toBe('offline'));
    expect(screen.getByRole('status').textContent).toBe('shell.connectionOffline');
    apiMocks.fetchMonitorSummary.mockResolvedValue({ snapshot: { requests: 1, host: {} } });
    await client.refetchQueries({ queryKey: ['monitor-summary'] });
    await waitFor(() => expect(screen.getByRole('status').getAttribute('data-state')).toBe('online'));
  });

  it('surfaces reclaim failures', async () => {
    apiMocks.reclaimSystemResources.mockRejectedValue(new Error('permission denied'));
    renderPage();
    await waitFor(() => expect(apiMocks.fetchMonitorSummary).toHaveBeenCalled());
    await screen.findByText('dashboard.resources');
    const swapBtn = screen.getByText('dashboard.reclaimSwap').closest('button');
    expect(swapBtn).toBeTruthy();
    fireEvent.click(swapBtn!);
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('permission denied'));
  });
});
