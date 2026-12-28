import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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
import { cacheAccount, clearAccount } from '../../authProfile';
import DashboardPage from './DashboardPage';

let id = 0;
function log(partial: Record<string, unknown>) {
  return {
    id: String(++id),
    timestamp: new Date(Date.now() - 1_000).toISOString(),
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

function renderPage(path = '/') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <TooltipProvider>
        <MemoryRouter initialEntries={[path]}>
          <DashboardPage />
        </MemoryRouter>
      </TooltipProvider>
    </QueryClientProvider>,
  );
  return client;
}

beforeEach(() => {
  vi.clearAllMocks();
  id = 0;
  cacheAccount({ subject: 'test', username: 'operator', role: 'admin', scopes: ['*'] });
  apiMocks.fetchMonitorSummary.mockResolvedValue({
    snapshot: {
      requests: 500,
      blocked: 20,
      sites: 2,
      process_count: 2,
      memory_alloc: 4 * 1024 * 1024,
      host: { os: 'linux', cpu_percent: 12, memory_percent: 40, disk_percent: 55, swap_total: 1024, swap_used: 128, swap_percent: 12.5, cpu_count: 4, load1: 0.5 },
    },
    alerts: [],
  });
  apiMocks.fetchLogs.mockImplementation(async (query: { start?: string; end?: string; limit?: number }) => {
    const now = query.end ? Date.parse(query.end) : Date.now();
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
  clearAccount();
});

describe('DashboardPage', () => {
  it('loads monitor, logs, and sites then shows period block totals', async () => {
    renderPage();
    await waitFor(() => expect(apiMocks.fetchMonitorSummary).toHaveBeenCalled());
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalled());
    await waitFor(() => expect(apiMocks.fetchSites).toHaveBeenCalled());
    expect(await screen.findByText('dashboard.title')).toBeTruthy();
    const trend = await screen.findByRole('img', { name: 'dashboard.totals' });
    expect(screen.getByRole('link', { name: /dashboard.totalBlocked/ }).textContent).toContain('2');
    expect(screen.getByRole('link', { name: /dashboard.totalRequests/ }).textContent).toContain('4');
    expect(screen.getByText('dashboard.sites')).toBeTruthy();
    expect(trend.querySelectorAll('path.overview-line')).toHaveLength(2);
    expect(trend.getAttribute('aria-describedby')).toBe('dashboard-traffic-chart-description');
    expect(trend.querySelector('desc')?.textContent).toContain('dashboard.chartAccessibleDescription');
    const ranks = document.querySelectorAll('.overview-ranks li');
    expect(ranks).toHaveLength(2);
    for (const item of ranks) {
      const label = item.querySelector('a > span');
      expect(label?.previousElementSibling?.tagName).toBe('svg');
      expect(item.querySelector('small')?.textContent).toBe('50%');
      const link = item.querySelector('a')!;
      expect(new URL(link.href).searchParams.get('category')).toBe(item.getAttribute('data-category'));
    }
    expect(screen.getByText('dashboard.swap')).toBeTruthy();
    expect(screen.getByText('dashboard.reclaimSwap')).toBeTruthy();
  });

  it('inspects buckets from the keyboard and supports zoom without hijacking scroll', async () => {
    renderPage();
    const slider = await screen.findByRole('slider', { name: 'dashboard.chartInspect' });
    expect(slider.getAttribute('aria-valuemax')).toBe('59');
    fireEvent.keyDown(slider, { key: 'Home' });
    expect(slider.getAttribute('aria-valuenow')).toBe('0');
    fireEvent.keyDown(slider, { key: 'ArrowRight' });
    expect(slider.getAttribute('aria-valuenow')).toBe('1');
    fireEvent.keyDown(slider, { key: 'End' });
    expect(slider.getAttribute('aria-valuetext')).toContain('dashboard.trafficRequests 4');
    expect(slider.getAttribute('aria-valuetext')).toContain('dashboard.blocked 2');
    expect(fireEvent.wheel(slider, { deltaY: 120 })).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'common.zoomIn' }));
    expect(screen.getByRole('slider').getAttribute('aria-valuemax')).toBe('29');
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.resetChartView' }));
    expect(screen.getByRole('slider').getAttribute('aria-valuemax')).toBe('59');
  });

  it('preserves the selected site and exact time bounds in each drill-down', async () => {
    renderPage('/?site_id=s2&period=360');
    const blocked = await screen.findByRole<HTMLAnchorElement>('link', { name: /dashboard.totalBlocked/ });
    const query = apiMocks.fetchLogs.mock.calls.map(([value]) => value).find((value) => value.limit === 1000);
    expect(query).toMatchObject({ site_id: 's2', kind: 'all' });
    expect(Date.parse(query.end) - Date.parse(query.start)).toBe(360 * 60_000);
    expect(apiMocks.fetchLogs.mock.calls.every(([request]) => request.site_id === 's2')).toBe(true);
    const rank = document.querySelector<HTMLAnchorElement>('.overview-ranks [data-category="sqli"] a')!;
    const detail = document.querySelector<HTMLAnchorElement>('.overview-events li a')!;
    expect(new URL(detail.href).pathname).toMatch(/^\/logs\/.+/);
    for (const link of [blocked, rank, detail]) {
      const params = new URL(link.href).searchParams;
      expect(params.get('site_id')).toBe('s2');
      expect(params.get('start')).toBe(query.start);
      expect(params.get('end')).toBe(query.end);
    }
    expect(new URL(blocked.href).searchParams.get('action')).toBe('block');
    expect(new URL(rank.href).searchParams.get('category')).toBe('sqli');
  });

  it('validates local dates and pins an applied historical range across realtime updates', async () => {
    const client = renderPage('/?site_id=s1');
    await screen.findByRole('slider');
    fireEvent.click(screen.getByRole('button', { name: /dashboard.statsWindow/ }));
    fireEvent.click(await screen.findByRole('button', { name: 'dashboard.customRange' }));
    const apply = screen.getByRole<HTMLButtonElement>('button', { name: 'dashboard.applyRange' });
    const start = '2026-06-05T09:10';
    const end = '2026-06-05T10:20';
    fireEvent.change(screen.getByLabelText('dashboard.rangeStart'), { target: { value: start } });
    fireEvent.change(screen.getByLabelText('dashboard.rangeEnd'), { target: { value: start } });
    expect(apply.disabled).toBe(true);
    expect(screen.getByText('dashboard.invalidRange')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('dashboard.rangeEnd'), { target: { value: end } });
    expect(apply.disabled).toBe(false);
    apiMocks.fetchLogs.mockClear();
    fireEvent.click(apply);
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledWith(expect.objectContaining({
      start: new Date(start).toISOString(), end: new Date(end).toISOString(), limit: 1000, site_id: 's1',
    })));
    await screen.findByRole('slider');
    apiMocks.fetchLogs.mockClear();
    await act(async () => { await client.invalidateQueries({ queryKey: ['dashboard-period-logs'] }); });
    expect(apiMocks.fetchLogs).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.manualRefresh' }));
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledTimes(2));
  });

  it('pauses realtime invalidations but still accepts an explicit refresh', async () => {
    const client = renderPage();
    await screen.findByRole('slider');
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.pauseAutoRefresh' }));
    expect(screen.getByText('dashboard.autoRefreshPaused')).toBeTruthy();
    apiMocks.fetchLogs.mockClear();
    await act(async () => { await client.invalidateQueries(); });
    expect(apiMocks.fetchLogs).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.manualRefresh' }));
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledTimes(2));
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.resumeAutoRefresh' }));
    expect(screen.getByText('dashboard.last60s')).toBeTruthy();
  });

  it('distinguishes missing log access, a failed request, and a quiet period', async () => {
    cacheAccount({ role: 'operator', scopes: ['read:monitor'] });
    renderPage();
    await screen.findByText('dashboard.swap');
    expect(apiMocks.fetchSites).not.toHaveBeenCalled();
    expect(apiMocks.fetchLogs).not.toHaveBeenCalled();
    expect(screen.getByText('dashboard.noLogAccess')).toBeTruthy();
    expect(screen.queryByText('dashboard.reclaimSwap')).toBeNull();
    expect(screen.queryByText('dashboard.reclaimMemory')).toBeNull();
    expect(screen.queryByText('dashboard.noTraffic')).toBeNull();
    expect(screen.queryByText('dashboard.events')).toBeNull();

    cleanup();
    cacheAccount({ role: 'operator', scopes: ['read:logs'] });
    apiMocks.fetchMonitorSummary.mockClear();
    apiMocks.fetchLogs.mockImplementation(async ({ limit }) => {
      if (limit === 1000) throw new Error('unavailable');
      return { items: [], total: 0 };
    });
    renderPage();
    const alert = await screen.findByRole('alert');
    expect(apiMocks.fetchMonitorSummary).not.toHaveBeenCalled();
    expect(screen.queryByText('dashboard.noTraffic')).toBeNull();
    apiMocks.fetchLogs.mockResolvedValue({ items: [], total: 0 });
    fireEvent.click(within(alert).getByRole('button', { name: 'common.retry' }));
    await screen.findByText('dashboard.noTraffic');
    expect(screen.getByText('dashboard.noThreats')).toBeTruthy();
    expect(screen.queryByRole('slider')).toBeNull();
  });

  it('shows a sample notice and reports a lower bound for live blocks on capped pages', async () => {
    apiMocks.fetchLogs.mockResolvedValue({ items: [log({ action: 'block', category: 'sqli' })], total: 375 });
    renderPage();
    await screen.findByRole('slider');
    const notes = screen.getAllByRole('button', { name: /dashboard.sampleInfo/ });
    expect(notes).toHaveLength(2);
    expect(notes[0].textContent).toContain('375');
    expect(screen.getByText('≥1')).toBeTruthy();
  });

  it('reclaims memory through mutation and reports success', async () => {
    apiMocks.reclaimSystemResources.mockResolvedValue({
      ok: true,
      actions: [{ name: 'gc', ok: true }, { name: 'trim', ok: true }],
    });
    renderPage();
    await waitFor(() => expect(apiMocks.fetchMonitorSummary).toHaveBeenCalled());
    const memoryBtn = await screen.findByRole('button', { name: 'dashboard.reclaimMemory' });
    expect(memoryBtn).toBeTruthy();
    fireEvent.click(memoryBtn);
    await waitFor(() => expect(toastMocks.success).toHaveBeenCalled());
    expect(apiMocks.reclaimSystemResources.mock.calls[0]?.[0]).toBe('memory');
  });

  it('hides swap metrics and reclaim action when swap is disabled', async () => {
    apiMocks.fetchMonitorSummary.mockResolvedValue({ snapshot: { requests: 500, host: { os: 'linux', swap_total: 0, swap_used: 0, swap_percent: 0 } }, alerts: [] });
    renderPage();
    await waitFor(() => expect(screen.getByRole('status').getAttribute('data-state')).toBe('online'));
    expect(screen.queryByText('dashboard.swap')).toBeNull();
    expect(screen.queryByText('dashboard.reclaimSwap')).toBeNull();
  });

  it('labels Windows page-file metrics without offering Linux-only swap recycling', async () => {
    apiMocks.fetchMonitorSummary.mockResolvedValue({ snapshot: { requests: 500, host: { os: 'windows', swap_total: 1024, swap_used: 128, swap_percent: 12.5 } }, alerts: [] });
    renderPage();
    await waitFor(() => expect(screen.getByRole('status').getAttribute('data-state')).toBe('online'));
    expect(screen.getByText('dashboard.pageFile')).toBeTruthy();
    expect(screen.queryByText('dashboard.reclaimSwap')).toBeNull();
  });

  it('excludes service/telemetry categories and normalizes threat categories', async () => {
    apiMocks.fetchLogs.mockImplementation(async () => ({
      items: [
        log({ action: 'block', category: 'api-security' }),
        log({ action: 'block', category: 'api_security' }),
        log({ action: 'block', category: 'apisec' }),
        log({ action: 'error', category: 'origin_capacity' }),
        log({ action: 'error', category: 'proxy_error' }),
        log({ action: 'error', category: 'ui_error' }),
        log({ action: 'error', category: 'adapter_telemetry' }),
        log({ action: 'challenge', category: 'detection_budget' }),
        log({ action: 'pass', category: 'normal' }),
      ],
      total: 9,
    }));
    renderPage();
    await waitFor(() => expect(document.querySelectorAll('.overview-ranks li')).toHaveLength(1));
    const apiSecurity = document.querySelector('.overview-ranks li[data-category="api_security"]');
    expect(apiSecurity).not.toBeNull();
    expect(apiSecurity?.querySelector('a > svg:first-child')).not.toBeNull();
    expect(apiSecurity?.textContent).toContain('securityCategories.apiSecurity');
    expect(apiSecurity?.querySelector('b')?.textContent).toBe('3');
    expect(apiSecurity?.querySelector('small')?.textContent).toBe('100%');
    expect(document.querySelector('.overview-ranks li[data-category="proxy_error"]')).toBeNull();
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
    const swapBtn = await screen.findByRole('button', { name: 'dashboard.reclaimSwap' });
    expect(swapBtn).toBeTruthy();
    fireEvent.click(swapBtn);
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('permission denied'));
  });
});
