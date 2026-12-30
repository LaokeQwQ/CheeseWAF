import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cacheAccount, clearAccount } from '../../authProfile';

const apiMocks = vi.hoisted(() => ({
  fetchMonitorSummary: vi.fn(),
}));

const notifierMocks = vi.hoisted(() => ({
  fetchNotifierProviders: vi.fn(),
  testNotifierProvider: vi.fn(),
}));

vi.mock('react-i18next', () => ({
  initReactI18next: { type: '3rdParty', init: () => undefined },
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  return { ...actual, ...apiMocks };
});

vi.mock('../../api/notifiers', () => notifierMocks);

const toastMocks = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn() }));
vi.mock('sonner', () => ({ toast: toastMocks, Toaster: () => null }));

import MonitorPage from './MonitorPage';

const scrollIntoView = Element.prototype.scrollIntoView;

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter><MonitorPage /></MemoryRouter>
    </QueryClientProvider>,
  );
  return client;
}

beforeEach(() => {
  vi.clearAllMocks();
  Element.prototype.scrollIntoView = vi.fn();
  notifierMocks.fetchNotifierProviders.mockResolvedValue({ providers: [], count: 0 });
});

afterEach(() => {
  cleanup();
  Element.prototype.scrollIntoView = scrollIntoView;
  clearAccount();
});

describe('MonitorPage', () => {
  it('renders live metrics and alerts from monitor summary', async () => {
    apiMocks.fetchMonitorSummary.mockResolvedValue({
      snapshot: {
        requests: 1200,
        blocked: 48,
        process_count: 3,
        memory_alloc: 8 * 1024 * 1024,
        disk_usage: { data: 100 * 1024 * 1024, logs: 20 * 1024 * 1024 },
      },
      alerts: [
        { rule_id: 'r1', name: 'High block rate', severity: 'high', message: 'blocked spike', value: 40, threshold: 20 },
      ],
    });
    renderPage();
    await waitFor(() => expect(apiMocks.fetchMonitorSummary).toHaveBeenCalled());
    expect(await screen.findByText('1200')).toBeTruthy();
    expect(screen.getByText('48')).toBeTruthy();
    expect(screen.getByText('High block rate')).toBeTruthy();
    expect(screen.getByText('blocked spike')).toBeTruthy();
    expect(screen.getByText('40 / 20')).toBeTruthy();
  });

  it('shows the recent capacity sample separately and links readers to matching logs', async () => {
    cacheAccount({ scopes: ['read:monitor', 'read:logs'] });
    apiMocks.fetchMonitorSummary.mockResolvedValue({
      snapshot: { requests: 1210, blocked: 7, origin_capacity_rejections_recent: 17 },
      alerts: [],
    });
    renderPage();
    const link = await screen.findByRole('link', { name: 'monitor.relatedLogs' });
    expect(link.getAttribute('href')).toBe('/logs?kind=all&action=error&category=origin_capacity');
    expect(screen.getByText('17')).toBe(link.closest('dd'));
    expect(screen.getByText('monitor.originCapacitySample')).toBeTruthy();
    expect(screen.getByText('1210')).toBeTruthy();
    expect(screen.getByText('7')).toBeTruthy();
    expect(apiMocks.fetchMonitorSummary).toHaveBeenCalledTimes(1);
  });

  it.each([
    [{}, 'monitor.noSample', ['read:monitor', 'read:logs']],
    [{ origin_capacity_rejections_recent: 0 }, '0', ['read:monitor', 'read:logs']],
    [{ origin_capacity_rejections_recent: 12 }, '12', ['read:monitor']],
  ] as const)('renders %o without a log link when unavailable, zero or unauthorized', async (sample, label, scopes) => {
    cacheAccount({ scopes: [...scopes] });
    apiMocks.fetchMonitorSummary.mockResolvedValue({ snapshot: { requests: 932, ...sample }, alerts: [] });
    renderPage();
    await screen.findByText('932');
    const stat = screen.getByText('monitor.originCapacityRejections').closest('div');
    expect(stat?.querySelector('dd')?.textContent).toBe(label);
    expect(screen.queryByRole('link', { name: 'monitor.relatedLogs' })).toBeNull();
  });

  it('lists configured notifier providers without secrets', async () => {
    apiMocks.fetchMonitorSummary.mockResolvedValue({ snapshot: { requests: 0, blocked: 0, disk_usage: {} }, alerts: [] });
    notifierMocks.fetchNotifierProviders.mockResolvedValue({
      providers: [{ id: 'ops', name: 'Ops', type: 'webhook', enabled: true, configured: true }],
      count: 1,
    });
    renderPage();
    expect(await screen.findByText('Ops')).toBeTruthy();
    expect(screen.getByText('webhook')).toBeTruthy();
    expect(screen.getByText('monitor.notifierTest')).toBeTruthy();
  });

  it('ignores realtime stats while paused and resumes on demand', async () => {
    apiMocks.fetchMonitorSummary.mockResolvedValue({ snapshot: { requests: 314 }, alerts: [] });
    const client = renderPage();
    await screen.findByText('314');
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.pauseAutoRefresh' }));
    apiMocks.fetchMonitorSummary.mockResolvedValue({ snapshot: { requests: 415 }, alerts: [] });
    await act(async () => { await client.invalidateQueries({ queryKey: ['monitor-summary'] }); });
    expect(apiMocks.fetchMonitorSummary).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.resumeAutoRefresh' }));
    await screen.findByText('415');
  });

  it('shows loading placeholders before data arrives', async () => {
    let resolve!: (value: unknown) => void;
    apiMocks.fetchMonitorSummary.mockReturnValue(new Promise((ok) => { resolve = ok; }));
    renderPage();
    expect(screen.getAllByText('—').length).toBeGreaterThan(0);
    resolve({ snapshot: { requests: 1, blocked: 0, process_count: 1, memory_alloc: 0, disk_usage: {} }, alerts: [] });
    await waitFor(() => expect(screen.getAllByText('1').length).toBeGreaterThan(0));
  });

  it('keeps the selected alert severity through a manual refresh, even if no rows still match', async () => {
    const high = { rule_id: 'high', name: 'Too many requests', severity: 'high' };
    const warning = { rule_id: 'disk', name: 'Low disk space', severity: 'warn', starts_at: '2026-12-26T08:00:00Z' };
    apiMocks.fetchMonitorSummary.mockResolvedValueOnce({ alerts: [warning, high] }).mockResolvedValue({ alerts: [high] });
    renderPage();
    const filter = await screen.findByRole('combobox', { name: 'monitor.severity' });
    fireEvent.click(filter);
    fireEvent.click(await screen.findByRole('option', { name: 'monitor.warning' }));
    expect(screen.getByText('Low disk space')).toBeTruthy();
    expect(screen.queryByText('Too many requests')).toBeNull();
    expect(screen.getByText('1 / 2')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.pauseAutoRefresh' }));
    expect(screen.getByRole('button', { name: 'dashboard.resumeAutoRefresh' }).getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(screen.getByRole('button', { name: 'dashboard.manualRefresh' }));
    expect(await screen.findByText('common.noData')).toBeTruthy();
    expect(filter.textContent).toBe('monitor.warning');
    expect(notifierMocks.fetchNotifierProviders).toHaveBeenCalledTimes(2);
    fireEvent.click(filter);
    fireEvent.click(await screen.findByRole('option', { name: 'monitor.allSeverities' }));
    expect(screen.getByText('Too many requests')).toBeTruthy();
  });

  it.each([
    ['linux', 0, null],
    ['linux', 1024, 'dashboard.swap'],
    ['windows', 1024, 'dashboard.pageFile'],
  ] as const)('renders %s swap capacity of %i only when enabled and leaves missing process counts unknown', async (os, swap_total, expected) => {
    apiMocks.fetchMonitorSummary.mockResolvedValue({
      snapshot: { uptime_seconds: 0, host: { os, swap_total, swap_used: 0, swap_percent: 0 } },
      alerts: [],
    });
    renderPage();
    expect(await screen.findByText('dashboard.systemLoad')).toBeTruthy();
    expect(screen.getByText('monitor.processes').nextElementSibling?.textContent).toBe('—');
    const zero = new Intl.NumberFormat(undefined, { style: 'unit', unit: 'second', unitDisplay: 'short' }).format(0);
    expect(screen.getByText(/monitor\.uptime/).textContent).toContain(zero);
    expect(Boolean(screen.queryByText('dashboard.swap'))).toBe(expected === 'dashboard.swap');
    expect(Boolean(screen.queryByText('dashboard.pageFile'))).toBe(expected === 'dashboard.pageFile');
  });

  it('does not expose notifier configuration or allow read-only users to test delivery', async () => {
    cacheAccount({ scopes: ['read:monitor'] });
    apiMocks.fetchMonitorSummary.mockResolvedValue({ alerts: [] });
    notifierMocks.fetchNotifierProviders.mockResolvedValue({
      providers: [{ id: 'ops', type: 'webhook', enabled: true, configured: true, secret: 'not-for-display' }], count: 1,
    });
    renderPage();
    const button = await screen.findByRole<HTMLButtonElement>('button', { name: 'monitor.notifierTest · ops' });
    expect(button.disabled).toBe(true);
    fireEvent.click(button);
    expect(notifierMocks.testNotifierProvider).not.toHaveBeenCalled();
    expect(screen.queryByText(/not-for-display/)).toBeNull();
    expect(screen.getByText(/monitor\.testReadOnly/)).toBeTruthy();
  });

  it('tests only ready channels and reports a failed delivery rather than a false success', async () => {
    cacheAccount({ scopes: ['write:monitor'] });
    apiMocks.fetchMonitorSummary.mockResolvedValue({ alerts: [] });
    notifierMocks.fetchNotifierProviders.mockResolvedValue({
      count: 3,
      providers: [
        { id: 'ops', type: 'webhook', enabled: true, configured: true },
        { id: 'disabled', type: 'smtp', enabled: false, configured: true },
        { id: 'missing', type: 'smtp', enabled: true, configured: false },
      ],
    });
    notifierMocks.testNotifierProvider.mockResolvedValueOnce({ delivered: false }).mockResolvedValueOnce({ delivered: true });
    renderPage();
    const [ops, disabled, missing] = await screen.findAllByRole<HTMLButtonElement>('button', { name: /monitor\.notifierTest/ });
    expect(disabled.disabled).toBe(true);
    expect(missing.disabled).toBe(true);
    fireEvent.click(ops);
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('monitor.notifierTestFailed'));
    expect(toastMocks.success).not.toHaveBeenCalled();
    await waitFor(() => expect(ops.disabled).toBe(false));
    fireEvent.click(ops);
    await waitFor(() => expect(toastMocks.success).toHaveBeenCalledWith('monitor.notifierTestOk'));
    expect(notifierMocks.testNotifierProvider.mock.calls.map(([id]) => id)).toEqual(['ops', 'ops']);
  });

  it('keeps notification channels visible when metrics fail and retries only the failed request', async () => {
    apiMocks.fetchMonitorSummary.mockRejectedValueOnce(new Error('unavailable')).mockResolvedValue({ alerts: [] });
    renderPage();
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(await screen.findByText('monitor.notifierEmpty')).toBeTruthy();
    expect(screen.queryByText('monitor.noAlerts')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'common.retry' }));
    expect(await screen.findByText('monitor.noAlerts')).toBeTruthy();
    expect(apiMocks.fetchMonitorSummary).toHaveBeenCalledTimes(2);
    expect(notifierMocks.fetchNotifierProviders).toHaveBeenCalledTimes(1);
  });
});
