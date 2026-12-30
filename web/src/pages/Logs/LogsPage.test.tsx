import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  fetchLogs: vi.fn(),
}));

vi.mock('react-i18next', () => ({
  initReactI18next: { type: '3rdParty', init: () => undefined },
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  return { ...actual, ...apiMocks };
});

import LogsPage from './LogsPage';

const items = [
  {
    id: '1',
    timestamp: '2026-07-17T10:00:00Z',
    client_ip: '203.0.113.1',
    method: 'GET',
    uri: '/wp-login.php',
    action: 'block',
    category: 'sqli',
    severity: 'high',
    status_code: 403,
    message: 'union select',
    trace_id: 'trace-block',
    country: 'CN',
  },
  {
    id: '2',
    timestamp: '2026-07-17T10:01:00Z',
    client_ip: '198.51.100.2',
    method: 'GET',
    uri: '/assets/app.js',
    action: 'pass',
    category: '',
    severity: '',
    status_code: 200,
    message: '',
    trace_id: 'trace-pass',
    country: 'US',
  },
];

function renderPage(path = '/logs') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/logs" element={<LogsPage />} />
          <Route path="/logs/:traceId" element={<div>detail route</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  apiMocks.fetchLogs.mockImplementation((params: { kind?: string; search?: string; limit?: number }) => {
    let filtered = [...items];
    if (params.kind === 'security') {
      filtered = filtered.filter((entry) => Boolean(entry.category) || ['block', 'challenge', 'log', 'monitor'].includes(entry.action) || [403, 429].includes(entry.status_code));
    } else if (params.kind === 'access') {
      filtered = filtered.filter((entry) => !entry.category && ['pass', 'cache_hit', 'redirect', ''].includes(entry.action) && ![403, 429].includes(entry.status_code));
    }
    const search = params.search?.toLowerCase();
    if (search) {
      filtered = filtered.filter((entry) => Object.values(entry).some((value) => String(value ?? '').toLowerCase().includes(search)));
    }
    return Promise.resolve({ items: filtered.slice(0, params.limit), total: filtered.length });
  });
});

afterEach(() => {
  cleanup();
});

describe('LogsPage', () => {
  it('hands dashboard scope and time filters to the request and the detail link', async () => {
    const start = '2026-07-17T09:00:00.000Z';
    const end = '2026-07-17T11:00:00.000Z';
    renderPage('/logs?category=SQLI&action=block&site_id=shop%2Fa&start=' + start + '&end=' + end + '&limit=300&before_id=old');
    await screen.findByText('/wp-login.php');
    const request = apiMocks.fetchLogs.mock.calls[0][0];
    expect(request).toMatchObject({ limit: 8, kind: 'security', category: 'sqli', action: 'block', site_id: 'shop/a', start, end });
    expect(request.before_id).toBeUndefined();
    const row = screen.getByRole('link', { name: /trace-block/ });
    const detail = new URL(row.getAttribute('href')!, 'https://example.test');
    expect(detail.pathname).toBe('/logs/trace-block');
    expect(Object.fromEntries(detail.searchParams)).toEqual({ category: 'sqli', action: 'block', site_id: 'shop/a', start, end });
    fireEvent.click(row);
    expect(await screen.findByText('detail route')).toBeTruthy();
  });

  it('can remove a site filter separately before clearing the remaining filters', async () => {
    renderPage('/logs?category=api-security&site_id=shop&action=block');
    await screen.findByText('/wp-login.php');
    expect(apiMocks.fetchLogs.mock.calls[0][0]).toMatchObject({ category: 'apisec', action: 'block', site_id: 'shop' });
    fireEvent.click(screen.getByRole('button', { name: /logs.site shop/ }));
    await waitFor(() => expect(apiMocks.fetchLogs.mock.calls.at(-1)?.[0]).toMatchObject({
      category: 'apisec', action: 'block', site_id: undefined,
    }));
    fireEvent.click(screen.getByRole('button', { name: 'logs.clearFilters' }));
    await waitFor(() => expect(apiMocks.fetchLogs.mock.calls.at(-1)?.[0]).toMatchObject({
      category: undefined, action: undefined, site_id: undefined,
    }));
  });

  it('retains the site when switching scope but clears incompatible type and action filters', async () => {
    renderPage('/logs?category=xss&action=block&site_id=shop');
    await screen.findByText('/wp-login.php');
    fireEvent.click(screen.getByRole('button', { name: 'logs.viewAccess' }));
    expect(await screen.findByText('/assets/app.js')).toBeTruthy();
    expect(screen.queryByLabelText('logs.category')).toBeNull();
    expect(apiMocks.fetchLogs.mock.calls.at(-1)?.[0]).toMatchObject({
      kind: 'access', category: undefined, action: undefined, site_id: 'shop',
    });
  });

  it('passes both capacity filters through from monitoring and keeps the 503 visible', async () => {
    const rejection = { ...items[1], action: 'error', category: 'origin_capacity', status_code: 503, severity: 'info' };
    apiMocks.fetchLogs.mockResolvedValueOnce({ items: [rejection], total: 1 });
    renderPage('/logs?kind=all&action=error&category=origin_capacity');
    const row = (await screen.findByText('503')).closest('li');
    expect(row?.textContent).toContain('securityCategories.originCapacity');
    expect(row?.textContent).toContain('logs.error');
    expect(apiMocks.fetchLogs.mock.calls[0][0]).toMatchObject({
      kind: 'all', action: 'error', category: 'origin_capacity',
    });
  });

  it('accepts the error action in the access log view', async () => {
    renderPage('/logs?kind=access&action=error');
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'access', action: 'error' }),
    ));
    expect(screen.getByRole('combobox', { name: 'logs.action' }).textContent).toBe('logs.error');
  });

  it('distinguishes a failed request from an empty result and allows retry', async () => {
    apiMocks.fetchLogs.mockRejectedValueOnce(new Error('offline'));
    renderPage('/logs?action=block');
    fireEvent.click(await screen.findByRole('button', { name: 'common.retry' }));
    expect(await screen.findByText('/wp-login.php')).toBeTruthy();
    expect(apiMocks.fetchLogs.mock.calls.at(-1)?.[0]).toMatchObject({ action: 'block' });
  });

  it('defaults to security view and hides pure access rows', async () => {
    renderPage();
    expect(await screen.findByText('/wp-login.php')).toBeTruthy();
    expect(screen.queryByText('/assets/app.js')).toBeNull();
    expect(apiMocks.fetchLogs).toHaveBeenCalledWith(expect.objectContaining({ limit: 8, kind: 'security' }));
  });

  it('rejects invalid date ranges, unsupported scope and action, and incompatible access filters', async () => {
    renderPage('/logs?kind=bad&action=pass&start=1&end=2&category=not%2Fvalid');
    await screen.findByText('/wp-login.php');
    const request = apiMocks.fetchLogs.mock.calls[0][0];
    expect(request).toMatchObject({ kind: 'security', category: undefined, action: undefined });
    expect(request.start).toBeUndefined();
    expect(request.end).toBeUndefined();
  });

  it('shows uncategorized blocks as security events and does not link a missing reference', async () => {
    apiMocks.fetchLogs.mockResolvedValueOnce({ items: [{ ...items[0], category: '', id: '', trace_id: '' }], total: 1 });
    renderPage();
    const row = (await screen.findByText('/wp-login.php')).closest('li');
    expect(row?.textContent).toContain('logs.viewSecurity');
    expect(row?.textContent).not.toContain('logs.viewAccess');
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('sends free-text search to the server', async () => {
    renderPage();
    await screen.findByText('/wp-login.php');
    fireEvent.change(screen.getByPlaceholderText('common.search'), { target: { value: 'trace-block' } });
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledWith(expect.objectContaining({ search: 'trace-block' })));
    expect(await screen.findByText('/wp-login.php')).toBeTruthy();
    fireEvent.change(screen.getByPlaceholderText('common.search'), { target: { value: 'no-such' } });
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledWith(expect.objectContaining({ search: 'no-such' })));
    await waitFor(() => expect(screen.queryByText('/wp-login.php')).toBeNull());
  });

  it('uses a fixed watermark and stable before cursor for the next page', async () => {
    const pageRows = Array.from({ length: 9 }, (_, index) => ({
      ...items[0],
      id: `page-${index + 1}`,
      trace_id: `trace-page-${index + 1}`,
      uri: `/page/${index + 1}`,
      timestamp: `2026-07-17T10:${String(20 - index).padStart(2, '0')}:00Z`,
    }));
    apiMocks.fetchLogs.mockImplementation((params: { before?: string }) => Promise.resolve(
      params.before
        ? { items: [pageRows[8]], total: 1 }
        : { items: pageRows.slice(0, 8), total: 9 },
    ));
    renderPage();
    expect(await screen.findByText('/page/8')).toBeTruthy();
    fireEvent.click(await screen.findByLabelText('common.nextPage'));
    await waitFor(() => expect(apiMocks.fetchLogs).toHaveBeenCalledWith(expect.objectContaining({
      before: pageRows[7].timestamp,
      before_id: pageRows[7].id,
      watermark: pageRows[0].timestamp,
      watermark_id: pageRows[0].id,
    })));
    expect(await screen.findByText('/page/9')).toBeTruthy();
    apiMocks.fetchLogs.mockClear();
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'change-filter' } });
    await screen.findByText('/page/8');
    expect(apiMocks.fetchLogs.mock.calls).toHaveLength(1);
    expect(apiMocks.fetchLogs.mock.calls[0][0]).toMatchObject({
      search: 'change-filter', before_id: undefined, before: undefined, watermark: undefined, watermark_id: undefined,
    });
  });

  it('does not advance until the first page has a valid watermark', async () => {
    const pageRows = Array.from({ length: 8 }, (_, index) => ({
      ...items[0],
      id: `page-${index + 1}`,
      uri: `/page/${index + 1}`,
      timestamp: index === 0 ? '' : `2026-07-17T10:${String(20 - index).padStart(2, '0')}:00Z`,
    }));
    apiMocks.fetchLogs.mockResolvedValue({ items: pageRows, total: 9 });

    renderPage();

    expect(await screen.findByText('/page/8')).toBeTruthy();
    expect((screen.getByLabelText('common.nextPage') as HTMLButtonElement).disabled).toBe(true);
  });
});
