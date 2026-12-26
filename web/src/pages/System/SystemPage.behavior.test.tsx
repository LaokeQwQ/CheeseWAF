import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { SystemConfig, TimeSyncConfig } from '../../types/api';

const apiMocks = vi.hoisted(() => ({
  createManagementAPIToken: vi.fn(),
  fetchManagementAPITokens: vi.fn(),
  fetchSystemConfig: vi.fn(),
  fetchTimeSyncStatus: vi.fn(),
  reselectTimeSync: vi.fn(),
  revokeManagementAPIToken: vi.fn(),
  syncTimeNow: vi.fn(),
  testStorageBackend: vi.fn(),
  updateSystemConfig: vi.fn(),
}));

const toastMocks = vi.hoisted(() => ({
  error: vi.fn(),
  success: vi.fn(),
  warning: vi.fn(),
}));

vi.mock('sonner', () => ({
  toast: Object.assign(vi.fn(), toastMocks),
  Toaster: () => null,
}));

vi.mock('react-i18next', () => ({
  initReactI18next: { type: '3rdParty', init: () => undefined },
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock('../../i18n', () => ({
  default: { changeLanguage: vi.fn() },
}));

vi.mock('../../stores', () => ({
  useAppStore: (selector: (state: Record<string, unknown>) => unknown) => selector({
    language: 'zh-CN',
    setLanguage: vi.fn(),
    setTheme: vi.fn(),
    setAiAssistantFabVisible: vi.fn(),
    theme: 'light',
    aiAssistantFabVisible: true,
  }),
}));

vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  return {
    ...actual,
    ...apiMocks,
  };
});

import { APIRequestError } from '../../api/client';
import SystemPage from './SystemPage';
import { fallbackSystem, normalizeSystem } from './systemModel';

const backendTimeSyncConfig: TimeSyncConfig = {
  enabled: true,
  sources: ['ntp-a.example.test', 'ntp-b.example.test', 'ntp-c.example.test'],
  selection_interval: 24 * 60 * 60 * 1_000_000_000,
  sync_interval: 30 * 60 * 1_000_000_000,
  timeout: 2 * 1_000_000_000,
  samples_per_source: 3,
  max_accepted_offset: 5 * 60 * 1_000_000_000,
  max_root_dispersion: 2 * 1_000_000_000,
  consensus_tolerance: 250 * 1_000_000,
};

function systemWithListen(listen: string): SystemConfig {
  return normalizeSystem({
    ...fallbackSystem,
    server: { ...fallbackSystem.server, listen },
    time_sync: backendTimeSyncConfig,
  });
}

function renderSystem() {
  const client = new QueryClient({
    defaultOptions: {
      mutations: { retry: false },
      queries: { retry: false },
    },
  });
  const invalidateQueries = vi.spyOn(client, 'invalidateQueries');
  render(
    <QueryClientProvider client={client}>
      <SystemPage />
    </QueryClientProvider>,
  );
  return { client, invalidateQueries };
}

async function editRuntimeListenAndSave(initialValue: string, value: string) {
  const input = await screen.findByDisplayValue(initialValue);
  fireEvent.change(input, { target: { value } });
  fireEvent.click(screen.getAllByRole('button', { name: 'common.save' })[0]);
  return input as HTMLInputElement;
}

beforeEach(() => {
  vi.clearAllMocks();
  if (!Element.prototype.scrollIntoView) {
    Element.prototype.scrollIntoView = vi.fn();
  }
  apiMocks.fetchManagementAPITokens.mockResolvedValue({ items: [] });
  apiMocks.fetchSystemConfig.mockResolvedValue(systemWithListen(':18080'));
  apiMocks.fetchTimeSyncStatus.mockResolvedValue({
    enabled: true,
    state: 'synchronized',
    primary_source: 'ntp-a.example.test',
    backup_source: 'ntp-b.example.test',
    active_source: 'ntp-a.example.test',
    offset_ms: 125,
    rtt_ms: 18,
    stratum: 2,
    last_success: '2026-07-15T10:00:00Z',
    last_attempt: '2026-07-15T10:00:00Z',
    consecutive_failures: 1,
    total_failures: 4,
    current_time: '2026-07-15T10:01:00Z',
  });
  apiMocks.reselectTimeSync.mockResolvedValue({
    enabled: true,
    state: 'synchronized',
    active_source: 'ntp-b.example.test',
    offset_ms: 20,
    rtt_ms: 10,
    consecutive_failures: 0,
    total_failures: 4,
    current_time: '2026-07-15T10:02:00Z',
  });
  apiMocks.syncTimeNow.mockResolvedValue({
    enabled: true,
    state: 'synchronized',
    active_source: 'ntp-a.example.test',
    offset_ms: 5,
    rtt_ms: 12,
    consecutive_failures: 0,
    total_failures: 4,
    current_time: '2026-07-15T10:02:00Z',
  });
});

afterEach(() => {
  cleanup();
});

describe('SystemPage persistence failures', () => {
  it.each([
    { code: 'FORBIDDEN', message: '403 permission denied', status: 403 },
    { code: 'CONFIG_CONFLICT', message: '409 configuration was modified', status: 409 },
  ])('shows the $status error without reporting success or invalidating state', async ({ code, message, status }) => {
    const initial = systemWithListen(':18080');
    apiMocks.fetchSystemConfig.mockResolvedValue(initial);
    apiMocks.updateSystemConfig.mockRejectedValue(new APIRequestError(message, code, status));
    const { client, invalidateQueries } = renderSystem();

    const input = await editRuntimeListenAndSave(':18080', ':8080');

    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith(message));
    expect(toastMocks.success).not.toHaveBeenCalled();
    expect(invalidateQueries).not.toHaveBeenCalled();
    expect(apiMocks.fetchSystemConfig).toHaveBeenCalledTimes(1);
    expect(client.getQueryData(['system'])).toEqual(initial);
    expect(input.value).toBe(':8080');
  });
});

describe('SystemPage independent drafts', () => {
  function openTab(name: string) {
    fireEvent.mouseDown(screen.getByRole('tab', { name }), { button: 0, ctrlKey: false });
  }

  it('saves just the selected tab and retains edits from another tab after refetch', async () => {
    const initial = systemWithListen(':18080');
    const persisted = systemWithListen(':18080');
    persisted.storage.sqlite.path = '/data/site.db';
    apiMocks.fetchSystemConfig.mockResolvedValueOnce(initial).mockResolvedValue(persisted);
    apiMocks.updateSystemConfig.mockResolvedValue(persisted);
    renderSystem();

    fireEvent.change(await screen.findByDisplayValue(':18080'), { target: { value: ':18888' } });
    openTab('system.storage');
    fireEvent.change(await screen.findByDisplayValue(initial.storage.sqlite.path), { target: { value: '/data/./site.db' } });
    fireEvent.click(screen.getByRole('button', { name: 'common.save' }));

    await screen.findByDisplayValue('/data/site.db');
    expect(Object.keys(apiMocks.updateSystemConfig.mock.calls[0][0])).toEqual(['storage']);
    await waitFor(() => expect(apiMocks.fetchSystemConfig).toHaveBeenCalledTimes(2));
    openTab('system.runtime');
    expect(await screen.findByDisplayValue(':18888')).toBeTruthy();
  });

  it('accepts normalized values but keeps edits made during a pending save in the same section', async () => {
    const initial = systemWithListen(':18080');
    initial.server.listen_tls = ':19443';
    const persisted = systemWithListen(':8080');
    persisted.server.listen_tls = ':19443';
    apiMocks.fetchSystemConfig.mockResolvedValueOnce(initial).mockResolvedValue(persisted);
    let finish!: (value: SystemConfig) => void;
    const pending = new Promise<SystemConfig>((resolve) => { finish = resolve; });
    apiMocks.updateSystemConfig.mockReturnValueOnce(pending);
    renderSystem();

    await screen.findByDisplayValue(':18080');
    const path = screen.getByDisplayValue(initial.logging.output.file.path);
    fireEvent.change(path, { target: { value: '/logs/first.log' } });
    await editRuntimeListenAndSave(':18080', ' :8080 ');
    await waitFor(() => expect(apiMocks.updateSystemConfig).toHaveBeenCalledTimes(1));
    fireEvent.change(screen.getByDisplayValue(':19443'), { target: { value: ':18443' } });
    fireEvent.change(path, { target: { value: '/logs/second.log' } });
    expect(apiMocks.updateSystemConfig.mock.calls[0][0].logging.output.file.path).toBe('/logs/first.log');
    await act(async () => { finish(persisted); await pending; });

    await screen.findByDisplayValue(':8080');
    await waitFor(() => expect(apiMocks.fetchSystemConfig).toHaveBeenCalledTimes(2));
    expect(screen.getByDisplayValue(':18443')).toBeTruthy();
    expect(screen.getByDisplayValue('/logs/second.log')).toBeTruthy();
  });

  it('takes fresh server values for untouched fields rather than resubmitting a stale section', async () => {
    const initial = systemWithListen(':18080');
    const updated = systemWithListen(':19090');
    updated.storage.redis.address = 'redis.example.test:6380';
    updated.time_sync = { ...backendTimeSyncConfig, sources: ['new.example.test'] };
    apiMocks.fetchSystemConfig.mockResolvedValueOnce(initial).mockResolvedValue(updated);
    const { client } = renderSystem();
    await screen.findByDisplayValue(':18080');
    openTab('system.storage');
    fireEvent.change(await screen.findByDisplayValue(initial.storage.sqlite.path), { target: { value: '/new.db' } });
    await act(async () => { await client.invalidateQueries({ queryKey: ['system'] }); });

    await screen.findByDisplayValue('redis.example.test:6380');
    expect(screen.getByDisplayValue('/new.db')).toBeTruthy();
    openTab('system.runtime');
    expect(await screen.findByDisplayValue(':19090')).toBeTruthy();
    expect(screen.getByDisplayValue('new.example.test')).toBeTruthy();
  });

  it('does not restore a draft for a section removed by a server refresh', async () => {
    const refreshed = systemWithListen(':19090');
    delete refreshed.time_sync;
    apiMocks.fetchSystemConfig.mockResolvedValueOnce(systemWithListen(':18080')).mockResolvedValue(refreshed);
    apiMocks.updateSystemConfig.mockResolvedValue(refreshed);
    const { client } = renderSystem();
    const sources = await screen.findByPlaceholderText('system.timeSyncSourcesPlaceholder');
    fireEvent.change(sources, { target: { value: 'local.example.test' } });
    await act(async () => { await client.invalidateQueries({ queryKey: ['system'] }); });

    await screen.findByDisplayValue(':19090');
    expect(screen.queryByPlaceholderText('system.timeSyncSourcesPlaceholder')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'common.save' }));
    await waitFor(() => expect(apiMocks.updateSystemConfig).toHaveBeenCalledTimes(1));
    expect(apiMocks.updateSystemConfig.mock.calls[0][0]).not.toHaveProperty('time_sync');
  });
});

describe('SystemPage persistence success', () => {
  it('saves the login provider and shared Cap endpoints without secret readiness metadata', async () => {
    const initial = systemWithListen(':18080');
    initial.captcha_providers.cap = {
      api_endpoint: 'https://captcha.example.test/site-key/',
      widget_url: 'https://captcha.example.test/cap.js',
      wasm_url: 'https://captcha.example.test/wasm/',
      hashwx_url: 'https://captcha.example.test/hashwx/',
      timeout: 5_000_000_000,
      secret_set: true,
    };
    apiMocks.fetchSystemConfig.mockResolvedValue(initial);
    apiMocks.updateSystemConfig.mockImplementation(async (payload) => ({ ...initial, ...payload } as SystemConfig));
    renderSystem();

    fireEvent.mouseDown(screen.getByRole('tab', { name: 'system.consoleLogin' }), { button: 0, ctrlKey: false });
    await screen.findByText('system.capProvider');
    const providerSelect = screen.getByText('system.loginCaptchaProvider').closest('label')?.querySelector('[role="combobox"]');
    expect(providerSelect).toBeTruthy();
    fireEvent.click(providerSelect as HTMLElement);
    fireEvent.click(await screen.findByRole('option', { name: 'Cap Standalone' }));

    fireEvent.change(screen.getByDisplayValue('https://captcha.example.test/site-key/'), { target: { value: 'https://cap-new.example.test/site-key/' } });
    fireEvent.click(screen.getByRole('button', { name: 'common.save' }));

    await waitFor(() => expect(apiMocks.updateSystemConfig).toHaveBeenCalledTimes(1));
    const payload = apiMocks.updateSystemConfig.mock.calls[0]?.[0];
    expect(payload?.console?.login.captcha.provider).toBe('cap');
    expect(payload?.captcha_providers?.cap).toEqual({
      api_endpoint: 'https://cap-new.example.test/site-key/',
      widget_url: 'https://captcha.example.test/cap.js',
      wasm_url: 'https://captcha.example.test/wasm/',
      hashwx_url: 'https://captcha.example.test/hashwx/',
      timeout: 5_000_000_000,
    });
    expect(payload?.captcha_providers?.cap).not.toHaveProperty('secret_set');
    expect(payload?.captcha_providers?.cap).not.toHaveProperty('secret_file');
  });

  it('invalidates and rereads the saved runtime configuration', async () => {
    const initial = systemWithListen(':18080');
    const persisted = systemWithListen(':8080');
    apiMocks.fetchSystemConfig
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(persisted);
    apiMocks.updateSystemConfig.mockResolvedValue(persisted);
    const { client, invalidateQueries } = renderSystem();

    await editRuntimeListenAndSave(':18080', ':8080');

    await waitFor(() => expect(apiMocks.updateSystemConfig.mock.calls[0]?.[0]).toEqual(expect.objectContaining({
      server: expect.objectContaining({ listen: ':8080' }),
      time_sync: expect.objectContaining({
        enabled: true,
        selection_interval: backendTimeSyncConfig.selection_interval,
        sync_interval: backendTimeSyncConfig.sync_interval,
      }),
    })));
    await waitFor(() => expect(apiMocks.fetchSystemConfig).toHaveBeenCalledTimes(2));
    await waitFor(() => expect((screen.getByDisplayValue(':8080') as HTMLInputElement).value).toBe(':8080'));
    expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: ['system'] });
    expect(client.getQueryData(['system'])).toEqual(persisted);
    expect(toastMocks.success).toHaveBeenCalledWith('system.saved');
    expect(toastMocks.error).not.toHaveBeenCalled();
  });

  it('shows calibrated runtime status and invokes both time synchronization operations', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      renderSystem();

      expect((await screen.findAllByText('ntp-a.example.test')).length).toBeGreaterThan(0);
      expect(screen.getByText('+125 ms')).toBeTruthy();
      expect(screen.getByText('18 ms')).toBeTruthy();
      // Mock t() returns the key; production i18n interpolates consecutive/total.
      expect(screen.getByText('system.timeSyncFailuresValue')).toBeTruthy();
      expect(screen.getByLabelText('system.timeSyncRuntimeStatus')).toBeTruthy();

      const reselect = screen.getByRole('button', { name: 'system.timeSyncReselect' });
      const sync = screen.getByRole('button', { name: 'system.timeSyncNow' });
      await waitFor(() => expect((sync as HTMLButtonElement).disabled).toBe(false));

      fireEvent.click(reselect);
      await waitFor(() => expect(apiMocks.reselectTimeSync).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(toastMocks.success).toHaveBeenCalledWith('system.timeSyncReselectSuccess'));

      fireEvent.click(sync);
      await waitFor(() => expect(apiMocks.syncTimeNow).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(toastMocks.success).toHaveBeenCalledWith('system.timeSyncNowSuccess'));

      expect(consoleError.mock.calls.some((args) => String(args[0] ?? '').includes('`NaN` is an invalid value for the `height`'))).toBe(false);
    } finally {
      consoleError.mockRestore();
    }
  });
});

describe('SystemPage management API token lifetime', () => {
  it('keeps non-expiring lifetime disabled until the secure confirmation service is wired', async () => {
    const initial = systemWithListen(':18080');
    initial.apisec = {
      ...initial.apisec,
      management_api: { enabled: true, tokens: [] },
    };
    apiMocks.fetchSystemConfig.mockResolvedValue(initial);
    renderSystem();

    fireEvent.mouseDown(screen.getByRole('tab', { name: 'system.apiSecurity' }), { button: 0, ctrlKey: false });
    await screen.findByText('system.managementAPI');
    const comboboxes = screen.getAllByRole('combobox');
    fireEvent.click(comboboxes[comboboxes.length - 1]);
    const unavailable = await screen.findByRole('option', { name: 'system.apiTokenNoExpiryUnavailable' });
    expect(unavailable.getAttribute('aria-disabled')).toBe('true');
    expect(screen.queryByRole('heading', { name: 'system.apiTokenNeverExpireConfirmTitle' })).toBeNull();
    expect(apiMocks.createManagementAPIToken).not.toHaveBeenCalled();
  });
});
