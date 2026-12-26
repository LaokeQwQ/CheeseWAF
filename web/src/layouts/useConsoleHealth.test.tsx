import { StrictMode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchHealth } from '../api/client';
import { TooltipProvider } from '../components/ui';
import i18n from '../i18n';
import MainLayout from './MainLayout';

vi.mock('../api/client', async (original) => ({
  ...await original<typeof import('../api/client')>(),
  fetchHealth: vi.fn(),
}));

const probe = vi.mocked(fetchHealth);
const healthy = { status: 'ok', uptime_seconds: 20 };
const failure = new Error('Unavailable');
const advance = async (ms: number) => {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
};

function renderConsole() {
  const client = new QueryClient({ defaultOptions: { queries: { gcTime: Infinity } } });
  return render(
    <StrictMode>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <MemoryRouter><MainLayout /></MemoryRouter>
        </TooltipProvider>
      </QueryClientProvider>
    </StrictMode>,
  );
}

function setHidden(hidden: boolean) {
  vi.spyOn(document, 'hidden', 'get').mockReturnValue(hidden);
  vi.spyOn(document, 'visibilityState', 'get').mockReturnValue(hidden ? 'hidden' : 'visible');
  fireEvent(document, new Event('visibilitychange', { bubbles: true }));
}

function retryButton(count: number) {
  const label = i18n.t('shell.connectionRetrying', { count, total: 3 });
  const control = screen.getByRole('button', { name: label });
  expect(control.textContent).toBe(label);
  expect(control.querySelector('.console-spin')).toBeTruthy();
  return control;
}

beforeEach(() => {
  vi.useFakeTimers();
  probe.mockReset();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('Console heartbeat', () => {
  it('retries precisely three times, five seconds after each failure, then waits for manual recovery', async () => {
    probe.mockRejectedValue(failure);
    renderConsole();
    for (let attempt = 1; attempt <= 3; attempt++) {
      await advance(1);
      fireEvent.click(retryButton(attempt));
      await advance(4998);
      expect(probe).toHaveBeenCalledTimes(attempt);
      await advance(1);
      expect(probe).toHaveBeenCalledTimes(attempt + 1);
    }
    await advance(1);
    const button = screen.getByRole('button', { name: i18n.t('shell.connectionOffline') });
    expect(button.title).toBe(i18n.t('shell.connectionFailed'));
    expect(button.querySelector('.console-spin')).toBeNull();
    await advance(60_000);
    setHidden(true);
    setHidden(false);
    await advance(20_000);
    expect(probe).toHaveBeenCalledTimes(4);

    probe.mockResolvedValue(healthy);
    fireEvent.click(button);
    fireEvent.click(button);
    await advance(1);
    expect(probe).toHaveBeenCalledTimes(5);
    expect(screen.getByRole('button', { name: i18n.t('shell.connectionOnline') })).toBe(button);
  });

  it('keeps a pending routine poll online, avoids overlap and resets the budget on recovery', async () => {
    let finish!: (result: typeof healthy) => void;
    const pending = new Promise<typeof healthy>((resolve) => { finish = resolve; });
    probe.mockResolvedValueOnce(healthy).mockReturnValueOnce(pending).mockResolvedValueOnce(healthy).mockRejectedValue(failure);
    renderConsole();
    await advance(15_001);
    const button = screen.getByRole('button', { name: i18n.t('shell.connectionOnline') });
    fireEvent.click(button);
    await advance(45_000);
    expect(probe).toHaveBeenCalledTimes(2);
    expect(button.querySelector('.console-spin')).toBeNull();

    finish({ ...healthy, status: 'unavailable' });
    await advance(1);
    retryButton(1);
    await advance(4998);
    expect(probe).toHaveBeenCalledTimes(2);
    await advance(2);
    expect(probe).toHaveBeenCalledTimes(3);
    expect(button.textContent).toBe(i18n.t('shell.connectionOnline'));
    await advance(15_000);
    retryButton(1);
    expect(probe).toHaveBeenCalledTimes(4);
  });

  it('pauses while hidden, resumes once and stops retries on unmount', async () => {
    probe.mockRejectedValue(failure);
    setHidden(true);
    const { unmount } = renderConsole();
    await advance(30_000);
    expect(probe).not.toHaveBeenCalled();
    setHidden(false);
    await advance(1000);
    retryButton(1);
    setHidden(true);
    await advance(30_000);
    expect(probe).toHaveBeenCalledTimes(1);
    setHidden(false);
    await advance(10);
    expect(probe).toHaveBeenCalledTimes(2);
    retryButton(2);
    unmount();
    await advance(30_000);
    expect(probe).toHaveBeenCalledTimes(2);
  });
});
