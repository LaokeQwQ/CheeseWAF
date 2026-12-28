import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { presentPreference } from './preferenceMotion';

const root = document.documentElement;
const start = vi.fn();

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal('matchMedia', () => ({ matches: false }));
  Object.defineProperty(document, 'startViewTransition', { value: start, configurable: true });
});

afterEach(() => {
  Reflect.deleteProperty(document, 'startViewTransition');
  start.mockReset();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('preference motion', () => {
  it('sets the reveal geometry only during a theme transition', async () => {
    const commit = vi.fn();
    let finish!: () => void;
    const finished = new Promise<void>((resolve) => { finish = resolve; });
    start.mockImplementation((apply) => {
      apply();
      return { ready: Promise.resolve(), finished };
    });
    presentPreference('theme', commit);
    vi.advanceTimersToNextFrame();
    expect(commit).toHaveBeenCalledExactlyOnceWith(true);
    expect(root.dataset.preferenceMotion).toBe('theme');
    expect(root.style.getPropertyValue('--reveal-radius')).toMatch(/px$/);
    finish();
    await finished;
    expect(root.dataset.preferenceMotion).toBeUndefined();
    expect(root.style.getPropertyValue('--reveal-radius')).toBe('');
  });

  it('discards a superseded selection, including a late snapshot callback', () => {
    const skipTransition = vi.fn();
    const commit = vi.fn();
    start.mockImplementation(() => ({
      ready: Promise.reject(new Error('skipped')),
      finished: Promise.resolve(),
      skipTransition,
    }));
    const stop = presentPreference('language', commit);
    vi.advanceTimersToNextFrame();
    stop?.();
    start.mock.calls[0][0]();
    expect(skipTransition).toHaveBeenCalledOnce();
    expect(commit).not.toHaveBeenCalled();
    expect(root.dataset.preferenceMotion).toBeUndefined();
  });

  it('keeps a working switch when the native API is absent or rejects a snapshot', () => {
    const commit = vi.fn();
    start.mockImplementation(() => { throw new Error('not supported'); });
    presentPreference('theme', commit);
    vi.advanceTimersToNextFrame();
    expect(commit).toHaveBeenCalledExactlyOnceWith(false);
    expect(root.dataset.preferenceMotion).toBeUndefined();
    Reflect.deleteProperty(document, 'startViewTransition');
    presentPreference('language', commit);
    expect(root.classList.contains('language-transition-in')).toBe(true);
    vi.advanceTimersByTime(500);
    expect(root.classList.contains('language-transition-in')).toBe(false);
    expect(commit).toHaveBeenCalledTimes(2);
  });

  it('does not take snapshots when reduced motion is requested or the tab is hidden', () => {
    const commit = vi.fn();
    vi.stubGlobal('matchMedia', () => ({ matches: true }));
    presentPreference('theme', commit);
    vi.stubGlobal('matchMedia', () => ({ matches: false }));
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    presentPreference('language', commit);
    vi.advanceTimersToNextFrame();
    expect(commit).toHaveBeenCalledTimes(2);
    expect(start).not.toHaveBeenCalled();
    expect(root.classList.contains('language-transition-in')).toBe(false);
  });
});
