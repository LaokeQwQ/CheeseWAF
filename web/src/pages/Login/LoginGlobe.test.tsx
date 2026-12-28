import { act, cleanup, fireEvent, render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LoginGlobe } from './LoginGlobe';

const clearRect = vi.fn();
const setTransform = vi.fn();
let intersect: (visible: boolean) => void;

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal('devicePixelRatio', 1);
  vi.stubGlobal('IntersectionObserver', class {
    constructor(callback: (entries: { isIntersecting: boolean }[]) => void) {
      intersect = (isIntersecting) => act(() => callback([{ isIntersecting }]));
    }
    observe() {}
    disconnect() {}
  });
  const context = {
    clearRect, setTransform,
    createLinearGradient: () => ({ addColorStop() {} }),
    beginPath() {}, moveTo() {}, lineTo() {}, stroke() {}, arc() {}, fill() {}, setLineDash() {},
  } as unknown as CanvasRenderingContext2D;
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(context);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  clearRect.mockClear();
  setTransform.mockClear();
});

describe('login globe', () => {
  it('draws a single reduced-motion frame at the display density, capped at 2×', () => {
    const { container } = render(<LoginGlobe reducedMotion />);
    const canvas = container.querySelector('canvas')!;
    expect(canvas.getContext).not.toHaveBeenCalled();
    intersect(true);
    expect([canvas.width, canvas.height]).toEqual([414, 360]);
    expect(setTransform).toHaveBeenLastCalledWith(1, 0, 0, 1, 0, -50);
    fireEvent(window, new Event('resize'));
    vi.advanceTimersByTime(1000);
    expect(clearRect).toHaveBeenCalledOnce();

    vi.stubGlobal('devicePixelRatio', 3);
    fireEvent(window, new Event('resize'));
    expect([canvas.width, canvas.height]).toEqual([828, 720]);
    expect(setTransform).toHaveBeenLastCalledWith(2, 0, 0, 2, 0, -100);
    expect(clearRect).toHaveBeenCalledTimes(2);
    expect(canvas.dataset.globeRotation).toBe('0.000');
  });

  it('freezes behind a dialog and resumes at the previous longitude without catching up', () => {
    const { container, rerender } = render(<LoginGlobe reducedMotion={false} />);
    const canvas = container.querySelector('canvas')!;
    intersect(true);
    vi.advanceTimersByTime(100);
    const before = Number(canvas.dataset.globeRotation);
    expect(before).toBeGreaterThan(0);
    rerender(<LoginGlobe reducedMotion={false} paused />);
    clearRect.mockClear();
    vi.advanceTimersByTime(3000);
    expect(clearRect).not.toHaveBeenCalled();
    rerender(<LoginGlobe reducedMotion={false} />);
    vi.advanceTimersByTime(60);
    const delta = Number(canvas.dataset.globeRotation) - before;
    expect(delta).toBeGreaterThan(0);
    expect(delta).toBeLessThanOrEqual(0.06);
    expect(canvas.getContext).toHaveBeenCalledOnce();
  });

  it('responds to the mobile breakpoint even without IntersectionObserver', () => {
    vi.stubGlobal('IntersectionObserver', undefined);
    const width = vi.spyOn(HTMLCanvasElement.prototype, 'clientWidth', 'get').mockReturnValue(0);
    render(<LoginGlobe reducedMotion={false} />);
    expect(clearRect).not.toHaveBeenCalled();
    width.mockReturnValue(414);
    fireEvent(window, new Event('resize'));
    expect(clearRect).toHaveBeenCalledOnce();
    width.mockReturnValue(0);
    fireEvent(window, new Event('resize'));
    vi.advanceTimersByTime(1000);
    expect(clearRect).toHaveBeenCalledOnce();
  });

  it('stops scheduling frames off-screen, in hidden tabs, with reduced motion and on unmount', () => {
    const { rerender, unmount } = render(<LoginGlobe reducedMotion={false} />);
    intersect(true);
    expect(vi.getTimerCount()).toBe(1);
    intersect(false);
    expect(vi.getTimerCount()).toBe(0);
    intersect(true);
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    fireEvent(document, new Event('visibilitychange'));
    expect(vi.getTimerCount()).toBe(0);
    hidden.mockReturnValue(false);
    fireEvent(document, new Event('visibilitychange'));
    expect(vi.getTimerCount()).toBe(1);
    rerender(<LoginGlobe reducedMotion />);
    expect(vi.getTimerCount()).toBe(0);
    rerender(<LoginGlobe reducedMotion={false} />);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
