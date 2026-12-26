import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchAITools } from '../../api/client';
import { useAppStore } from '../../stores';
import AIAssistantEntry from './AIAssistantEntry';
import AIAssistantFab from './AIAssistantFab';
import { AI_FAB_MARGIN, AI_FAB_POS_KEY, AI_FAB_SIZE, loadFabPosition } from './aiFabPosition';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock('../../api/client', () => ({
  fetchAITools: vi.fn(async () => []),
  fetchAIApprovals: vi.fn(async () => ({ items: [], total: 0 })),
}));

const assistant = () => screen.getByRole('button', { name: 'Assistant' });
const pointer = (x: number, y: number) => ({ pointerId: 3, button: 0, clientX: x, clientY: y, pointerType: 'touch' });

beforeEach(() => {
  // Synthetic pointerdown events don't create a live pointer in jsdom.
  vi.spyOn(Element.prototype, 'setPointerCapture').mockImplementation(() => {});
});

afterEach(() => {
  localStorage.removeItem(AI_FAB_POS_KEY);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('assistant dock', () => {
  it('defers the assistant until activation and closes on Escape outside IME composition', async () => {
    const client = new QueryClient();
    render(<QueryClientProvider client={client}><AIAssistantEntry /></QueryClientProvider>);
    expect(fetchAITools).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'assistant.title' }));
    const panel = await screen.findByRole('dialog', { name: 'assistant.title' }, { timeout: 3000 });
    expect(document.activeElement).toBe(panel);
    await waitFor(() => expect(fetchAITools).toHaveBeenCalledOnce());
    const input = screen.getByRole('textbox');
    input.focus();
    fireEvent.keyDown(input, { key: 'Escape', isComposing: true });
    expect(screen.getByRole('dialog')).toBe(panel);
    fireEvent.keyDown(input, { key: 'Escape' });
    await waitFor(() => expect(panel.isConnected).toBe(false));
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'assistant.title' }));
  });

  it('keeps a short movement a click, with no persisted floating position', () => {
    const activate = vi.fn();
    const { container } = render(<AIAssistantFab label="Assistant" onActivate={activate} />);
    const button = assistant();
    expect(container.contains(button)).toBe(true);
    fireEvent.pointerDown(button, pointer(160, 20));
    expect(button.setPointerCapture).toHaveBeenCalledWith(3);
    fireEvent.pointerMove(button, pointer(161, 22));
    fireEvent.pointerUp(button, pointer(161, 22));
    fireEvent.click(button, { detail: 1 });
    expect(activate).toHaveBeenCalledOnce();
    expect(localStorage.getItem(AI_FAB_POS_KEY)).toBeNull();
  });

  it('persists a deliberate drag, ignores its click and can drop back onto the toolbar', () => {
    const activate = vi.fn();
    const { container } = render(<AIAssistantFab label="Assistant" onActivate={activate} />);
    const button = assistant();
    vi.spyOn(button, 'getBoundingClientRect').mockReturnValue(new DOMRect(142, 2, 36, 36));
    vi.spyOn(button.parentElement!, 'getBoundingClientRect').mockReturnValue(new DOMRect(142, 2, 36, 36));
    fireEvent.pointerDown(button, pointer(160, 20));
    fireEvent.pointerMove(button, pointer(250, 150));
    expect(localStorage.getItem(AI_FAB_POS_KEY)).toBeNull();
    fireEvent.pointerUp(button, pointer(250, 150));
    fireEvent.click(assistant(), { detail: 1 });
    expect(activate).not.toHaveBeenCalled();
    expect(container.contains(assistant())).toBe(false);
    expect(loadFabPosition()).toEqual({ left: 250 - AI_FAB_SIZE / 2, top: 150 - AI_FAB_SIZE / 2 });
    fireEvent.pointerDown(assistant(), pointer(250, 150));
    fireEvent.pointerMove(assistant(), pointer(160, 20));
    fireEvent.pointerUp(assistant(), pointer(160, 20));
    expect(container.contains(assistant())).toBe(true);
    expect(localStorage.getItem(AI_FAB_POS_KEY)).toBeNull();
  });

  it('restores old coordinates safely, cancels an interrupted gesture and redocks with a tap', () => {
    localStorage.setItem(AI_FAB_POS_KEY, JSON.stringify({ left: -20, top: 5000 }));
    const { container } = render(<AIAssistantFab label="Assistant" onActivate={vi.fn()} />);
    const button = assistant();
    expect(button.style.left).toBe(AI_FAB_MARGIN + 'px');
    expect(button.style.top).toBe((window.innerHeight - AI_FAB_SIZE - AI_FAB_MARGIN) + 'px');
    fireEvent.pointerDown(button, pointer(160, 20));
    fireEvent.pointerMove(button, pointer(250, 150));
    fireEvent.pointerCancel(button, pointer(250, 150));
    expect(button.style.left).toBe(AI_FAB_MARGIN + 'px');
    expect(screen.queryByRole('button', { name: 'assistant.dock' })).not.toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'assistant.dock' }));
    expect(container.contains(assistant())).toBe(true);
    expect(document.activeElement).toBe(assistant());
    expect(localStorage.getItem(AI_FAB_POS_KEY)).toBeNull();
  });

  it.each([[390, 56], [1366, 62]])('keeps keyboard moves clear of the toolbar at %ipx and leaves the dock clickable', (width, height) => {
    vi.stubGlobal('innerWidth', width);
    const toolbar = document.body.appendChild(document.createElement('header'));
    vi.spyOn(toolbar, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, width, height));
    const onActivate = vi.fn();
    render(<AIAssistantFab label="Assistant" onActivate={onActivate} />, { container: toolbar });
    const button = assistant();
    vi.spyOn(button, 'getBoundingClientRect').mockReturnValue(new DOMRect(142, height / 2 - 18, 36, 36));
    button.focus();
    fireEvent.keyDown(button, { key: 'ArrowUp', shiftKey: true });
    const floating = assistant();
    expect(document.activeElement).toBe(floating);
    expect(parseFloat(floating.style.top)).toBeGreaterThanOrEqual(height + AI_FAB_MARGIN);
    const left = parseFloat(floating.style.left);
    fireEvent.keyDown(floating, { key: 'ArrowRight', shiftKey: true });
    expect(parseFloat(floating.style.left)).toBeGreaterThan(left);
    expect(document.activeElement).toBe(floating);
    fireEvent.click(screen.getByRole('button', { name: 'assistant.dock' }));
    expect(onActivate).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(assistant());
    expect(toolbar.contains(assistant())).toBe(true);
  });

  it('keeps restored and dragged positions below the toolbar as its height changes', () => {
    const toolbar = document.body.appendChild(document.createElement('header'));
    const rect = vi.spyOn(toolbar, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 390, 56));
    localStorage.setItem(AI_FAB_POS_KEY, JSON.stringify({ left: 140, top: 12 }));
    render(<AIAssistantFab label="Assistant" onActivate={vi.fn()} />, { container: toolbar });
    const button = assistant();
    expect(parseFloat(button.style.top)).toBeGreaterThanOrEqual(56 + AI_FAB_MARGIN);
    rect.mockReturnValue(new DOMRect(0, 0, 1366, 82));
    fireEvent.resize(window);
    expect(parseFloat(button.style.top)).toBeGreaterThanOrEqual(82 + AI_FAB_MARGIN);
    fireEvent.pointerDown(button, pointer(163, 116));
    fireEvent.pointerMove(button, pointer(250, 14));
    fireEvent.pointerUp(button, pointer(250, 14));
    expect(parseFloat(button.style.top)).toBeGreaterThanOrEqual(82 + AI_FAB_MARGIN);
    expect(loadFabPosition()?.top).toBeGreaterThanOrEqual(82 + AI_FAB_MARGIN);
  });

  it('removes both controls from keyboard navigation when the floating assistant is hidden', () => {
    render(<AIAssistantEntry />);
    const trigger = () => screen.getByRole('button', { name: 'assistant.title' });
    fireEvent.keyDown(trigger(), { key: 'ArrowDown', shiftKey: true });
    expect(document.activeElement).toBe(trigger());
    act(() => useAppStore.getState().setAiAssistantFabVisible(false));
    try {
      expect(screen.queryByRole('button')).toBeNull();
      expect(document.activeElement).toBe(document.body);
    } finally {
      act(() => useAppStore.getState().setAiAssistantFabVisible(true));
    }
    expect(document.activeElement).not.toBe(trigger());
    expect(screen.getByRole('button', { name: 'assistant.dock' })).toBeTruthy();
  });

  it('supports keyboard repositioning and returns focus as the portalled panel closes', () => {
    localStorage.setItem(AI_FAB_POS_KEY, 'invalid');
    const activate = vi.fn();
    const closed = <AIAssistantFab label="Assistant" onActivate={activate} />;
    const { container, rerender } = render(closed);
    expect(container.contains(assistant())).toBe(true);
    fireEvent.keyDown(assistant(), { key: 'ArrowDown', shiftKey: true });
    expect(container.contains(assistant())).toBe(false);
    expect(document.activeElement).toBe(assistant());
    fireEvent.keyDown(assistant(), { key: 'Home', shiftKey: true });
    expect(container.contains(assistant())).toBe(true);
    rerender(
      <AIAssistantFab label="Assistant" onActivate={activate} expanded controls="test-panel">
        <section id="test-panel" role="dialog" tabIndex={-1}>Test panel</section>
      </AIAssistantFab>,
    );
    expect(document.activeElement).toBe(screen.getByRole('dialog'));
    expect(container.contains(screen.getByRole('dialog'))).toBe(false);
    rerender(closed);
    expect(document.activeElement).toBe(assistant());
  });
});
