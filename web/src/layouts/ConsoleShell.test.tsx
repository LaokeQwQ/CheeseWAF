import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cacheAccount, clearAccount } from '../authProfile';
import { TooltipProvider } from '../components/ui';
import i18n from '../i18n';
import { useAppStore } from '../stores';
import MainLayout from './MainLayout';

vi.mock('../routes/preload', () => ({ preloadRoute: vi.fn() }));
vi.mock('../api/client', async (importOriginal) => ({
  ...await importOriginal<typeof import('../api/client')>(),
  fetchHealth: async () => ({ status: 'ok' }),
  fetchVersion: async () => ({ version: '0.4.5-beta', channel: 'dev' }),
  fetchLogs: async () => ({ items: [{ id: 'log-1', trace_id: 'trace/a?b', uri: '/orders' }] }),
  fetchNotifications: async () => ({ items: [], unread: 0 }),
  fetchUsers: async () => [],
}));

afterEach(() => {
  cleanup();
  clearAccount();
  useAppStore.setState({ sidebarCollapsed: false });
  vi.unstubAllGlobals();
});

const t = (key: string) => i18n.t(key);
const primaryNav = () => screen.getByRole('navigation', { name: t('common.primaryNav') });
const drawer = () => screen.queryByRole('dialog', { name: t('common.primaryNav') });

function CurrentPage() {
  return <h1>{useLocation().pathname}</h1>;
}

async function renderShell(path: string, scopes: string[]) {
  cacheAccount({ username: 'operator', role: 'operator', scopes });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  render(
    <QueryClientProvider client={client}>
      <TooltipProvider>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route element={<MainLayout />}>
              <Route path="*" element={<CurrentPage />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </TooltipProvider>
    </QueryClientProvider>,
  );
  await screen.findByRole('button', { name: t('shell.connectionOnline') });
}

function search(value: string, modifier: 'ctrlKey' | 'metaKey' = 'ctrlKey') {
  fireEvent.keyDown(window, { key: 'k', [modifier]: true });
  const input = screen.getByRole<HTMLInputElement>('combobox', { name: t('common.search') });
  expect(document.activeElement).toBe(input);
  fireEvent.change(input, { target: { value } });
  return input;
}

function narrowScreen() {
  const media = Object.assign(new EventTarget(), { matches: true });
  const fallback = window.matchMedia;
  vi.stubGlobal('matchMedia', (query: string) => query.includes('max-width') ? media : fallback(query));
  return () => act(() => {
    media.matches = false;
    media.dispatchEvent(new Event('change'));
  });
}

describe('Console navigation', () => {
  it('starts the next page at the top of the scrollable workspace', async () => {
    await renderShell('/logs', ['read:monitor', 'read:logs']);
    const workspace = screen.getByRole('main');
    workspace.scrollTop = 850;
    fireEvent.click(within(primaryNav()).getByRole('link', { name: t('nav.dashboard') }));
    await screen.findByRole('heading', { name: '/' });
    expect(workspace.scrollTop).toBe(0);
  });

  it('keeps a nested page current and restores folded groups after using the icon rail', async () => {
    await renderShell('/logs/trace-123', ['read:monitor', 'read:logs', 'read:users']);
    const nav = within(primaryNav());
    const events = within(nav.getByRole('region', { name: t('navGroup.investigation') }));
    expect(events.getByRole('link', { current: 'page' }).textContent).toBe(t('nav.logs'));
    fireEvent.click(events.getByRole('button', { expanded: true }));
    expect(events.queryByRole('link')).toBeNull();
    expect(nav.getByRole('link', { name: t('nav.dashboard') })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: t('shell.collapseSidebar') }));
    expect(nav.getByRole('link', { name: t('nav.logs'), current: 'page' })).toBeTruthy();
    expect(nav.getByRole('link', { name: t('nav.users') })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: t('shell.expandSidebar') }));
    expect(events.queryByRole('link')).toBeNull();
    fireEvent.click(events.getByRole('button', { expanded: false }));
    expect(events.getByRole('link', { name: t('nav.review') })).toBeTruthy();
  });

  it('keeps the toggled heading and first link in view without following the previous selection', async () => {
    await renderShell('/', ['read:monitor', 'read:users']);
    const nav = primaryNav();
    const toggle = within(nav).getByRole('button', { name: t('navGroup.platform') });
    const first = nav.querySelector('a[href="/users"]')!;
    const main = screen.getByRole('main');
    vi.spyOn(nav, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 62, 220, 360));
    vi.spyOn(toggle, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 382, 220, 32));
    vi.spyOn(first, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 416, 220, 34));
    nav.scrollTop = 110;
    main.scrollTop = 340;
    toggle.focus();
    fireEvent.click(toggle);
    expect(nav.scrollTop).toBe(142);
    expect(document.activeElement).toBe(toggle);
    expect(main.scrollTop).toBe(340);
    fireEvent.click(toggle);
    expect(nav.scrollTop).toBe(142);
  });

  it('reveals a folded destination when navigating from search', async () => {
    await renderShell('/', ['read:monitor', 'read:users']);
    const nav = within(primaryNav());
    expect(nav.queryByRole('link', { name: t('nav.users') })).toBeNull();
    const rail = primaryNav();
    vi.spyOn(rail, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 62, 220, 360));
    vi.spyOn(rail.querySelector('a[href="/users"]')!, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 500, 220, 34));
    search(t('nav.users'));
    fireEvent.click(screen.getByRole('option'));
    await screen.findByRole('heading', { name: '/users' });
    expect(nav.getByRole('link', { name: t('nav.users'), current: 'page' })).toBeTruthy();
    expect(rail.scrollTop).toBe(116);
  });

  it('reveals the version destination from the footer and scrolls back up on search', async () => {
    await renderShell('/logs', ['read:logs', 'read:system']);
    const rail = primaryNav();
    vi.spyOn(rail, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 62, 220, 360));
    vi.spyOn(rail.querySelector('a[href="/updates"]')!, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 640, 220, 34));
    const version = await screen.findByRole('link', { name: /0\.4\.5-beta/ });
    version.focus();
    fireEvent.click(version);
    await screen.findByRole('heading', { name: '/updates' });
    expect(rail.scrollTop).toBe(256);
    expect(document.activeElement).toBe(version);

    vi.spyOn(rail.querySelector('a[href="/logs"]')!, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, -60, 220, 34));
    const input = search('/logs');
    fireEvent.keyDown(input, { key: 'Enter' });
    await screen.findByRole('heading', { name: '/logs' });
    expect(rail.scrollTop).toBe(130);
  });

  it('omits unavailable groups and actions from navigation, search and the account menu', async () => {
    await renderShell('/logs', ['read:logs']);
    const nav = within(primaryNav());
    expect(nav.queryByRole('region', { name: t('navGroup.platform') })).toBeNull();
    expect(nav.queryByRole('region', { name: t('navGroup.protection') })).toBeNull();
    expect(nav.queryByRole('link', { name: t('nav.ai') })).toBeNull();
    expect(screen.queryByRole('button', { name: t('assistant.title') })).toBeNull();
    expect(screen.queryByRole('button', { name: t('shell.notifications') })).toBeNull();
    const input = search('/users');
    expect(screen.getByText(t('shell.searchEmpty'))).toBeTruthy();
    expect(screen.queryByRole('option')).toBeNull();
    fireEvent.keyDown(input, { key: 'Escape' });
    fireEvent.keyDown(screen.getByRole('button', { name: 'operator' }), { key: 'Enter' });
    await screen.findByRole('menuitem', { name: t('passkeys.menu') });
    expect(screen.queryByRole('menuitem', { name: t('nav.users') })).toBeNull();
  });

  it('offers the assistant with AI access except on its dedicated page', async () => {
    await renderShell('/', ['read:monitor', 'use:ai']);
    expect(screen.getByRole('button', { name: t('assistant.title') })).toBeTruthy();
    fireEvent.click(screen.getByRole('link', { name: t('nav.ai') }));
    await screen.findByRole('heading', { name: '/ai' });
    expect(screen.queryByRole('button', { name: t('assistant.title') })).toBeNull();
  });
});

describe('Console search', () => {
  it('wraps arrow selection, ignores IME confirmation and navigates on Enter', async () => {
    await renderShell('/logs', ['read:logs']);
    const input = search('/');
    const options = screen.getAllByRole('option');
    const selected = () => screen.getByRole('option', { selected: true });
    expect(selected()).toBe(options[0]);
    fireEvent.keyDown(input, { key: 'ArrowUp' });
    expect(selected()).toBe(options.at(-1));
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    expect(selected()).toBe(options[0]);
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    expect(input.getAttribute('aria-activedescendant')).toBe(selected().id);
    expect(selected().textContent).toContain(t('nav.review'));
    fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
    expect(screen.getByRole('heading', { name: '/logs' })).toBeTruthy();
    expect(screen.getByRole('listbox')).toBeTruthy();
    fireEvent.keyDown(input, { key: 'Enter' });
    await screen.findByRole('heading', { name: '/review' });
    expect(screen.queryByRole('listbox')).toBeNull();
    expect(input.value).toBe('');
  });

  it('cancels with Escape and opens an encoded event route on a subsequent search', async () => {
    await renderShell('/review', ['read:logs']);
    const input = search('/logs', 'metaKey');
    fireEvent.keyDown(input, { key: 'Escape' });
    expect(document.activeElement).not.toBe(input);
    expect(screen.queryByRole('listbox')).toBeNull();
    expect(input.value).toBe('');
    expect(screen.getByRole('heading', { name: '/review' })).toBeTruthy();

    search('trace/a');
    fireEvent.click(await screen.findByRole('option', { name: /trace\/a\?b/ }));
    await screen.findByRole('heading', { name: '/logs/trace%2Fa%3Fb' });
  });
});

describe('Narrow console drawer', () => {
  it('contains focus, blocks search shortcuts and restores focus on Escape', async () => {
    narrowScreen();
    await renderShell('/logs', ['read:logs']);
    const open = screen.getByRole('button', { name: t('shell.openSidebar') });
    open.focus();
    fireEvent.click(open);
    const dialog = within(screen.getByRole('dialog', { name: t('common.primaryNav') }));
    const close = dialog.getByRole('button', { name: t('shell.closeSidebar') });
    const last = dialog.getByRole('button', { name: t('shell.connectionOnline') });
    expect(document.activeElement).toBe(close);
    fireEvent.keyDown(close, { key: 'k', ctrlKey: true });
    expect(document.activeElement).toBe(close);
    fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(last);
    fireEvent.keyDown(last, { key: 'Tab' });
    expect(document.activeElement).toBe(close);
    fireEvent.keyDown(close, { key: 'Escape' });
    expect(drawer()).toBeNull();
    expect(document.activeElement).toBe(open);
  });

  it('closes on navigation or widening and restores the desktop sidebar preference', async () => {
    const widen = narrowScreen();
    useAppStore.setState({ sidebarCollapsed: true });
    await renderShell('/logs', ['read:logs']);
    const open = screen.getByRole('button', { name: t('shell.openSidebar') });
    fireEvent.click(open);
    fireEvent.click(screen.getByRole('link', { name: t('nav.review') }));
    await screen.findByRole('heading', { name: '/review' });
    expect(drawer()).toBeNull();
    fireEvent.click(open);
    expect(drawer()).toBeTruthy();
    widen();
    expect(drawer()).toBeNull();
    expect(screen.getByRole('button', { name: t('shell.expandSidebar') })).toBeTruthy();
  });
});
