import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import type { LoginCAPTCHAResponse, LoginOptions } from '../../types/api';

const api = vi.hoisted(() => ({
  APIRequestError: class APIRequestError extends Error {
    constructor(public code: string, public status?: number) {
      super(code);
    }
  },
  fetchLoginCaptcha: vi.fn(),
  fetchLoginOptions: vi.fn(),
  fetchPasskeyOptions: vi.fn(),
  beginPasskeyLogin: vi.fn(),
  finishPasskeyLogin: vi.fn(),
  login: vi.fn(),
  verifyLoginCaptcha: vi.fn(),
  fetchSession: vi.fn(),
  isAuthenticatedFlag: vi.fn(),
}));

vi.mock('../../api/client', () => ({
  ...api,
  sanitizeInternalReturnPath: (value?: string | null) => value || '/',
}));

vi.mock('cap-widget', () => ({}));

const translate = (key: string, values?: Record<string, unknown>) => values ? `${key}:${JSON.stringify(values)}` : key;

vi.mock('react-i18next', () => ({
  initReactI18next: { type: '3rdParty', init: () => undefined },
  useTranslation: () => ({
    t: translate,
  }),
}));

import LoginPage from './LoginPage';

const options: LoginOptions = {
  captcha: {
    enabled: true,
    mode: 'slider',
    slider: { width: 320, height: 150, piece_size: 42, tolerance: 6, min_drag_ms: 100, pow_enabled: false },
  },
  background: { enabled: false, type: 'auto', url: '' },
  branding: {
    copyright: 'Copyright © CheeseWAF. All rights reserved.',
    show_version: true,
    product_version: '0.1.0-dev',
  },
};

function captcha(token: string, image = `data:image/png;base64,${token}`): LoginCAPTCHAResponse {
  return {
    enabled: true,
    mode: 'slider',
    slider: { width: 320, height: 150, piece_size: 42, track_width: 278, target_y: 40, tolerance: 6, min_drag_ms: 100, image, piece: image, token },
  };
}

function capCaptcha(challengeId: string): LoginCAPTCHAResponse {
  return {
    enabled: true,
    provider: 'cap',
    cap: {
      challenge_id: challengeId,
      api_endpoint: 'https://cap.example.test/api',
      wasm_url: 'https://cap.example.test/assets/cap.wasm',
      hashwx_url: 'https://cap.example.test/assets/hashwx.wasm',
    },
  };
}

function solveCapWidget(token = 'one-time-cap-token') {
  const widget = document.querySelector('cap-widget');
  if (!widget) throw new Error('Cap widget was not mounted');
  widget.dispatchEvent(new CustomEvent('solve', { bubbles: true, detail: { token } }));
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((ok, fail) => { resolve = ok; reject = fail; });
  return { promise, resolve, reject };
}

let mobileMediaListener: (() => void) | undefined;
let reducedMotionMediaListener: (() => void) | undefined;
let reducedMotion = false;

class LoadedImageMock {
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  private value = '';

  set src(value: string) {
    this.value = value;
    if (value) queueMicrotask(() => this.onload?.());
  }

  get src() {
    return this.value;
  }
}

beforeEach(() => {
  localStorage.clear();
  vi.stubGlobal('Image', LoadedImageMock);
  api.fetchLoginCaptcha.mockReset();
  api.fetchLoginOptions.mockReset().mockResolvedValue(options);
  api.fetchPasskeyOptions.mockReset().mockResolvedValue({ enabled: false });
  api.beginPasskeyLogin.mockReset();
  api.finishPasskeyLogin.mockReset();
  api.login.mockReset();
  api.verifyLoginCaptcha.mockReset();
  api.isAuthenticatedFlag.mockReset().mockReturnValue(false);
  api.fetchSession.mockReset().mockRejectedValue(new Error('expired'));
  let mobile = false;
  reducedMotion = false;
  mobileMediaListener = undefined;
  reducedMotionMediaListener = undefined;
  vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => {
    const mobileQuery = query.includes('max-width');
    const reducedMotionQuery = query.includes('prefers-reduced-motion');
    return {
      get matches() { return mobileQuery ? mobile : reducedMotionQuery ? reducedMotion : false; },
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn((_name: string, listener: EventListenerOrEventListenerObject) => {
        if (mobileQuery) {
          mobileMediaListener = () => {
            mobile = true;
            typeof listener === 'function' ? listener(new Event('change')) : listener.handleEvent(new Event('change'));
          };
        }
        if (reducedMotionQuery) {
          reducedMotionMediaListener = () => {
            reducedMotion = true;
            typeof listener === 'function' ? listener(new Event('change')) : listener.handleEvent(new Event('change'));
          };
        }
      }),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    };
  });
});

afterEach(() => {
  vi.useRealTimers();
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function renderLogin() {
  return render(<MemoryRouter><LoginPage /></MemoryRouter>);
}

it('verifies an existing cookie session before navigating away from login', async () => {
  api.isAuthenticatedFlag.mockReturnValue(true);
  api.fetchSession.mockResolvedValue({ user: { username: 'admin', role: 'admin' } });
  renderLogin();
  await waitFor(() => expect(api.fetchSession).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(screen.queryByRole('textbox', { name: 'login.username' })).toBeNull());
});

function fillUsername() {
  fireEvent.change(screen.getByRole('textbox', { name: 'login.username' }), { target: { value: 'Cheese' } });
}

async function verifyCaptcha(receipt = 'captcha-receipt') {
  api.verifyLoginCaptcha.mockResolvedValueOnce({ valid: true, receipt });
  const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
  fireEvent.click(gate);
  const slider = await screen.findByRole('slider');
  fireEvent.keyDown(slider, { key: 'End' });
  fireEvent.keyDown(slider, { key: 'Enter' });
  await waitFor(() => expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1));
  await screen.findByText('login.captchaWidgetVerified');
  expect(document.querySelector('.auth-captcha-success-slot')).not.toBeNull();
}

describe('Login branding footer', () => {
  it('renders bottom-centered copyright and product version as plain text', async () => {
    api.fetchLoginOptions.mockResolvedValue({
      ...options,
      captcha: { ...options.captcha, enabled: false },
      branding: {
        copyright: 'Copyright <b>Injected</b> © Acme',
        show_version: true,
        product_version: '1.2.3',
      },
    });
    renderLogin();

    const copyright = await screen.findByText('Copyright <b>Injected</b> © Acme');
    expect(copyright.tagName).toBe('P');
    expect(copyright.className).toContain('auth-footer-copyright');
    expect(copyright.querySelector('b')).toBeNull();
    expect(copyright.innerHTML).toBe('Copyright &lt;b&gt;Injected&lt;/b&gt; © Acme');

    const version = await screen.findByText('login.productVersion:{"version":"1.2.3"}');
    expect(version.className).toContain('auth-footer-version');

    const footer = document.querySelector('.auth-footer');
    expect(footer).not.toBeNull();
    expect(footer?.contains(copyright)).toBe(true);
    expect(footer?.contains(version)).toBe(true);
  });

  it('hides the product version line when show_version is false', async () => {
    api.fetchLoginOptions.mockResolvedValue({
      ...options,
      captcha: { ...options.captcha, enabled: false },
      branding: {
        copyright: 'Ops Console Only',
        show_version: false,
        product_version: '9.9.9',
      },
    });
    renderLogin();

    expect(await screen.findByText('Ops Console Only')).toBeTruthy();
    expect(screen.queryByText(/login\.productVersion/)).toBeNull();
  });
});

describe('Login options errors', () => {
  it('renders a typed gateway error with a dedicated icon and retry action', async () => {
    api.fetchLoginOptions.mockRejectedValueOnce(new api.APIRequestError('gateway', 502));
    renderLogin();

    expect(await screen.findByText('login.optionsError.gateway.title')).toBeTruthy();
    const alert = document.querySelector('.login-options-error-gateway');
    expect(alert).not.toBeNull();
    expect(alert?.querySelector('.login-options-error-icon svg')).not.toBeNull();
    expect(screen.getByRole('button', { name: 'common.retry' })).toBeTruthy();
  });

  it('keeps the error alert visible with loading motion while retrying', async () => {
    const retry = deferred<LoginOptions>();
    api.fetchLoginOptions
      .mockRejectedValueOnce(new api.APIRequestError('gateway', 502))
      .mockReturnValueOnce(retry.promise);
    renderLogin();

    const retryButton = await screen.findByRole('button', { name: 'common.retry' });
    fireEvent.click(retryButton);

    await waitFor(() => {
      const alert = document.querySelector('.login-options-error');
      expect(alert).not.toBeNull();
      expect(alert?.className).toContain('login-options-error-loading');
      expect(alert?.getAttribute('aria-busy')).toBe('true');
      expect(screen.getByText('login.optionsError.retrying.title')).toBeTruthy();
      const retryingButton = screen.getByRole('button', { name: 'login.optionsError.retrying.action' }) as HTMLButtonElement;
      expect(retryingButton.disabled).toBe(true);
      expect(retryingButton.querySelector('.animate-spin')).not.toBeNull();
    });

    retry.resolve(options);
    await waitFor(() => expect(document.querySelector('.login-options-error')).toBeNull());
  });
});

describe('Login background motion preference', () => {
  const videoBackgroundOptions: LoginOptions = {
    ...options,
    captcha: { ...options.captcha, enabled: false },
    background: { enabled: true, type: 'video', url: '/login-background.webm' },
  };

  it('keeps the configured background video playing by default', async () => {
    api.fetchLoginOptions.mockResolvedValue(videoBackgroundOptions);
    renderLogin();

    await waitFor(() => expect(document.querySelector('.auth-background-media')).not.toBeNull());
    const video = document.querySelector('.auth-background-media') as HTMLVideoElement;
    expect(video.autoplay).toBe(true);
    expect(video.loop).toBe(true);
    expect(video.preload).toBe('auto');
  });

  it('renders the first video frame without autoplay when reduced motion is preferred', async () => {
    reducedMotion = true;
    api.fetchLoginOptions.mockResolvedValue(videoBackgroundOptions);
    const pause = vi.spyOn(HTMLMediaElement.prototype, 'pause').mockImplementation(() => undefined);
    renderLogin();

    await waitFor(() => expect(document.querySelector('.auth-background-media')).not.toBeNull());
    const video = document.querySelector('.auth-background-media') as HTMLVideoElement;
    expect(video.autoplay).toBe(false);
    expect(video.loop).toBe(false);
    expect(video.preload).toBe('metadata');
    expect(pause).toHaveBeenCalled();
  });

  it('stops an already-rendered background video when the preference changes', async () => {
    api.fetchLoginOptions.mockResolvedValue(videoBackgroundOptions);
    const pause = vi.spyOn(HTMLMediaElement.prototype, 'pause').mockImplementation(() => undefined);
    renderLogin();
    await waitFor(() => expect(reducedMotionMediaListener).toBeTypeOf('function'));

    await act(async () => { reducedMotionMediaListener?.(); });

    const video = document.querySelector('.auth-background-media') as HTMLVideoElement;
    expect(video.autoplay).toBe(false);
    expect(video.loop).toBe(false);
    expect(pause).toHaveBeenCalled();
  });
});

describe('Login Cap CAPTCHA provider', () => {
  const capOptions: LoginOptions = {
    ...options,
    captcha: { ...options.captcha, provider: 'cap' },
  };

  beforeEach(() => {
    api.fetchLoginOptions.mockResolvedValue(capOptions);
  });

  it('loads the Cap widget, verifies its token server-side, and sends only the receipt to login', async () => {
    api.fetchLoginCaptcha.mockResolvedValue(capCaptcha('cap-challenge-1'));
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'cap-login-receipt' });
    api.login.mockResolvedValue({ csrf: 'csrf-token', user: { username: 'Cheese', role: 'admin' }, session_cookie: true });
    renderLogin();
    fillUsername();

    fireEvent.click(await screen.findByRole('button', { name: /login\.captchaState\.ready/ }));
    const widget = await waitFor(() => {
      const element = document.querySelector('cap-widget');
      if (!element) throw new Error('Cap widget not loaded');
      return element;
    });
    expect(widget.getAttribute('data-cap-api-endpoint')).toBe('https://cap.example.test/api');
    expect(window.CAP_CUSTOM_WASM_URL).toBe('https://cap.example.test/assets/cap.wasm');
    expect(window.CAP_CUSTOM_HASHWX_URL).toBe('https://cap.example.test/assets/hashwx.wasm');

    await act(async () => { solveCapWidget(); });
    expect((await screen.findByRole('status')).textContent).toContain('login.captchaWidgetVerified');
    expect(api.verifyLoginCaptcha).toHaveBeenCalledWith({
      provider: 'cap',
      mode: 'cap',
      challenge_id: 'cap-challenge-1',
      token: 'one-time-cap-token',
      username: 'Cheese',
    }, expect.any(AbortSignal));

    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'secret' } });
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));
    await waitFor(() => expect(api.login).toHaveBeenCalledTimes(1));
    expect(api.login.mock.calls[0]).toEqual([
      'Cheese',
      'secret',
      undefined,
      { provider: 'cap', mode: 'cap', receipt: 'cap-login-receipt', username: 'Cheese' },
    ]);
    expect(JSON.stringify(api.login.mock.calls[0])).not.toContain('one-time-cap-token');
  });

  it('surfaces widget errors and refreshes with a new one-time challenge', async () => {
    api.fetchLoginCaptcha.mockResolvedValueOnce(capCaptcha('cap-challenge-old')).mockResolvedValueOnce(capCaptcha('cap-challenge-new'));
    renderLogin();
    fillUsername();
    fireEvent.click(await screen.findByRole('button', { name: /login\.captchaState\.ready/ }));
    await waitFor(() => expect(document.querySelector('cap-widget')).not.toBeNull());

    const widget = document.querySelector('cap-widget')!;
    await act(async () => {
      widget.dispatchEvent(new CustomEvent('error', { detail: { isCap: true, code: 'network_error', message: 'private detail' } }));
    });
    expect((await screen.findByRole('alert')).textContent).toContain('login.captchaUnavailable');

    fireEvent.click(screen.getByRole('button', { name: 'login.captchaRefresh' }));
    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('cap-widget-container').getAttribute('data-challenge-id')).toBe('cap-challenge-new'));
    expect(screen.queryByText('private detail')).toBeNull();
  });

  it('aborts an in-flight Cap verification when the username changes', async () => {
    const pendingVerify = deferred<{ valid: boolean; receipt: string }>();
    api.fetchLoginCaptcha.mockResolvedValue(capCaptcha('cap-pending'));
    api.verifyLoginCaptcha.mockReturnValueOnce(pendingVerify.promise);
    renderLogin();
    fillUsername();
    fireEvent.click(await screen.findByRole('button', { name: /login\.captchaState\.ready/ }));
    await waitFor(() => expect(document.querySelector('cap-widget')).not.toBeNull());
    await act(async () => { solveCapWidget('pending-cap-token'); });
    await waitFor(() => expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1));
    const signal = api.verifyLoginCaptcha.mock.calls[0]?.[1] as AbortSignal;

    fireEvent.change(screen.getByRole('textbox', { name: 'login.username' }), { target: { value: 'Cheese-2' } });
    expect(signal.aborted).toBe(true);
    pendingVerify.resolve({ valid: true, receipt: 'stale-cap-receipt' });
    await act(async () => { await pendingVerify.promise; });

    expect(screen.queryByText('login.captchaWidgetVerified')).toBeNull();
    expect(screen.getByRole('button', { name: /login\.captchaState\.loading/ })).toBeTruthy();
  });

  it('removes the widget and its event listeners on unmount', async () => {
    api.fetchLoginCaptcha.mockResolvedValue(capCaptcha('cap-unmount'));
    const view = renderLogin();
    fillUsername();
    fireEvent.click(await screen.findByRole('button', { name: /login\.captchaState\.ready/ }));
    const widget = await waitFor(() => {
      const element = document.querySelector('cap-widget');
      if (!element) throw new Error('Cap widget not loaded');
      return element;
    });

    view.unmount();
    expect(document.querySelector('cap-widget')).toBeNull();
    widget.dispatchEvent(new CustomEvent('solve', { detail: { token: 'after-unmount-token' } }));
    expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();
  });
});

describe('Login slider keyboard controls', () => {
  async function openSlider() {
    api.fetchLoginCaptcha.mockResolvedValue(captcha('keyboard-token'));
    renderLogin();
    fillUsername();
    const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
    fireEvent.click(gate);
    return screen.findByRole('slider');
  }

  it('supports coarse page steps and one-pixel arrow adjustment with synchronized ARIA values', async () => {
    const slider = await openSlider();

    expect(slider.getAttribute('aria-valuemin')).toBe('0');
    expect(slider.getAttribute('aria-valuemax')).toBe('278');
    expect(slider.getAttribute('aria-valuenow')).toBe('0');

    fireEvent.keyDown(slider, { key: 'PageUp' });
    expect(slider.getAttribute('aria-valuenow')).toBe('28');

    fireEvent.keyDown(slider, { key: 'ArrowRight' });
    expect(slider.getAttribute('aria-valuenow')).toBe('29');

    fireEvent.keyDown(slider, { key: 'ArrowLeft' });
    expect(slider.getAttribute('aria-valuenow')).toBe('28');

    fireEvent.keyDown(slider, { key: 'PageDown' });
    expect(slider.getAttribute('aria-valuenow')).toBe('0');
  });

  it('clamps fine and coarse keyboard movement to the advertised ARIA boundaries', async () => {
    const slider = await openSlider();

    fireEvent.keyDown(slider, { key: 'ArrowLeft' });
    fireEvent.keyDown(slider, { key: 'PageDown' });
    expect(slider.getAttribute('aria-valuenow')).toBe('0');

    fireEvent.keyDown(slider, { key: 'End' });
    fireEvent.keyDown(slider, { key: 'ArrowRight' });
    fireEvent.keyDown(slider, { key: 'PageUp' });
    expect(slider.getAttribute('aria-valuenow')).toBe('278');
    expect(slider.getAttribute('aria-valuemin')).toBe('0');
    expect(slider.getAttribute('aria-valuemax')).toBe('278');

    fireEvent.keyDown(slider, { key: 'Home' });
    expect(slider.getAttribute('aria-valuenow')).toBe('0');
  });
});

describe('Login CAPTCHA request isolation', () => {
  it('ignores a stale issued challenge that resolves after the replacement', async () => {
    const oldIssue = deferred<LoginCAPTCHAResponse>();
    const currentIssue = deferred<LoginCAPTCHAResponse>();
    api.fetchLoginCaptcha.mockReturnValueOnce(oldIssue.promise).mockReturnValueOnce(currentIssue.promise);
    renderLogin();
	fillUsername();
    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1));

    expect(mobileMediaListener).toBeTypeOf('function');
    await act(async () => { mobileMediaListener?.(); });
    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2));
    currentIssue.resolve(captcha('current-token', 'data:image/png;base64,current'));
    const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
    fireEvent.click(gate);
    await screen.findByRole('img', { name: 'login.sliderImage' });
    const image = document.querySelector('.auth-slider-image') as HTMLImageElement;
    expect(image.src).toContain('current');

    oldIssue.resolve(captcha('old-token', 'data:image/png;base64,obsolete'));
    await Promise.resolve();
    expect(image.src).toContain('current');
  });

  it('does not let an obsolete verification set receipt or close the replacement challenge', async () => {
    const oldVerify = deferred<{ valid: boolean; receipt: string }>();
    api.fetchLoginCaptcha.mockResolvedValueOnce(captcha('old-token')).mockResolvedValueOnce(captcha('current-token'));
    api.verifyLoginCaptcha.mockReturnValueOnce(oldVerify.promise);
    renderLogin();
	fillUsername();
    const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
    fireEvent.click(gate);
    const slider = await screen.findByRole('slider');
    fireEvent.keyDown(slider, { key: 'End' });
    fireEvent.keyDown(slider, { key: 'Enter' });
    await waitFor(() => expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1));

    expect(mobileMediaListener).toBeTypeOf('function');
    await act(async () => { mobileMediaListener?.(); });
    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2));
    expect(await screen.findByRole('slider')).toBeTruthy();
    oldVerify.resolve({ valid: true, receipt: 'obsolete-receipt' });
    await Promise.resolve();

    expect(screen.queryByText('login.captchaWidgetVerified')).toBeNull();
    expect(screen.getByRole('dialog')).toBeTruthy();
  });
});

describe('Login CAPTCHA username binding', () => {
  it.each([' admin ', 'ad min', 'admin\u200b', 'admin\t'])('rejects %j without rewriting it or starting authentication work', async (value) => {
    api.fetchLoginOptions.mockResolvedValue({ ...options, captcha: { ...options.captcha, enabled: false } });
    renderLogin();
    await waitFor(() => expect(api.fetchLoginOptions).toHaveBeenCalledTimes(1));
    const input = screen.getByRole('textbox', { name: 'login.username' }) as HTMLInputElement;
    fireEvent.change(input, { target: { value } });
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'S3cure-Pass!' } });
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));

    await waitFor(() => expect(document.body.textContent).toContain('Username must not contain whitespace or invisible characters. Re-enter it without them.'));
    expect(input.value).toBe(value);
    expect(api.fetchLoginCaptcha).not.toHaveBeenCalled();
    expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();
    expect(api.login).not.toHaveBeenCalled();
  });

  it('does not issue a challenge until a valid username remains stable', async () => {
    vi.useFakeTimers();
    api.fetchLoginCaptcha.mockResolvedValue(captcha('stable-username-token'));
    renderLogin();

    await act(async () => { await Promise.resolve(); });
    const username = screen.getByRole('textbox', { name: 'login.username' });
    fireEvent.change(username, { target: { value: 'ab' } });
    await act(async () => { await vi.advanceTimersByTimeAsync(500); });
    expect(api.fetchLoginCaptcha).not.toHaveBeenCalled();

    fireEvent.change(username, { target: { value: 'Che' } });
    await act(async () => { await vi.advanceTimersByTimeAsync(200); });
    fireEvent.change(username, { target: { value: 'Cheese' } });
    await act(async () => { await vi.advanceTimersByTimeAsync(299); });
    expect(api.fetchLoginCaptcha).not.toHaveBeenCalled();

    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
  });

  it('does not start CAPTCHA work or expose translation keys for an invalid username submission', async () => {
    renderLogin();
    await waitFor(() => expect(api.fetchLoginOptions).toHaveBeenCalledTimes(1));
    fireEvent.change(screen.getByRole('textbox', { name: 'login.username' }), { target: { value: 'ab' } });
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'secret' } });
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));

    await waitFor(() => expect(document.body.textContent).toContain('Enter a valid username.'));
    expect(document.body.textContent).not.toContain('login.usernameRequired');
    expect(api.fetchLoginCaptcha).not.toHaveBeenCalled();
    expect(api.login).not.toHaveBeenCalled();
  });

  it('only shows the CAPTCHA gate while the username has content', async () => {
    api.fetchLoginCaptcha.mockResolvedValue(captcha('username-gate-token'));
    renderLogin();

    await waitFor(() => expect(api.fetchLoginOptions).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('button', { name: /login\.captchaState/ })).toBeNull();
    expect(document.body.textContent).not.toContain('login.usernameRequired');

    const username = screen.getByRole('textbox', { name: 'login.username' });
    fireEvent.change(username, { target: { value: 'Cheese' } });
    expect(await screen.findByRole('button', { name: /login\.captchaState\.ready/ })).toBeTruthy();

    fireEvent.change(username, { target: { value: '' } });
    expect(screen.queryByRole('button', { name: /login\.captchaState/ })).toBeNull();
    expect(document.body.textContent).not.toContain('login.usernameRequired');
  });

  it('selects PoW when the viewport switches to mobile and aborts the desktop issue', async () => {
    const desktopIssue = deferred<LoginCAPTCHAResponse>();
    api.fetchLoginCaptcha
      .mockReturnValueOnce(desktopIssue.promise)
      .mockResolvedValueOnce({ enabled: true, mode: 'pow', challenge: 'mobile-challenge' });
    renderLogin();
    fillUsername();

    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1));
    const desktopSignal = api.fetchLoginCaptcha.mock.calls[0]?.[1] as AbortSignal;
    expect(desktopSignal.aborted).toBe(false);
    expect(mobileMediaListener).toBeTypeOf('function');

    await act(async () => { mobileMediaListener?.(); });
    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2));

    expect(desktopSignal.aborted).toBe(true);
    expect(api.fetchLoginCaptcha.mock.calls[1]?.[0]).toBe('pow');
    expect(api.fetchLoginCaptcha.mock.calls[1]?.[1]).toBeInstanceOf(AbortSignal);
  });

  it('stops an in-progress PoW calculation when the username is cleared', async () => {
    const digest = vi.fn(async () => new Uint8Array(32).buffer);
    vi.stubGlobal('crypto', { subtle: { digest } });
    api.fetchLoginCaptcha.mockResolvedValue({
      enabled: true,
      mode: 'pow',
      challenge: {
        algorithm: 'SHA-256',
        challenge: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
        salt: 'abortable-pow',
        signature: 'signature',
        max_number: 100000,
      },
    });
    renderLogin();
    expect(mobileMediaListener).toBeTypeOf('function');
    await act(async () => { mobileMediaListener?.(); });
    fillUsername();

    await waitFor(() => expect(digest).toHaveBeenCalled());
    fireEvent.change(screen.getByRole('textbox', { name: 'login.username' }), { target: { value: '' } });
    await act(async () => { await Promise.resolve(); });
    const stoppedAt = digest.mock.calls.length;
    await new Promise((resolve) => window.setTimeout(resolve, 20));

    expect(digest).toHaveBeenCalledTimes(stoppedAt);
    expect(screen.queryByRole('button', { name: /login\.captchaState/ })).toBeNull();
  });

  it('cancels the CAPTCHA session and destroys the dialog when it closes', async () => {
    const replacement = deferred<LoginCAPTCHAResponse>();
    api.fetchLoginCaptcha
      .mockResolvedValueOnce(captcha('dialog-token'))
      .mockReturnValueOnce(replacement.promise);
    renderLogin();
    fillUsername();

    const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
    fireEvent.click(gate);
    await screen.findByRole('dialog');
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaRefresh' }));
    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2));
    const signal = api.fetchLoginCaptcha.mock.calls[1]?.[1] as AbortSignal;

    fireEvent.click(screen.getByRole('button', { name: 'login.captchaModalClose' }));

    expect(signal.aborted).toBe(true);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('waits exactly one second before replacing a failed challenge', async () => {
    vi.useFakeTimers();
    api.fetchLoginCaptcha
      .mockResolvedValueOnce(captcha('failed-token'))
      .mockResolvedValueOnce(captcha('replacement-token'));
    api.verifyLoginCaptcha.mockRejectedValueOnce(new Error('invalid'));
    renderLogin();
    await act(async () => { await Promise.resolve(); });
    fillUsername();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(300);
      await Promise.resolve();
      await Promise.resolve();
      await vi.advanceTimersByTimeAsync(1);
    });

    const gate = screen.getByRole('button', { name: /login\.captchaState\.ready/ });
    fireEvent.click(gate);
    const slider = screen.getByRole('slider');
    fireEvent.keyDown(slider, { key: 'End' });
    fireEvent.keyDown(slider, { key: 'Enter' });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);

    await act(async () => { await vi.advanceTimersByTimeAsync(999); });
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2);
  });

  it('keeps the verified CAPTCHA gate locked and does not open it again', async () => {
    api.fetchLoginCaptcha.mockResolvedValue(captcha('locked-token'));
    renderLogin();
    fillUsername();
    await verifyCaptcha('locked-receipt');

    const gate = screen.getByRole('button', { name: /login\.captchaState\.verified/ }) as HTMLButtonElement;
    expect(gate.disabled).toBe(true);
    expect(screen.getByRole('dialog')).toBeTruthy();
    fireEvent.click(gate);
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
  });

  it('binds the current username into the CAPTCHA verification payload', async () => {
    api.fetchLoginCaptcha.mockResolvedValue(captcha('payload-token'));
    renderLogin();
    fillUsername();

    await verifyCaptcha();

    expect(api.verifyLoginCaptcha).toHaveBeenCalledWith(
      expect.objectContaining({ mode: 'slider', username: 'Cheese' }),
      expect.any(AbortSignal),
    );
  });

  it('invalidates a verified receipt when the username changes', async () => {
    api.fetchLoginCaptcha.mockResolvedValue(captcha('receipt-token'));
    renderLogin();
    fillUsername();
    await verifyCaptcha('bound-receipt');

    fireEvent.change(screen.getByRole('textbox', { name: 'login.username' }), { target: { value: 'Cheese-2' } });

    expect(screen.queryByText('login.captchaWidgetVerified')).toBeNull();
    expect(screen.getByRole('button', { name: /login\.captchaState\.loading/ })).toBeTruthy();
    expect(await screen.findByRole('button', { name: /login\.captchaState\.ready/ })).toBeTruthy();
  });

  it('ignores a pending verification when the username changes', async () => {
    const pendingVerify = deferred<{ valid: boolean; receipt: string }>();
    api.fetchLoginCaptcha.mockResolvedValue(captcha('pending-username-token'));
    api.verifyLoginCaptcha.mockReturnValueOnce(pendingVerify.promise);
    renderLogin();
    fillUsername();

    const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
    fireEvent.click(gate);
    const slider = await screen.findByRole('slider');
    fireEvent.keyDown(slider, { key: 'End' });
    fireEvent.keyDown(slider, { key: 'Enter' });
    await waitFor(() => expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1));

    fireEvent.change(screen.getByRole('textbox', { name: 'login.username' }), { target: { value: 'Cheese-2' } });

    expect(screen.getByRole('button', { name: /login\.captchaState\.loading/ })).toBeTruthy();
    pendingVerify.resolve({ valid: true, receipt: 'stale-username-receipt' });
    await act(async () => { await pendingVerify.promise; });

    expect(screen.queryByText('login.captchaWidgetVerified')).toBeNull();
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByRole('button', { name: /login\.captchaState\.ready/ })).toBeTruthy();
  });

  it('refreshes the CAPTCHA after a TWO_FA_REQUIRED login response', async () => {
    api.fetchLoginCaptcha
      .mockResolvedValueOnce(captcha('consumed-token'))
      .mockResolvedValueOnce(captcha('replacement-token'));
    api.login.mockRejectedValueOnce(new api.APIRequestError('TWO_FA_REQUIRED'));
    renderLogin();
    fillUsername();
    await verifyCaptcha('consumed-receipt');

    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'secret' } });
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));

    await waitFor(() => expect(api.login).toHaveBeenCalledTimes(1));
    expect(api.login.mock.calls[0]?.[3]).toEqual(expect.objectContaining({ receipt: 'consumed-receipt' }));
    await waitFor(() => expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2));
    expect(screen.getByRole('button', { name: /login\.captchaState\.ready/ })).toBeTruthy();
    expect(screen.queryByText('login.captchaWidgetVerified')).toBeNull();
  });

  it('keeps a stable hook order when a successful login completes cookie session', async () => {
    api.fetchLoginCaptcha.mockResolvedValue(captcha('successful-login-token'));
    api.login.mockResolvedValue({ csrf: 'csrf-token', user: { username: 'Cheese', role: 'admin' }, session_cookie: true });
    renderLogin();
    fillUsername();
    await verifyCaptcha('successful-login-receipt');

    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'secret' } });
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));

    await waitFor(() => expect(api.login).toHaveBeenCalledTimes(1));
    // Session JWT is HttpOnly; localStorage must not hold session tokens.
    expect(localStorage.getItem('cheesewaf-token')).toBeNull();
  });
});
