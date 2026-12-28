import { StrictMode } from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import type { LoginCAPTCHAResponse, LoginOptions } from '../../types/api';

const api = vi.hoisted(() => ({
  APIRequestError: class APIRequestError extends Error {
    constructor(public code: string, public status?: number, public data?: unknown) {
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

let translateCurrent = translate;

vi.mock('react-i18next', () => ({
  initReactI18next: { type: '3rdParty', init: () => undefined },
  useTranslation: () => ({
    t: translateCurrent,
  }),
}));

import * as webauthn from '../../utils/webauthn';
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
  translateCurrent = translate;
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

function confirmWithKeyboard(slider: HTMLElement) {
  const start = performance.now();
  const clock = vi.spyOn(performance, 'now').mockReturnValue(start);
  try {
    fireEvent.keyDown(slider, { key: 'PageUp' });
    clock.mockReturnValue(start + 130);
    fireEvent.keyDown(slider, { key: 'PageUp' });
    clock.mockReturnValue(start + 270);
    fireEvent.keyDown(slider, { key: 'ArrowLeft' });
    clock.mockReturnValue(start + 420);
    fireEvent.keyDown(slider, { key: 'Enter' });
  } finally {
    clock.mockRestore();
  }
}

async function verifyCaptcha(receipt = 'captcha-receipt') {
  api.verifyLoginCaptcha.mockResolvedValueOnce({ valid: true, receipt });
  const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
  fireEvent.click(gate);
  const slider = await screen.findByRole('slider');
  confirmWithKeyboard(slider);
  await waitFor(() => expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1));
  await screen.findByText('login.captchaWidgetVerified');
  expect(document.querySelector('.auth-captcha-success-slot')).not.toBeNull();
}

describe('Sign-in frame', () => {
  it('names the form, separates preferences, and remasks the password on focus exit', async () => {
    renderLogin();
    const form = await screen.findByRole('form', { name: 'login.heading' });
    expect(screen.getByText('login.productType')).toBeTruthy();
    expect(document.querySelector('.signin-drawing')?.getAttribute('aria-hidden')).toBe('true');
    expect(form.contains(screen.getByRole('combobox', { name: 'system.theme' }))).toBe(false);
    expect(form.contains(screen.getByRole('combobox', { name: 'system.language' }))).toBe(false);
    const password = screen.getByLabelText('login.password') as HTMLInputElement;
    expect(password.type).toBe('password');
    expect(password.autocomplete).toBe('current-password');
    fireEvent.change(password, { target: { value: 'display-only' } });
    const toggle = screen.getByRole('button', { name: 'setup.showPassword' });
    fireEvent.click(toggle);
    expect(password.type).toBe('text');
    expect(screen.getByRole('button', { name: 'setup.hidePassword' })).toBe(toggle);
    fireEvent.blur(toggle, { relatedTarget: screen.getByRole('button', { name: 'login.submit' }) });
    expect(password.type).toBe('password');
    expect(password.value).toBe('display-only');
    expect(api.login).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('honors a configured background image instead of layering brand art over it', async () => {
    api.fetchLoginOptions.mockResolvedValue({
      ...options,
      background: { enabled: true, type: 'image', url: '/login.jpg' },
    });
    renderLogin();
    await waitFor(() => expect(document.querySelector('.auth-background-image')).not.toBeNull());
    expect(document.querySelector('.signin-drawing')).toBeNull();
    expect(screen.getByRole('form', { name: 'login.heading' })).toBeTruthy();
  });
});

describe('Sign-in actions', () => {
  beforeEach(() => {
    api.fetchLoginOptions.mockResolvedValue({ ...options, captcha: { ...options.captcha, enabled: false } });
    api.fetchPasskeyOptions.mockResolvedValue({ enabled: true });
  });

  it('shows the separator only for an available alternative and marks only the active method busy', async () => {
    reducedMotion = true;
    vi.spyOn(webauthn, 'isPasskeySupported').mockReturnValue(true);
    const passwordRequest = deferred<never>();
    const passkeyRequest = deferred<never>();
    api.login.mockReturnValueOnce(passwordRequest.promise);
    api.beginPasskeyLogin.mockReturnValueOnce(passkeyRequest.promise);
    renderLogin();
    const passkey = await screen.findByRole('button', { name: 'login.passkey' });
    const submit = screen.getByRole('button', { name: 'login.submit' });
    expect(screen.getByText('login.or').nextElementSibling).toBe(passkey);
    fillUsername();
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'secret' } });
    fireEvent.click(submit);
    await waitFor(() => expect(api.login).toHaveBeenCalledTimes(1));
    expect(submit.getAttribute('aria-busy')).toBe('true');
    expect(passkey.getAttribute('aria-busy')).toBe('false');
    expect(passkey.hasAttribute('disabled')).toBe(true);
    expect(submit.querySelector('.animate-spin')).not.toBeNull();
    expect(passkey.querySelector('.animate-spin')).toBeNull();
    fireEvent.submit(screen.getByRole('form'));
    expect(api.login).toHaveBeenCalledTimes(1);
    await act(async () => passwordRequest.reject(new api.APIRequestError('INVALID_CREDENTIALS')));

    fireEvent.click(passkey);
    expect(passkey.getAttribute('aria-busy')).toBe('true');
    expect(submit.getAttribute('aria-busy')).toBe('false');
    expect(submit.hasAttribute('disabled')).toBe(true);
    expect(passkey.querySelector('.animate-spin')).not.toBeNull();
    expect(submit.querySelector('.animate-spin')).toBeNull();
    await act(async () => passkeyRequest.reject(new api.APIRequestError('PASSKEY_DISABLED')));
    expect(screen.queryByText('login.or')).toBeNull();
    expect(screen.queryByRole('button', { name: 'login.passkey' })).toBeNull();
    expect(submit.hasAttribute('disabled')).toBe(false);
  });

  it('focuses one autofillable authenticator input and associates an invalid code with its error', async () => {
    vi.spyOn(webauthn, 'isPasskeySupported').mockReturnValue(false);
    api.login.mockRejectedValueOnce(new api.APIRequestError('TWO_FA_REQUIRED'))
      .mockRejectedValueOnce(new api.APIRequestError('INVALID_TWO_FA_CODE'));
    renderLogin();
    await waitFor(() => expect(api.fetchPasskeyOptions).toHaveBeenCalledTimes(1));
    expect(screen.queryByText('login.or')).toBeNull();
    fillUsername();
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'secret' } });
    const submit = screen.getByRole('button', { name: 'login.submit' });
    fireEvent.click(submit);
    const code = await screen.findByRole('textbox', { name: 'login.totp' });
    await waitFor(() => expect(document.activeElement).toBe(code));
    expect(document.querySelectorAll('input[autocomplete="one-time-code"]')).toHaveLength(1);
    expect(code.getAttribute('maxlength')).toBe('6');
    expect(code.getAttribute('inputmode')).toBe('numeric');
    expect(code.getAttribute('aria-invalid')).toBe('false');
    expect(screen.queryByRole('alert')).toBeNull();

    fireEvent.change(code, { target: { value: '012' } });
    fireEvent.click(submit);
    expect(screen.getByRole('alert').textContent).toBe('login.totpRequired');
    expect(api.login).toHaveBeenCalledTimes(1);
    fireEvent.change(code, { target: { value: '012345' } });
    expect(screen.queryByRole('alert')).toBeNull();
    expect(code.hasAttribute('aria-describedby')).toBe(false);
    fireEvent.click(submit);
    const error = await screen.findByRole('alert');
    expect(api.login.mock.calls[1]?.[2]).toBe('012345');
    expect(error.textContent).toBe('login.invalidTotp');
    expect(code.getAttribute('aria-invalid')).toBe('true');
    expect(code.getAttribute('aria-describedby')).toBe(error.id);
    expect(document.activeElement).toBe(code);
    expect((code as HTMLInputElement).selectionEnd).toBe(6);

    fireEvent.change(code, { target: { value: '123456' } });
    expect(code.getAttribute('aria-invalid')).toBe('false');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('does not open a late two-factor prompt for a different account', async () => {
    const first = deferred<never>();
    api.login.mockReturnValueOnce(first.promise);
    renderLogin();
    await waitFor(() => expect(api.fetchPasskeyOptions).toHaveBeenCalledOnce());
    fillUsername();
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'test' } });
    const submit = screen.getByRole('button', { name: 'login.submit' });
    fireEvent.click(submit);
    await waitFor(() => expect(api.login).toHaveBeenCalledOnce());
    fireEvent.change(screen.getByLabelText('login.username'), { target: { value: 'Other' } });
    await act(async () => first.reject(new api.APIRequestError('TWO_FA_REQUIRED')));
    expect(screen.queryByLabelText('login.totp')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(submit.hasAttribute('disabled')).toBe(false);
  });

  it('discards the previous two-factor step and its value when switching accounts', async () => {
    api.login.mockRejectedValue(new api.APIRequestError('TWO_FA_REQUIRED'));
    renderLogin();
    await waitFor(() => expect(api.fetchPasskeyOptions).toHaveBeenCalledTimes(1));
    fillUsername();
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'test' } });
    const submit = screen.getByRole('button', { name: 'login.submit' });
    fireEvent.click(submit);
    fireEvent.change(await screen.findByLabelText('login.totp'), { target: { value: '012345' } });
    fireEvent.change(screen.getByLabelText('login.username'), { target: { value: 'Other' } });
    expect(screen.queryByLabelText('login.totp')).toBeNull();
    fireEvent.click(submit);
    const code = await screen.findByLabelText<HTMLInputElement>('login.totp');
    expect(api.login.mock.calls[1][2]).toBeUndefined();
    expect(code.value).toBe('');
  });
});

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
  const advance = async (ms: number) => {
    await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  };

  it('ignores an old failed load that resolves after a fresh sign-in screen is ready', async () => {
    const delayed = deferred<LoginOptions>();
    api.fetchLoginOptions.mockReturnValueOnce(delayed.promise).mockResolvedValue(options);
    const old = renderLogin();
    await waitFor(() => expect(api.fetchLoginOptions).toHaveBeenCalledTimes(1));
    old.unmount();
    render(<StrictMode><MemoryRouter><LoginPage /></MemoryRouter></StrictMode>);
    await screen.findByText('Copyright © CheeseWAF. All rights reserved.');
    await act(async () => delayed.reject(new api.APIRequestError('gateway', 502)));
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByText('Copyright © CheeseWAF. All rights reserved.')).toBeTruthy();
  });

  it('schedules exactly three retries, each five seconds from failure even with spinner feedback', async () => {
    vi.useFakeTimers();
    api.fetchLoginOptions.mockRejectedValue(new api.APIRequestError('gateway', 502));
    render(<StrictMode><MemoryRouter><LoginPage /></MemoryRouter></StrictMode>);
    await advance(0);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(1);
    const alert = screen.getByRole('alert');
    const message = alert.textContent;
    expect(screen.queryByRole('timer')).toBeNull();
    expect(alert.querySelector('.login-options-retry-status, .login-options-retry-track')).toBeNull();
    for (const attempt of [1, 2, 3]) {
      await advance(attempt === 1 ? 4999 : 4099);
      expect(api.fetchLoginOptions).toHaveBeenCalledTimes(attempt);
      expect(alert.querySelector('.animate-spin')).toBeNull();
      await advance(1);
      expect(api.fetchLoginOptions).toHaveBeenCalledTimes(attempt + 1);
      expect(alert.textContent).toBe(message);
      expect(alert.querySelector('.login-options-retry-button .animate-spin')).not.toBeNull();
      await advance(900);
    }
    expect(alert.textContent).toBe(message);
    expect(alert.querySelector('.animate-spin')).toBeNull();
    expect(alert.querySelector('.login-options-retry-status, .login-options-retry-track')).toBeNull();
    await advance(60_000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(4);
    expect(api.fetchPasskeyOptions).not.toHaveBeenCalled();
    expect(api.login).not.toHaveBeenCalled();
    expect(api.fetchLoginCaptcha).not.toHaveBeenCalled();
    expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();
    expect(api.beginPasskeyLogin).not.toHaveBeenCalled();
    expect(api.finishPasskeyLogin).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'common.retry' }));
    await advance(60_000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(5);
    expect(screen.queryByRole('timer')).toBeNull();
    api.fetchLoginOptions.mockResolvedValue(options);
    fireEvent.click(screen.getByRole('button', { name: 'common.retry' }));
    await advance(900);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(api.fetchPasskeyOptions).toHaveBeenCalledTimes(1);
  });

  it('stops on recovery and never submits form values on a background retry', async () => {
    vi.useFakeTimers();
    const next = deferred<LoginOptions>();
    api.fetchLoginOptions.mockRejectedValueOnce(new Error('network')).mockReturnValueOnce(next.promise);
    renderLogin();
    await advance(0);
    fillUsername();
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'not submitted' } });
    await advance(5000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(2);
    expect(screen.getByRole('alert').getAttribute('aria-busy')).toBe('true');
    await advance(12_000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(2);
    next.resolve({ ...options, captcha: { ...options.captcha, enabled: false } });
    await advance(0);
    expect(screen.queryByRole('alert')).toBeNull();
    expect((screen.getByRole('button', { name: 'login.submit' }) as HTMLButtonElement).disabled).toBe(false);
    await advance(60_000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(2);
    expect(api.login).not.toHaveBeenCalled();
    expect(api.fetchLoginCaptcha).not.toHaveBeenCalled();
    expect(api.beginPasskeyLogin).not.toHaveBeenCalled();
  });

  it('replaces a scheduled retry with one manual request and waits for its failure before scheduling again', async () => {
    vi.useFakeTimers();
    const pending = deferred<LoginOptions>();
    api.fetchLoginOptions.mockRejectedValueOnce(new Error('timeout')).mockReturnValueOnce(pending.promise);
    renderLogin();
    await advance(4200);
    const manual = screen.getByRole('button', { name: 'common.retry' });
    fireEvent.click(manual);
    fireEvent.click(manual);
    await advance(10_000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(2);
    pending.reject(new Error('timeout'));
    await advance(4999);
    expect(screen.queryByRole('timer')).toBeNull();
    expect(screen.getByRole('alert').querySelector('.animate-spin')).toBeNull();
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(2);
    await advance(1);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(3);
    await advance(899);
    expect(screen.getByRole('alert').getAttribute('aria-busy')).toBe('true');
    await advance(1);
    expect(screen.queryByRole('alert')).toBeNull();
    await advance(20_000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(3);
  });

  it.each([1500, 5200])('cleans up retry and feedback timers when leaving at %i ms', async (at) => {
    vi.useFakeTimers();
    api.fetchLoginOptions.mockRejectedValue(new Error('network'));
    const view = renderLogin();
    await advance(at);
    const attempts = api.fetchLoginOptions.mock.calls.length;
    view.unmount();
    await advance(30_000);
    expect(api.fetchLoginOptions).toHaveBeenCalledTimes(attempts);
  });

  it('renders a short localized gateway error instead of the full API message', async () => {
    api.fetchLoginOptions.mockRejectedValueOnce(new api.APIRequestError('控制台 API 网关无法连接后端服务（HTTP 502），请检查服务或代理配置。', 502));
    renderLogin();

    expect(await screen.findByText('login.optionsError.gateway.title')).toBeTruthy();
    const alert = document.querySelector('.login-options-error-gateway');
    expect(alert).not.toBeNull();
    expect(alert?.querySelector('.login-options-error-icon svg')).not.toBeNull();
    expect(alert?.querySelector('p')?.textContent).toBe('login.optionsError.gateway.detail');
    const zhCN = (await import('../../i18n/locales/zh-CN')).default;
    const enUS = (await import('../../i18n/locales/en-US')).default;
    expect(zhCN.login.optionsError.gateway.detail).toBe('控制台 API 网关无法连接后端服务（HTTP 502）');
    expect(enUS.login.optionsError.gateway.detail).toBe('The console API gateway could not reach the backend (HTTP 502)');
    expect(screen.getByRole('button', { name: 'common.retry' })).toBeTruthy();
  });

  it('keeps the error alert visible with loading motion while retrying', async () => {
    const retry = deferred<LoginOptions>();
    api.fetchLoginOptions
      .mockRejectedValueOnce(new api.APIRequestError('gateway', 502))
      .mockReturnValueOnce(retry.promise);
    renderLogin();

    const retryButton = await screen.findByRole('button', { name: 'common.retry' });
    expect(retryButton.getAttribute('type')).toBe('button');
    fireEvent.click(retryButton);

    await waitFor(() => {
      const alert = document.querySelector('.login-options-error');
      expect(alert).not.toBeNull();
      expect(alert?.className).toContain('login-options-error-loading');
      expect(alert?.getAttribute('aria-busy')).toBe('true');
      expect(screen.getByText('login.optionsError.gateway.title')).toBeTruthy();
      const retryingButton = screen.getByRole('button', { name: 'common.retry' }) as HTMLButtonElement;
      expect(retryingButton).toBe(retryButton);
      expect(retryingButton.getAttribute('aria-busy')).toBe('true');
      expect(retryingButton.disabled).toBe(true);
      expect(retryingButton.querySelector('.animate-spin')).not.toBeNull();
    });

    retry.resolve(options);
    await waitFor(() => expect(document.querySelector('.login-options-error')).toBeNull());
  });
});

describe('Login background motion preference', () => {
  it('renders the decorative globe without a playback control', async () => {
    renderLogin();
    await screen.findByRole('form', { name: 'login.heading' });
    const art = document.querySelector('.signin-identity');
    expect(art?.querySelector('.signin-drawing canvas')).not.toBeNull();
    expect(art?.querySelector('button')).toBeNull();
  });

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
    expect(screen.getByRole('dialog').textContent).toContain('login.capVerifyAriaLabel');
    expect(screen.queryByText('login.captchaWidgetHint')).toBeNull();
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

  it('drops a rate-limited Cap token and does not submit the old token after retry', async () => {
    api.fetchLoginCaptcha.mockResolvedValueOnce(capCaptcha('old')).mockResolvedValueOnce(capCaptcha('new'));
    api.verifyLoginCaptcha.mockRejectedValueOnce(new api.APIRequestError('CAPTCHA_RATE_LIMITED', 429, { retry_after_seconds: 2 }));
    renderLogin();
    fillUsername();
    fireEvent.click(await screen.findByRole('button', { name: 'login.captchaState.ready' }));
    await waitFor(() => expect(document.querySelector('cap-widget')).not.toBeNull());
    vi.useFakeTimers();
    await act(async () => { solveCapWidget(); });
    expect(document.querySelector('cap-widget')).toBeNull();
    const refresh = screen.getByRole('button', { name: 'login.captchaRefresh' });
    expect(refresh.hasAttribute('disabled')).toBe(true);
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    expect(refresh.hasAttribute('disabled')).toBe(false);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    await act(async () => { fireEvent.click(refresh); });
    expect(screen.getByTestId('cap-widget-container').getAttribute('data-challenge-id')).toBe('new');
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.login).not.toHaveBeenCalled();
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

describe('Login slider controls', () => {
  async function openSlider() {
    api.fetchLoginCaptcha.mockResolvedValue(captcha('keyboard-token'));
    renderLogin();
    fillUsername();
    const gate = await screen.findByRole('button', { name: /login\.captchaState\.ready/ });
    fireEvent.click(gate);
    return screen.findByRole('slider');
  }

  it('records real key adjustments and requires a fresh confirmation if the first one is too soon', async () => {
    const slider = await openSlider();
    const now = vi.spyOn(performance, 'now').mockReturnValue(100);
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'keyboard' });
    fireEvent.keyDown(slider, { key: 'PageUp' });
    now.mockReturnValue(130);
    fireEvent.keyDown(slider, { key: 'PageUp' });
    now.mockReturnValue(170);
    fireEvent.keyDown(slider, { key: 'ArrowLeft' });
    fireEvent.keyDown(slider, { key: 'Enter' });
    expect(screen.getByText('login.sliderAdjust')).toBeTruthy();
    now.mockReturnValue(320);
    expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();
    await act(async () => { fireEvent.keyDown(slider, { key: ' ' }); });
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
    const { x, drag_ms, track } = api.verifyLoginCaptcha.mock.calls[0][0].slider;
    expect([x, drag_ms]).toEqual([55, 220]);
    expect(JSON.parse(track)).toEqual([
      { type: 'down', x: 28, t: 0 },
      { type: 'move', x: 56, t: 30 },
      { type: 'move', x: 55, t: 70 },
      { type: 'up', x: 55, t: 220 },
    ]);
  });

  it('returns focus to the gate and issues only one replacement when reopening via submit', async () => {
    const slider = await openSlider();
    const gate = screen.getByRole('button', { name: /login\.captchaState\.ready/ });
    expect(gate.getAttribute('aria-expanded')).toBe('true');
    fireEvent.keyDown(slider, { key: 'Escape' });
    await waitFor(() => expect(document.activeElement).toBe(gate));
    expect(gate.getAttribute('aria-expanded')).toBe('false');
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'test' } });
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));
    expect(await screen.findByRole('slider')).toBeTruthy();
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2);
    expect(api.login).not.toHaveBeenCalled();
  });

  it('pauses all slider input during refresh and lets the user retry a failed load in place', async () => {
    const thumb = await openSlider();
    const track = thumb.closest<HTMLElement>('.auth-slider-track')!;
    track.setPointerCapture = vi.fn();
    const refresh = screen.getByRole('button', { name: 'login.captchaRefresh' });
    const replacement = deferred<LoginCAPTCHAResponse>();
    api.fetchLoginCaptcha.mockReturnValueOnce(replacement.promise);
    fireEvent.keyDown(thumb, { key: 'End' });
    fireEvent.click(refresh);
    expect(refresh.getAttribute('aria-busy')).toBe('true');
    expect(thumb.getAttribute('aria-disabled')).toBe('true');
    fireEvent.pointerDown(thumb, { pointerId: 1, clientX: 10 });
    fireEvent.keyDown(thumb, { key: 'End' });
    fireEvent.keyDown(thumb, { key: 'Enter' });
    expect(track.setPointerCapture).not.toHaveBeenCalled();
    expect(thumb.getAttribute('aria-valuenow')).toBe('0');
    expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();

    await act(async () => replacement.reject(new Error('offline')));
    expect(screen.getByRole('dialog').textContent).toContain('login.captchaUnavailable');
    expect(screen.queryByRole('slider')).toBeNull();
    const retry = screen.getByRole('button', { name: 'login.captchaRefresh' });
    expect(document.activeElement).toBe(retry);
    const retried = deferred<LoginCAPTCHAResponse>();
    api.fetchLoginCaptcha.mockReturnValueOnce(retried.promise);
    fireEvent.click(retry);
    expect(screen.queryByRole('slider')).toBeNull();
    expect(screen.getByRole('button', { name: 'login.captchaModalClose' })).toBeTruthy();
    await act(async () => retried.resolve(captcha('recovered')));
    const next = await screen.findByRole('slider');
    expect(next.getAttribute('aria-disabled')).toBe('false');
    expect(document.activeElement).toBe(next);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('keeps actual samples across a long pointer drag within the track size limit', async () => {
    const thumb = await openSlider();
    const track = thumb.closest<HTMLElement>('.auth-slider-track')!;
    track.setPointerCapture = vi.fn();
    track.hasPointerCapture = vi.fn().mockReturnValue(true);
    track.releasePointerCapture = vi.fn();
    vi.spyOn(track, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 20, 320, 40));
    vi.spyOn(thumb, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 20, 42, 36));
    const now = vi.spyOn(performance, 'now').mockReturnValue(50);
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'pointer' });
    fireEvent.pointerDown(thumb, { pointerId: 1, clientX: 20, clientY: 40 });
    for (let x = 1; x <= 205; x++) {
      now.mockReturnValue(50 + x * 4);
      fireEvent.pointerMove(track, { pointerId: 1, clientX: 20 + x, clientY: x === 40 ? 5200 : 40 + x % 7 });
    }
    now.mockReturnValue(900);
    await act(async () => { fireEvent.pointerUp(track, { pointerId: 1, clientX: 226, clientY: 41 }); });
    expect(track.releasePointerCapture).toHaveBeenCalledWith(1);
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
    const movement = api.verifyLoginCaptcha.mock.calls[0][0].slider;
    expect(new TextEncoder().encode(movement.track).length).toBeLessThanOrEqual(4096);
    const samples = JSON.parse(movement.track);
    expect(samples.length).toBeLessThanOrEqual(64);
    expect(samples[0]).toEqual({ type: 'down', x: 0, y: 20, t: 0 });
    expect(samples.at(-1)).toEqual({ type: 'up', x: 206, y: 21, t: 850 });
    expect(movement.drag_ms).toBe(850);
    const moves = samples.slice(1, -1);
    expect(moves[0].x).toBeLessThan(10);
    expect(moves.at(-1).x).toBeGreaterThan(195);
    for (const { x, y, t } of moves) {
      expect([y, t]).toEqual([20 + x % 7, x * 4]);
    }
  });

  it('uses the rendered track dimensions once per drag and cancels without submitting', async () => {
    const thumb = await openSlider();
    const track = thumb.closest<HTMLElement>('.auth-slider-track')!;
    track.setPointerCapture = vi.fn();
    const trackRect = vi.spyOn(track, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 20, 181, 40));
    const thumbRect = vi.spyOn(thumb, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 20, 42, 36));
    fireEvent.pointerDown(thumb, { pointerId: 1, clientX: 20, clientY: 40 });
    fireEvent.pointerMove(track, { pointerId: 1, clientX: 50, clientY: 40 });
    fireEvent.pointerMove(track, { pointerId: 1, clientX: 70, clientY: 40 });
    expect(thumb.getAttribute('aria-valuenow')).toBe('100');
    expect(trackRect).toHaveBeenCalledTimes(1);
    expect(thumbRect).toHaveBeenCalledTimes(1);
    fireEvent.pointerCancel(track, { pointerId: 1 });
    expect(thumb.getAttribute('aria-valuenow')).toBe('0');
    expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();
  });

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

describe('Login CAPTCHA cooldown and receipt lifetime', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    api.fetchLoginCaptcha.mockImplementation(async () => captcha('challenge-' + api.fetchLoginCaptcha.mock.calls.length));
  });

  async function advance(ms: number) {
    await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  }

  async function prepare() {
    const view = renderLogin();
    await advance(0);
    fillUsername();
    fireEvent.change(screen.getByLabelText('login.password'), { target: { value: 'test' } });
    await advance(301);
    return view;
  }

  async function confirm() {
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaState.ready' }));
    confirmWithKeyboard(screen.getByRole('slider'));
    await advance(0);
  }

  it('keeps a verified receipt and its deadline if Escape closes the success animation', async () => {
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'verified', expires_in_ms: 1800 });
    await prepare();
    await confirm();
    expect(screen.getByRole('status').textContent).toBe('login.captchaState.verified');
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    await advance(1);
    expect(screen.queryByRole('dialog')).toBeNull();
    await advance(1798);
    expect(screen.getByRole('button', { name: 'login.captchaState.verified' }).hasAttribute('disabled')).toBe(true);
    await advance(1);
    expect(screen.getByRole('button', { name: 'login.captchaState.expired' })).toBeTruthy();
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.login).not.toHaveBeenCalled();
  });

  it('keeps the original receipt deadline across a translated render and a mobile breakpoint', async () => {
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'verified', expires_in_ms: 2500 });
    const view = await prepare();
    await confirm();
    await advance(1200);
    translateCurrent = (key) => 'changed:' + key;
    view.rerender(<MemoryRouter><LoginPage /></MemoryRouter>);
    await advance(400);
    expect(screen.getByRole('button', { name: 'changed:login.captchaState.verified' })).toBeTruthy();
    act(() => { mobileMediaListener?.(); });
    await advance(899);
    expect(screen.getByRole('button', { name: 'changed:login.captchaState.verified' })).toBeTruthy();
    await advance(1);
    expect(screen.getByRole('button', { name: 'changed:login.captchaState.expired' })).toBeTruthy();
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
  });

  it('describes keyboard controls visibly and announces an in-progress check', async () => {
    api.verifyLoginCaptcha.mockReturnValueOnce(deferred<never>().promise);
    await prepare();
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaState.ready' }));
    const slider = screen.getByRole('slider');
    const hint = screen.getByText('login.sliderKeyboardHint');
    expect(hint.id).toBeTruthy();
    expect(slider.getAttribute('aria-describedby')).toBe(hint.id);
    expect(hint.closest('[hidden], [aria-hidden="true"], .sr-only')).toBeNull();
    confirmWithKeyboard(slider);
    await advance(0);
    const description = screen.getByRole('dialog').querySelector('[aria-live="polite"]');
    expect(description?.textContent).toBe('login.captchaState.checking');
    expect(slider.getAttribute('aria-disabled')).toBe('true');
  });

  it('requires fresh configuration instead of looping or submitting if CAPTCHA was disabled after load', async () => {
    api.fetchLoginCaptcha.mockResolvedValue({ enabled: false });
    await prepare();
    expect(screen.getByRole('alert').textContent).toBe('login.captchaOptionsChanged');
    expect(screen.queryByRole('button', { name: /login.captchaState/ })).toBeNull();
    expect(screen.getByRole('button', { name: 'login.submit' }).hasAttribute('disabled')).toBe(true);
    fireEvent.submit(screen.getByRole('form'));
    fireEvent.change(screen.getByLabelText('login.username'), { target: { value: 'Other' } });
    act(() => { mobileMediaListener?.(); });
    await advance(3000);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();
    expect(api.login).not.toHaveBeenCalled();
  });

  it.each([true, false])('uses the issued slider challenge (combined: %s), not a cached configuration flag', async (combined) => {
    const digestResult = deferred<ArrayBuffer>();
    const digest = vi.fn().mockReturnValue(digestResult.promise);
    vi.stubGlobal('crypto', { subtle: { digest } });
    api.fetchLoginOptions.mockResolvedValue({
      ...options, captcha: { ...options.captcha, slider: { ...options.captcha.slider, pow_enabled: !combined } },
    });
    const challenge = { algorithm: 'SHA-256', challenge: '00'.repeat(32), salt: 'fixture', signature: 'fixture-signature', max_number: 1 };
    api.fetchLoginCaptcha.mockResolvedValue({ ...captcha('issued-slider'), challenge: combined ? challenge : undefined });
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'issued-receipt' });
    api.login.mockReturnValueOnce(deferred<never>().promise);
    await prepare();
    if (combined) {
      const gate = screen.getByRole('button', { name: 'login.captchaState.solving' });
      expect(gate.hasAttribute('disabled')).toBe(true);
      expect(api.verifyLoginCaptcha).not.toHaveBeenCalled();
      await act(async () => { digestResult.resolve(new ArrayBuffer(32)); });
    }
    expect(digest).toHaveBeenCalledTimes(combined ? 1 : 0);
    await confirm();
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
    await advance(1100);
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));
    await advance(0);
    expect(api.login).toHaveBeenCalledTimes(1);
    const verification = api.verifyLoginCaptcha.mock.calls[0][0];
    const submitted = api.login.mock.calls[0][3];
    expect(verification.slider.token).toBe('issued-slider');
    expect(submitted.receipt).toBe('issued-receipt');
    expect(submitted.slider).toBeUndefined();
    for (const payload of [verification, submitted]) {
      expect(payload.mode).toBe('slider');
      expect(payload.challenge).toBe(combined ? challenge.challenge : undefined);
      expect(payload.signature).toBe(combined ? challenge.signature : undefined);
    }
  });

  it('honors a 429 across account changes and remounts without reissuing or blocking passkeys', async () => {
    vi.spyOn(webauthn, 'isPasskeySupported').mockReturnValue(true);
    api.fetchPasskeyOptions.mockResolvedValue({ enabled: true });
    api.fetchLoginCaptcha.mockRejectedValueOnce(new api.APIRequestError('CAPTCHA_RATE_LIMITED', 429, { retry_after_seconds: 4 }));
    const view = await prepare();
    expect(screen.getByRole('button', { name: 'login.captchaState.cooldown' }).hasAttribute('disabled')).toBe(true);
    expect(screen.getByRole('button', { name: 'login.submit' }).hasAttribute('disabled')).toBe(true);
    expect(screen.getByRole('button', { name: 'login.passkey' }).hasAttribute('disabled')).toBe(false);
    fireEvent.submit(screen.getByRole('form'));
    fireEvent.change(screen.getByLabelText('login.username'), { target: { value: 'Other' } });
    await advance(500);
    view.unmount();
    await prepare();
    await advance(3000);
    expect(screen.getByRole('button', { name: 'login.captchaState.cooldown' }).hasAttribute('disabled')).toBe(true);
    await advance(200);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.login).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaState.retry' }));
    await advance(0);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2);
    expect(screen.getByRole('slider')).toBeTruthy();
  });

  it('removes a capacity-limited challenge, keeps Escape usable and waits for explicit retry on mobile', async () => {
    api.verifyLoginCaptcha.mockRejectedValueOnce(new api.APIRequestError('CAPTCHA_CAPACITY_REACHED', 503, { retry_after_seconds: 3 }));
    await prepare();
    await confirm();
    const refresh = screen.getByRole('button', { name: 'login.captchaRefresh' });
    expect(refresh.hasAttribute('disabled')).toBe(true);
    expect(screen.queryByRole('slider')).toBeNull();
    expect(screen.queryByText('login.sliderInvalid')).toBeNull();
    fireEvent.click(refresh);
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    await advance(1);
    expect(screen.queryByRole('dialog')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaState.cooldown' }));
    act(() => { mobileMediaListener?.(); });
    await advance(3000);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
    const replacement = deferred<LoginCAPTCHAResponse>();
    api.fetchLoginCaptcha.mockReturnValueOnce(replacement.promise);
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaState.retry' }));
    expect(api.fetchLoginCaptcha).toHaveBeenLastCalledWith('pow', expect.any(AbortSignal));
    expect(screen.queryByRole('dialog')).toBeNull();
    await act(async () => { replacement.resolve(captcha('mobile-slider')); });
    expect(screen.getByRole('slider')).toBeTruthy();
    expect(api.login).not.toHaveBeenCalled();
  });

  it('adopts a longer pause in another tab and cancels an already scheduled automatic replacement', async () => {
    api.verifyLoginCaptcha.mockRejectedValue(new api.APIRequestError('INVALID_CAPTCHA', 401));
    await prepare();
    await confirm();
    const key = 'cheesewaf-login-captcha-retry-at';
    for (const delay of [2000, 3500]) {
      localStorage.setItem(key, String(Date.now() + delay));
      act(() => { window.dispatchEvent(new StorageEvent('storage', { key })); });
    }
    await advance(3499);
    expect(screen.getByRole('button', { name: 'login.captchaRefresh' }).hasAttribute('disabled')).toBe(true);
    await advance(1);
    expect(screen.getByRole('button', { name: 'login.captchaRefresh' }).hasAttribute('disabled')).toBe(false);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
  });

  it('does not treat a provider outage as a wrong answer or retry it automatically', async () => {
    api.verifyLoginCaptcha.mockRejectedValueOnce(new api.APIRequestError('CAPTCHA_UNAVAILABLE', 503));
    await prepare();
    await confirm();
    await advance(5000);
    expect(screen.getByRole('alert').textContent).toBe('login.captchaUnavailable');
    expect(screen.getByRole('dialog').textContent).toContain('login.captchaUnavailable');
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaRefresh' }));
    await advance(0);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2);
  });

  it('limits automatic replacements to 1, 2, 4, 4 seconds and resets only on explicit restart', async () => {
    api.verifyLoginCaptcha.mockRejectedValue(new api.APIRequestError('INVALID_CAPTCHA', 401));
    await prepare();
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaState.ready' }));
    let requests = 1;
    for (const delay of [1000, 2000, 4000, 4000]) {
      confirmWithKeyboard(screen.getByRole('slider'));
      await advance(delay - 1);
      expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(requests);
      await advance(1);
      expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(++requests);
    }
    confirmWithKeyboard(screen.getByRole('slider'));
    await advance(10000);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(5);
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(5);
    expect(screen.queryByRole('slider')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'login.captchaRefresh' }));
    await advance(0);
    confirmWithKeyboard(screen.getByRole('slider'));
    await advance(1000);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(7);
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(6);
    expect(api.login).not.toHaveBeenCalled();
  });

  it('expires a receipt once without clearing the user, password or authenticator code', async () => {
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'short-lived', expires_in_ms: 2500 });
    api.login.mockRejectedValueOnce(new api.APIRequestError('TWO_FA_REQUIRED'));
    await prepare();
    await confirm();
    await advance(1100);
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));
    await advance(0);
    fireEvent.change(screen.getByLabelText('login.totp'), { target: { value: '012345' } });
    await confirm();
    await advance(2499);
    expect(screen.getByRole('button', { name: 'login.captchaState.verified' }).hasAttribute('disabled')).toBe(true);
    await advance(1);
    const expired = screen.getByRole('button', { name: 'login.captchaState.expired' });
    expect(screen.getByDisplayValue('Cheese')).toBeTruthy();
    expect(screen.getByDisplayValue('test')).toBeTruthy();
    expect(screen.getByDisplayValue('012345')).toBeTruthy();
    expect(api.login).toHaveBeenCalledTimes(1);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(2);
    fireEvent.click(expired);
    await advance(0);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(3);
    expect(screen.getByRole('slider')).toBeTruthy();
    expect(api.verifyLoginCaptcha).toHaveBeenCalledTimes(2);
  });

  it('does not interrupt an intentional in-flight password submit when the receipt would expire', async () => {
    api.verifyLoginCaptcha.mockResolvedValue({ valid: true, receipt: 'pending', expires_in_ms: 1600 });
    api.login.mockReturnValueOnce(deferred<never>().promise);
    await prepare();
    await confirm();
    await advance(1100);
    fireEvent.click(screen.getByRole('button', { name: 'login.submit' }));
    await advance(5000);
    expect(screen.getByRole('button', { name: 'login.submit' }).getAttribute('aria-busy')).toBe('true');
    expect(screen.queryByText('login.captchaState.expired')).toBeNull();
    expect(api.login).toHaveBeenCalledTimes(1);
    expect(api.fetchLoginCaptcha).toHaveBeenCalledTimes(1);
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
    confirmWithKeyboard(slider);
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
    api.verifyLoginCaptcha.mockRejectedValueOnce(new api.APIRequestError('INVALID_CAPTCHA', 401));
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
    confirmWithKeyboard(slider);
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
    confirmWithKeyboard(slider);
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
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(document.activeElement).toBe(screen.getByLabelText('login.totp'));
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
    expect(screen.getByRole('button', { name: 'login.signedIn' }).getAttribute('data-success')).toBe('true');
    expect(screen.getByText('login.success').getAttribute('role')).toBe('status');
    // Session JWT is HttpOnly; localStorage must not hold session tokens.
    expect(localStorage.getItem('cheesewaf-token')).toBeNull();
  });
});
