import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  setupAdmin: vi.fn(),
  unwrapAPIResponse: vi.fn(),
}));

const toastMocks = vi.hoisted(() => ({
  error: vi.fn(),
  success: vi.fn(),
  warning: vi.fn(),
  dismiss: vi.fn(),
}));

const navigateMock = vi.fn();

vi.mock('sonner', () => ({
  toast: toastMocks,
}));

vi.mock('react-i18next', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-i18next')>();
  return {
    ...actual,
    // Keys pass through verbatim so assertions do not depend on translations.
    useTranslation: () => ({ t: (key: string, opts?: { defaultValue?: string }) => opts?.defaultValue ?? key }),
  };
});

vi.mock('react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router')>();
  return { ...actual, useNavigate: () => navigateMock };
});

vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  return {
    ...actual,
    setupAdmin: apiMocks.setupAdmin,
    unwrapAPIResponse: apiMocks.unwrapAPIResponse,
    apiClient: {
      post: vi.fn(() => Promise.resolve({})),
      patch: vi.fn(() => Promise.resolve({})),
    },
  };
});

import SetupPage from './SetupPage';
import { useAppStore } from '../../stores';
import { APIRequestError, apiClient, resetSetupTokenForTest } from '../../api/client';

const NAV_LANGUAGE = 'en-US';

function setBrowserLanguage(value: string) {
  Object.defineProperty(navigator, 'language', { value, configurable: true });
}

function probePayload(overrides: Record<string, unknown> = {}) {
  return {
    probe: {
      profile: 'low',
      cpu_logical: 2,
      memory_total_mb: 2048,
      memory_avail_mb: 1024,
      disk_write_mbps: 100,
      disk_ok: true,
      duration_ms: 12,
      incomplete: false,
      notes: [],
      suggested_config: { web_attack_level: 'smart' },
      ...overrides,
    },
  };
}

function clickNext() {
  const button = screen.queryByRole('button', { name: 'common.next' })
    ?? screen.getByRole('button', { name: 'setup.chooseProfile' });
  fireEvent.click(button);
}

function clickConnectionTest() {
  fireEvent.click(screen.getByRole('button', { name: 'setup.integrationsTestConnection' }));
}

// Settle independently of the transport so even a response racing cancellation is exercised.
function deferResponse(response: object = {}) {
  let succeed!: () => void;
  let fail!: (error: Error) => void;
  apiMocks.unwrapAPIResponse.mockReturnValueOnce(new Promise((resolve, reject) => {
    succeed = () => resolve(response);
    fail = reject;
  }));
  return { succeed, fail };
}

function startPendingTest() {
  const { succeed, fail } = deferResponse({ connected: true });
  clickConnectionTest();
  const signal = vi.mocked(apiClient.post).mock.lastCall?.[2]?.signal;
  return { signal, succeed, fail };
}

function passwordInputs() {
  return screen.getAllByPlaceholderText('********') as HTMLInputElement[];
}

beforeEach(() => {
  vi.clearAllMocks();
  apiMocks.setupAdmin.mockReset();
  vi.useFakeTimers({ shouldAdvanceTime: true });
  localStorage.clear();
  window.history.replaceState({}, '', '/setup#setup_token=test-setup-token');
  setBrowserLanguage(NAV_LANGUAGE);
  // Start from the non-browser value and with no persisted choice, so a mount
  // has to fall back to `navigator.language` on its own.
  useAppStore.setState({ language: 'en-US', theme: 'system' });
  useAppStore.persist.clearStorage();
  apiMocks.unwrapAPIResponse.mockReset().mockResolvedValue(probePayload());
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  setBrowserLanguage(NAV_LANGUAGE);
  resetSetupTokenForTest();
  window.history.replaceState({}, '', '/');
});

/** Step 0 (language) → step 1 (environment). */
async function advanceToEnvironmentStep() {
  render(<SetupPage />);
  await waitFor(() => expect(screen.getByRole('radio', { name: /setup.languageZh/ })).toBeTruthy());
  clickNext();
  await waitFor(() => expect(screen.getByText('setup.probeChecklistTitle')).toBeTruthy());
}

it('places appearance selection with language and persists the selected theme', async () => {
  const scrollIntoView = Element.prototype.scrollIntoView;
  Element.prototype.scrollIntoView = vi.fn();
  render(<SetupPage />);
  try {
    const appearance = await screen.findByRole('combobox', { name: 'setup.appearanceTitle' });
    expect(appearance.querySelector('.setup-theme-select-value')).toBeTruthy();
    fireEvent.click(appearance);
    expect(document.querySelector('.setup-theme-select-content')).toBeTruthy();
    const darkOption = await screen.findByRole('option', { name: 'themes.dark' });
    fireEvent.click(darkOption);

    await waitFor(() => expect(useAppStore.getState().theme).toBe('dark'));
    expect(useAppStore.getState().language).toBe('en-US');
  } finally {
    Element.prototype.scrollIntoView = scrollIntoView;
  }
});

/** … → step 2 (profile). */
async function advanceToProfileStep() {
  await advanceToEnvironmentStep();
  clickNext();
  await waitFor(() => expect(screen.getByText('setup.profileSmartDesc')).toBeTruthy());
}

/** … → step 3 (account). */
async function advanceToAccountStep() {
  await advanceToProfileStep();
  clickNext();
  await waitFor(() => expect(screen.getByPlaceholderText('setup.usernamePlaceholder')).toBeTruthy());
}

function fillAccount(password: string) {
  fireEvent.change(screen.getByPlaceholderText('setup.usernamePlaceholder'), { target: { value: 'root-admin' } });
  const [passwordInput, confirmInput] = passwordInputs();
  fireEvent.change(passwordInput, { target: { value: password } });
  fireEvent.change(confirmInput, { target: { value: password } });
}

/** … → step 4 (integrations). */
async function advanceToIntegrationsStep(password = 'S3cure-Pass!') {
  await advanceToAccountStep();
  fillAccount(password);
  clickNext();
  await waitFor(() => expect(screen.getByRole('button', { name: 'setup.integrationsSkip' })).toBeTruthy());
}

/**
 * … → step 5 (review). The integrations step sits between account and review
 * and is owned by another workstream, so skip past it here.
 */
async function advanceToReviewStep(password = 'S3cure-Pass!') {
  await advanceToIntegrationsStep(password);
  fireEvent.click(screen.getByRole('button', { name: 'setup.integrationsSkip' }));
  await waitFor(() => expect(screen.getByText('setup.summaryTitle')).toBeTruthy());
}

async function completeSetup() {
  fireEvent.click(screen.getByRole('checkbox'));
  fireEvent.click(screen.getByRole('button', { name: 'setup.complete' }));
  await waitFor(() => expect(apiMocks.setupAdmin).toHaveBeenCalled());
}

describe('setup draft navigation', () => {
  it('only advances for the latest profile, even when that draft fails', async () => {
    await advanceToProfileStep();
    const first = deferResponse();
    clickNext();
    fireEvent.click(screen.getByTestId('setup-profile-custom'));
    const second = deferResponse();
    clickNext();
    await act(async () => first.succeed());
    expect(screen.getByRole('button', { name: 'setup.chooseProfile' }).hasAttribute('disabled')).toBe(true);
    expect(vi.mocked(apiClient.patch).mock.lastCall?.[1]).toEqual({ profile: 'custom' });

    await act(async () => second.fail(new Error('draft unavailable')));
    expect(screen.getByPlaceholderText('setup.usernamePlaceholder')).toBeTruthy();
    expect(toastMocks.error).not.toHaveBeenCalled();
  });

  it('ignores repeated form submission and revalidates edits to password confirmation', async () => {
    await advanceToAccountStep();
    fillAccount('S3cure-Pass!');
    const draft = deferResponse();
    const [password, confirm] = passwordInputs();
    vi.mocked(apiClient.patch).mockClear();
    clickNext();
    fireEvent.submit(password.form!);
    expect(apiClient.patch).toHaveBeenCalledTimes(1);
    expect(vi.mocked(apiClient.patch).mock.lastCall?.[1]).toEqual({ username: 'root-admin' });

    fireEvent.change(confirm, { target: { value: 'different' } });
    await act(async () => draft.succeed());
    clickNext();
    expect(screen.getByRole('alert').textContent).toBe('setup.passwordMismatch');
    expect(apiClient.patch).toHaveBeenCalledTimes(1);
  });

  it('stays on integrations if a field changes while saving', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-victoria-toggle'));
    const endpoint = screen.getByLabelText('setup.integrationsVictoriaEndpoint');
    fireEvent.change(endpoint, { target: { value: 'https://logs.test' } });
    const draft = deferResponse();
    clickNext();
    fireEvent.change(endpoint, { target: { value: '' } });
    await act(async () => draft.succeed());
    expect(screen.getByLabelText('setup.integrationsVictoriaEndpoint')).toBe(endpoint);
    clickNext();
    expect(screen.getByRole('alert').textContent).toBe('setup.integrationsEndpointRequired');
    expect(screen.queryByText('setup.summaryTitle')).toBeNull();
  });

  it('does not undo Back when the previous save rejects', async () => {
    await advanceToIntegrationsStep();
    const draft = deferResponse();
    clickNext();
    fireEvent.click(screen.getByRole('button', { name: 'common.back' }));
    await act(async () => draft.fail(new Error('late rejection')));
    expect(screen.getByPlaceholderText('setup.usernamePlaceholder')).toBeTruthy();
    expect(toastMocks.error).not.toHaveBeenCalled();
  });

  it('keeps skipped cards closed and ignores a late save after returning to the same step', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-victoria-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsVictoriaEndpoint'), { target: { value: 'http://logs.test' } });
    const draft = deferResponse();
    clickNext();
    fireEvent.click(screen.getByRole('button', { name: 'setup.integrationsSkip' }));
    expect(screen.getByText('setup.integrationsSummaryNone')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'common.back' }));
    await act(async () => draft.succeed());
    const card = within(screen.getByTestId('setup-integration-victoria'));
    const expand = card.getByRole('button', { name: /setup.integrationsExpand/ });
    expect(expand.getAttribute('aria-expanded')).toBe('false');
    const controls = card.getAllByRole('button', { expanded: false });
    expect(controls).toHaveLength(2);
    for (const control of controls) expect(control.hasAttribute('aria-controls')).toBe(false);
    fireEvent.click(expand);
    const input = card.getByDisplayValue('http://logs.test');
    for (const control of controls) {
      expect(control.getAttribute('aria-expanded')).toBe('true');
      const panel = document.getElementById(control.getAttribute('aria-controls') ?? '');
      expect(panel?.contains(input)).toBe(true);
    }
  });

  it('keeps skipped integration values out of the final draft', async () => {
    apiMocks.setupAdmin.mockResolvedValueOnce({ setup_complete: true });
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-postgres-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresTable'), { target: { value: 'custom_logs' } });
    fireEvent.click(screen.getByTestId('setup-integration-prometheus-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsPrometheusPath'), { target: { value: '/custom' } });
    fireEvent.click(screen.getByLabelText('setup.integrationsPrometheusPublic'));
    fireEvent.click(screen.getByTestId('setup-integration-victoria-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsVictoriaEndpoint'), { target: { value: 'http://logs.test' } });
    fireEvent.click(screen.getByRole('button', { name: 'setup.integrationsSkip' }));
    await completeSetup();

    expect(vi.mocked(apiClient.patch).mock.lastCall?.[1]).toEqual({
      profile: 'low', username: 'root-admin', confirmed: true,
      integrations: {
        postgresEnabled: false, postgresDsn: '', postgresTable: 'cheesewaf_logs',
        prometheusEnabled: false, prometheusPath: '/metrics', prometheusPublic: false,
        victoriaEnabled: false, victoriaEndpoint: '',
      },
    });
  });

  it('conceals passwords again without clearing them on a return visit', async () => {
    await advanceToAccountStep();
    const password = 'S3cure-Pass!';
    fillAccount(password);
    for (const button of screen.getAllByRole('button', { name: 'setup.showPassword' })) fireEvent.click(button);
    clickNext();
    const toggle = await screen.findByTestId('setup-integration-postgres-toggle');
    fireEvent.click(toggle);
    const pgPassword = () => screen.getByLabelText<HTMLInputElement>('setup.integrationsPostgresPassword');
    fireEvent.change(pgPassword(), { target: { value: 'sample value' } });
    fireEvent.click(screen.getByRole('button', { name: 'setup.showPassword' }));
    expect(pgPassword().type).toBe('text');
    fireEvent.click(toggle);
    fireEvent.click(toggle);
    expect(pgPassword().type).toBe('password');
    fireEvent.click(screen.getByRole('button', { name: 'setup.showPassword' }));

    fireEvent.click(screen.getByRole('button', { name: 'common.back' }));
    for (const input of passwordInputs()) {
      expect(input.type).toBe('password');
      expect(input.value).toBe(password);
    }
    clickNext();
    await screen.findByTestId('setup-integration-postgres-toggle');
    expect(pgPassword().type).toBe('password');
    expect(pgPassword().value).toBe('sample value');
    expect(JSON.stringify(vi.mocked(apiClient.patch).mock.calls)).not.toContain(password);
  });

  it('requires a new confirmation after leaving review', async () => {
    await advanceToReviewStep();
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'common.back' }));
    fireEvent.click(screen.getByRole('button', { name: 'setup.integrationsSkip' }));
    expect(screen.getByRole('checkbox').getAttribute('aria-checked')).toBe('false');
    expect(screen.getByRole('button', { name: 'setup.complete' }).hasAttribute('disabled')).toBe(true);
  });

  it('locks review until setup finishes and allows a retry after failure', async () => {
    await advanceToReviewStep();
    const draft = deferResponse();
    let failSetup!: (error: Error) => void;
    apiMocks.setupAdmin.mockReturnValueOnce(new Promise((_, reject) => { failSetup = reject; }));
    const confirm = screen.getByRole('checkbox');
    const back = screen.getByRole('button', { name: 'common.back' });
    const complete = screen.getByRole('button', { name: 'setup.complete' });
    fireEvent.click(confirm);
    fireEvent.click(complete);
    expect(back.hasAttribute('disabled')).toBe(true);
    expect(confirm.hasAttribute('disabled')).toBe(true);
    await act(async () => draft.fail(new Error('optional draft failed')));
    fireEvent.click(complete);
    expect(apiMocks.setupAdmin).toHaveBeenCalledTimes(1);
    expect(back.hasAttribute('disabled')).toBe(true);
    expect(confirm.hasAttribute('disabled')).toBe(true);

    await act(async () => failSetup(new Error('setup interrupted')));
    expect(screen.getByRole('alert').textContent).toBe('setup interrupted');
    expect(back.hasAttribute('disabled')).toBe(false);
    expect(confirm.hasAttribute('disabled')).toBe(false);
    apiMocks.setupAdmin.mockResolvedValueOnce({ setup_complete: true });
    fireEvent.click(complete);
    expect(await screen.findByText('setup.success')).toBeTruthy();
    expect(apiMocks.setupAdmin).toHaveBeenCalledTimes(2);
  });

  it('does not show a late setup error after leaving the wizard', async () => {
    let failSetup!: (error: Error) => void;
    apiMocks.setupAdmin.mockReturnValueOnce(new Promise((_, reject) => { failSetup = reject; }));
    await advanceToReviewStep();
    await completeSetup();
    cleanup();
    await act(async () => failSetup(new Error('late setup failure')));
    expect(toastMocks.error).not.toHaveBeenCalled();
  });

  it('does not start setup after unmounting during the last draft', async () => {
    await advanceToReviewStep();
    const draft = deferResponse();
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'setup.complete' }));
    const signal = vi.mocked(apiClient.patch).mock.lastCall?.[2]?.signal;
    cleanup();
    await act(async () => draft.succeed());
    expect(apiMocks.setupAdmin).not.toHaveBeenCalled();
    expect(signal?.aborted).toBe(true);
  });
});

describe('SetupPage', () => {
  it('uses a setup-specific unframed brand mark', async () => {
    render(<SetupPage />);
    const logo = await screen.findByAltText('CheeseWAF logo');

    expect(logo.classList.contains('setup-brand-logo')).toBe(true);
    expect(logo.parentElement?.classList.contains('setup-brand-mark')).toBe(true);
  });

  it('requires a manual token on a bare setup URL and unlocks the wizard after acceptance', async () => {
    window.history.replaceState({}, '', '/setup');
    render(<SetupPage />);

    expect(screen.queryByText('setup.tokenCheckingTitle')).toBeNull();
    await waitFor(() => expect(screen.getByLabelText('setup.tokenLabel')).toBeTruthy());
    expect(apiMocks.unwrapAPIResponse).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText('setup.tokenLabel'), { target: { value: 'manual-setup-token' } });
    fireEvent.click(screen.getByRole('button', { name: 'setup.tokenContinue' }));

    await waitFor(() => expect(apiMocks.unwrapAPIResponse).toHaveBeenCalled());
    expect(screen.queryByLabelText('setup.tokenLabel')).toBeNull();
    clickNext();
    await waitFor(() => expect(screen.getByText('setup.probeChecklistTitle')).toBeTruthy());
  });

  it('keeps the access-check surface visible until the probe succeeds', async () => {
    let resolveProbe: (value: ReturnType<typeof probePayload>) => void = () => undefined;
    apiMocks.unwrapAPIResponse.mockReturnValueOnce(new Promise((resolve) => {
      resolveProbe = resolve;
    }));

    render(<SetupPage />);

    expect(await screen.findByText('setup.tokenCheckingTitle')).toBeTruthy();
    expect(screen.queryByLabelText('setup.tokenLabel')).toBeNull();
    expect(screen.queryByRole('radio', { name: /setup.languageZh/ })).toBeNull();
    expect(apiMocks.unwrapAPIResponse).toHaveBeenCalledTimes(1);

    resolveProbe(probePayload());
    await waitFor(() => expect(screen.getByRole('radio', { name: /setup.languageZh/ })).toBeTruthy());
  });

  it('returns to the token gate without exposing the wizard when the probe rejects access', async () => {
    apiMocks.unwrapAPIResponse.mockRejectedValueOnce(new APIRequestError('setup token is invalid', 'SETUP_TOKEN_REQUIRED', 401));

    render(<SetupPage />);

    await waitFor(() => expect(screen.getByLabelText('setup.tokenLabel')).toBeTruthy());
    expect(screen.queryByRole('radio', { name: /setup.languageZh/ })).toBeNull();
    const tokenInput = screen.getByLabelText('setup.tokenLabel');
    const tokenError = screen.getByRole('alert');
    expect(tokenError.textContent).toContain('setup.tokenInvalid');
    expect(tokenInput.getAttribute('aria-describedby')).toBe(tokenError.id);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    expect(screen.getByRole('alert').textContent).toContain('setup.tokenInvalid');
    expect(toastMocks.error).not.toHaveBeenCalled();
  });

  it('keeps the rejection notice visible while the operator corrects the token', async () => {
    apiMocks.unwrapAPIResponse.mockRejectedValueOnce(new APIRequestError('setup token is invalid', 'SETUP_TOKEN_REQUIRED', 401));

    window.history.replaceState({}, '', '/setup#setup_token=invalid-setup-token');
    render(<SetupPage />);

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('setup.tokenInvalid');

    const tokenInput = screen.getByLabelText('setup.tokenLabel');
    fireEvent.change(tokenInput, { target: { value: 'corrected-token' } });

    expect(screen.getByRole('alert')).toBe(alert);
    expect(screen.getByRole('alert').textContent).toContain('setup.tokenInvalid');
  });

  it('submits admin bootstrap with form values after confirmation', async () => {
    apiMocks.setupAdmin.mockResolvedValue({ setup_complete: true });
    await advanceToReviewStep();
    await completeSetup();

    expect(apiMocks.setupAdmin).toHaveBeenCalledWith(
      'root-admin',
      'S3cure-Pass!',
      '',
      '',
      'low',
    );
    fireEvent.click(screen.getByRole('button', { name: 'setup.goToLogin' }));
    expect(navigateMock).toHaveBeenCalledWith('/login', { replace: true });
  });

  it.each([
    ['/AdminEntry123', '/AdminEntry123?returnTo=%2Fsites'],
    [undefined, '/login?returnTo=%2Fsites'],
  ])('opens the first-site action through the login entry (%s)', async (securityEntryPath, expectedHref) => {
    apiMocks.setupAdmin.mockResolvedValue({ setup_complete: true, security_entry_path: securityEntryPath });
    await advanceToReviewStep();
    await completeSetup();

    const firstSiteLink = await screen.findByRole('link', { name: 'setup.createFirstSite' });
    expect(firstSiteLink.getAttribute('href')).toBe(expectedHref);
    expect(navigateMock).not.toHaveBeenCalled();
  });

  it('surfaces setup API failures', async () => {
    apiMocks.setupAdmin.mockRejectedValue(new Error('username already exists'));
    await advanceToReviewStep();
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'setup.complete' }));

    expect(await screen.findByText('username already exists')).toBeTruthy();
    expect(navigateMock).not.toHaveBeenCalled();
  });

  // 问题 2：语言选择必须是第一步，默认跟随浏览器。
  it('asks for the language before anything else', async () => {
    render(<SetupPage />);
    await waitFor(() => expect(screen.getByText('setup.languageZh')).toBeTruthy());
    expect(screen.getByTestId('setup-language-typewriter')).toBeTruthy();
    expect(screen.getByText('setup.languageEn')).toBeTruthy();
    // No wizard step chrome or probe output before the language is chosen.
    expect(screen.queryByText('setup.probeChecklistTitle')).toBeNull();
    expect(screen.queryByText('setup.stepProfile')).toBeNull();
  });

  it('preselects the browser language when the operator never chose one', async () => {
    setBrowserLanguage('zh-CN');
    render(<SetupPage />);
    await waitFor(() => expect(useAppStore.getState().language).toBe('zh-CN'));
    // No jest-dom in this suite, so read the ARIA attribute directly.
    await waitFor(() =>
      expect(screen.getByRole('radio', { name: /setup.languageZh/ }).getAttribute('aria-checked')).toBe('true'),
    );
  });

  it('supports standard radio-group arrow navigation for language cards', async () => {
    render(<SetupPage />);
    const zh = await screen.findByRole('radio', { name: /setup.languageZh/ });
    const en = screen.getByRole('radio', { name: /setup.languageEn/ });
    zh.focus();
    fireEvent.keyDown(zh, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(en);
    expect(en.getAttribute('aria-checked')).toBe('true');
    fireEvent.keyDown(en, { key: 'Home' });
    expect(document.activeElement).toBe(zh);
    expect(zh.getAttribute('aria-checked')).toBe('true');
  });

  it('keeps English preselected when the browser reports English', async () => {
    render(<SetupPage />);
    await waitFor(() =>
      expect(screen.getByRole('radio', { name: /setup.languageEn/ }).getAttribute('aria-checked')).toBe('true'),
    );
  });

  it('lets the operator switch language manually', async () => {
    setBrowserLanguage('zh-CN');
    render(<SetupPage />);
    await waitFor(() => expect(useAppStore.getState().language).toBe('zh-CN'));

    const englishCard = await screen.findByRole('radio', { name: /setup.languageEn/ });
    fireEvent.click(englishCard);
    await waitFor(() => expect(useAppStore.getState().language).toBe('en-US'));
  });

  it('lets the operator activate a language card with the keyboard', async () => {
    setBrowserLanguage('zh-CN');
    render(<SetupPage />);
    await waitFor(() => expect(useAppStore.getState().language).toBe('zh-CN'));

    const englishCard = await screen.findByRole('radio', { name: /setup.languageEn/ });
    expect(englishCard.tabIndex).toBe(0);
    fireEvent.keyDown(englishCard, { key: 'Enter' });
    await waitFor(() => expect(useAppStore.getState().language).toBe('en-US'));
  });

  // 问题 3：环境检查清单必须包含 memory_avail_mb 与 disk_ok。
  it('renders a checklist covering every probe field including available memory and disk usability', async () => {
    await advanceToEnvironmentStep();
    expect(screen.getByText('setup.probeCpu')).toBeTruthy();
    expect(screen.getByText('setup.probeMemoryTotal')).toBeTruthy();
    expect(screen.getByText('setup.probeMemoryAvail')).toBeTruthy();
    expect(screen.getByText('setup.probeDiskWrite')).toBeTruthy();
    expect(screen.getByText('setup.probeDiskOk')).toBeTruthy();
    expect(screen.getByText('setup.probeIntegrity')).toBeTruthy();
    expect(screen.getByText('setup.probeValueOk')).toBeTruthy();
    expect(screen.getAllByText('setup.probeStatusPass').length).toBeGreaterThan(0);
  });

  it('renders stepper progress with completed, current, and upcoming states', async () => {
    await advanceToEnvironmentStep();
    const progress = screen.getByRole('list', { name: 'setup.progressLabel' });
    const items = within(progress).getAllByRole('listitem');

    expect(items).toHaveLength(7);
    expect(items[0].getAttribute('data-state')).toBe('complete');
    expect(items[1].getAttribute('data-state')).toBe('current');
    expect(items[1].getAttribute('aria-current')).toBe('step');
    expect(items[2].getAttribute('data-state')).toBe('upcoming');
    expect(screen.getByText('setup.progressCurrent')).toBeTruthy();
  });

  it('flags a failing disk probe', async () => {
    apiMocks.unwrapAPIResponse.mockResolvedValue(
      probePayload({ disk_ok: false, disk_write_mbps: 5, profile: 'low' }),
    );
    await advanceToEnvironmentStep();
    expect(screen.getByText('setup.probeValueFailed')).toBeTruthy();
    expect(screen.getAllByText('setup.probeStatusFail').length).toBeGreaterThan(0);
  });

  // 问题 4：profile 需要引导说明、smart 档与推荐标记。
  it('explains every profile tier, offers smart, and marks the recommended one', async () => {
    await advanceToProfileStep();
    expect(screen.getByText('setup.profileSmart')).toBeTruthy();
    expect(screen.getByText('setup.profileLowDesc')).toBeTruthy();
    expect(screen.getByText('setup.profileMediumDesc')).toBeTruthy();
    expect(screen.getByText('setup.profileHighDesc')).toBeTruthy();
    expect(screen.getByText('setup.profileCustomDesc')).toBeTruthy();
    // The fixture represents a small host, so exactly one option carries the badge.
    expect(screen.getAllByText('setup.profileRecommended')).toHaveLength(1);
  });

  it('preselects the light tier for a two-core, two-gib host and lets the whole card select it', async () => {
    await advanceToProfileStep();
    const lightRadio = screen.getByRole('radio', { name: /setup.profileLow/ });
    expect(lightRadio.getAttribute('aria-checked')).toBe('true');

    const lightCard = lightRadio.closest('.setup-profile-card');
    expect(lightCard?.getAttribute('data-recommended')).toBe('true');
    fireEvent.click(lightCard as HTMLElement);
    expect(lightRadio.getAttribute('aria-checked')).toBe('true');
  });

  it('prefers smart for a normal host and keeps custom outside the preset radios', async () => {
    apiMocks.unwrapAPIResponse.mockResolvedValue(
      probePayload({ profile: 'smart', cpu_logical: 3, memory_total_mb: 4096 }),
    );
    await advanceToProfileStep();

    const smartRadio = screen.getByRole('radio', { name: /setup.profileSmart/ });
    expect(smartRadio.getAttribute('aria-checked')).toBe('true');
    expect(screen.queryByRole('radio', { name: /setup.profileCustom/ })).toBeNull();

    const customAction = screen.getByTestId('setup-profile-custom');
    fireEvent.click(customAction);
    expect(customAction.getAttribute('aria-pressed')).toBe('true');
    expect(await screen.findByRole('alert')).toBeTruthy();
  });

  it('warns when choosing above the host recommendation without blocking the choice', async () => {
    await advanceToProfileStep();
    const highRadio = screen.getByRole('radio', { name: /setup.profileHigh/ });
    fireEvent.click(highRadio.closest('.setup-profile-card') as HTMLElement);

    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(toastMocks.warning).toHaveBeenCalled();
    await waitFor(() =>
      expect(screen.getByRole('radio', { name: /setup.profileHigh/ }).getAttribute('aria-checked')).toBe('true'),
    );
    const chooseProfile = screen.getByRole('button', { name: 'setup.chooseProfile' }) as HTMLButtonElement;
    expect(chooseProfile.disabled).toBe(false);
  });

  it('shows the probe recommendation before the profile step', async () => {
    await advanceToEnvironmentStep();
    expect(screen.getByText('setup.probeRecommendationTitle')).toBeTruthy();
    expect(screen.getByText('setup.profileLow')).toBeTruthy();
  });

  // 问题 5：用户名/密码校验、小眼睛、二次确认。
  it('rejects a username that does not start with a letter', async () => {
    await advanceToAccountStep();
    const username = screen.getByPlaceholderText('setup.usernamePlaceholder');
    fireEvent.change(username, { target: { value: '1admin' } });
    fireEvent.blur(username);
    expect(await screen.findByText('setup.usernameMustStartWithLetter')).toBeTruthy();
  });

  it('rejects a username that is too short or uses illegal characters', async () => {
    await advanceToAccountStep();
    const username = screen.getByPlaceholderText('setup.usernamePlaceholder');
    fireEvent.change(username, { target: { value: 'ad' } });
    fireEvent.blur(username);
    expect(await screen.findByText('setup.usernameTooShort')).toBeTruthy();

    fireEvent.change(username, { target: { value: 'admin@name' } });
    expect(await screen.findByText('setup.usernameInvalidChars')).toBeTruthy();
  });

  it.each([' admin ', 'ad min', 'admin\u200b'])('rejects %j and preserves the input for explicit correction', async (value) => {
    await advanceToAccountStep();
    const username = screen.getByPlaceholderText('setup.usernamePlaceholder') as HTMLInputElement;
    fireEvent.change(username, { target: { value } });
    fireEvent.blur(username);
    const [passwordInput, confirmInput] = passwordInputs();
    fireEvent.change(passwordInput, { target: { value: 'S3cure-Pass!' } });
    fireEvent.change(confirmInput, { target: { value: 'S3cure-Pass!' } });
    clickNext();

    expect(await screen.findByText('setup.usernameWhitespace')).toBeTruthy();
    expect(username.value).toBe(value);
    expect(apiMocks.setupAdmin).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'setup.integrationsSkip' })).toBeNull();
  });

  it('toggles password visibility with the eye button', async () => {
    await advanceToAccountStep();
    expect(passwordInputs()[0].type).toBe('password');
    fireEvent.click(screen.getAllByRole('button', { name: 'setup.showPassword' })[0]);
    expect(passwordInputs()[0].type).toBe('text');
    fireEvent.click(screen.getAllByRole('button', { name: 'setup.hidePassword' })[0]);
    expect(passwordInputs()[0].type).toBe('password');
  });

  it('reports a password confirmation mismatch and blocks the step', async () => {
    await advanceToAccountStep();
    fireEvent.change(screen.getByPlaceholderText('setup.usernamePlaceholder'), { target: { value: 'root-admin' } });
    const [passwordInput, confirmInput] = passwordInputs();
    fireEvent.change(passwordInput, { target: { value: 'S3cure-Pass!' } });
    fireEvent.change(confirmInput, { target: { value: 'S3cure-Pass?' } });

    expect(await screen.findByText('setup.passwordMismatch')).toBeTruthy();

    clickNext();
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('setup.passwordMismatch'));
    expect(screen.queryByRole('checkbox')).toBeNull();
  });

  it('accepts matching passwords and reports the strength', async () => {
    await advanceToAccountStep();
    const [passwordInput, confirmInput] = passwordInputs();
    fireEvent.change(passwordInput, { target: { value: 'S3cure-Pass!' } });
    expect(screen.getByText('setup.strengthLabel')).toBeTruthy();
    expect(screen.getByText('setup.strengthGood')).toBeTruthy();
    fireEvent.change(confirmInput, { target: { value: 'S3cure-Pass!' } });
    expect(screen.getByText('setup.passwordMatch')).toBeTruthy();
  });

  it('renders password strength as one animated red-to-green bar', async () => {
    await advanceToAccountStep();
    const [passwordInput] = passwordInputs();
    const meter = screen.getByRole('progressbar');
    const fill = meter.querySelector('.setup-password-strength-fill') as HTMLElement;

    expect(fill).toBeTruthy();
    expect(meter.getAttribute('aria-valuenow')).toBe('0');
    expect(fill.style.transform).toBe('scaleX(0)');
    expect(fill.classList.contains('bg-muted')).toBe(true);

    fireEvent.change(passwordInput, { target: { value: 'abc' } });
    expect(meter.getAttribute('aria-valuenow')).toBe('1');
    expect(fill.style.transform).toBe('scaleX(0.25)');
    expect(fill.classList.contains('bg-red-500')).toBe(true);

    fireEvent.change(passwordInput, { target: { value: 'S3cure-Pass!' } });
    expect(meter.getAttribute('aria-valuenow')).toBe('3');
    expect(fill.style.transform).toBe('scaleX(0.75)');
    expect(fill.classList.contains('bg-yellow-400')).toBe(true);

    fireEvent.change(passwordInput, { target: { value: 'S3cure-Pass-2026!' } });
    expect(meter.getAttribute('aria-valuenow')).toBe('4');
    expect(fill.style.transform).toBe('scaleX(1)');
    expect(fill.classList.contains('bg-emerald-500')).toBe(true);
  });

  // 问题 6：监听地址与访问策略不该出现在首次初始化向导。
  it('keeps the admin listener and access strategy out of the wizard', async () => {
    await advanceToAccountStep();
    expect(screen.queryByLabelText('setup.adminListen')).toBeNull();
    expect(screen.queryByLabelText('setup.adminStrategy')).toBeNull();
  });

  it('preserves the backend admin listener and strategy', async () => {
    apiMocks.setupAdmin.mockResolvedValue({ setup_complete: true });
    await advanceToReviewStep();
    await completeSetup();
    expect(apiMocks.setupAdmin).toHaveBeenCalledWith('root-admin', 'S3cure-Pass!', '', '', 'low');
  });

  // 问题 7：review 使用 i18n 标签。
  it('renders the review summary with translated labels instead of raw field names', async () => {
    await advanceToReviewStep();
    expect(screen.getByText('setup.summaryTitle')).toBeTruthy();
    expect(screen.getByText('setup.summaryLanguage')).toBeTruthy();
    expect(screen.getByText('setup.summaryProfile')).toBeTruthy();
    expect(screen.getByText('setup.summaryWebAttack')).toBeTruthy();
    expect(screen.getByText('setup.summaryUsername')).toBeTruthy();
    expect(screen.queryByText(/^profile:/)).toBeNull();
    expect(screen.queryByText(/^username:/)).toBeNull();
    expect(screen.queryByText(/^admin_listen:/)).toBeNull();
    expect(screen.queryByText(/^admin_strategy:/)).toBeNull();
  });

  it('shows which advanced defaults will be applied', async () => {
    await advanceToReviewStep();
    expect(screen.getByText('setup.advancedTitle')).toBeTruthy();
    expect(screen.getByText('setup.adminListen')).toBeTruthy();
    expect(screen.getByText('setup.adminStrategy')).toBeTruthy();
    expect(screen.getByText('setup.notAvailable')).toBeTruthy();
  });

  // 问题 8：成功只提示一次。
  it('announces success exactly once', async () => {
    apiMocks.setupAdmin.mockResolvedValue({ setup_complete: true });
    await advanceToReviewStep();
    await completeSetup();

    await waitFor(() => expect(screen.getByRole('status')).toBeTruthy());
    expect(screen.getAllByText('setup.success')).toHaveLength(1);
    expect(toastMocks.success).not.toHaveBeenCalled();
  });

  // 问题 9：失败必须弹出 toast。
  it('raises an error toast when setup fails', async () => {
    apiMocks.setupAdmin.mockRejectedValue(new Error('username already exists'));
    await advanceToReviewStep();
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'setup.complete' }));

    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('username already exists'));
    expect(screen.getByText('username already exists')).toBeTruthy();
  });

  // 问题 2（续）：打字机标题一次只显示一种语言，绝不同屏混排。
  it('types the headline one language at a time so the two never mix', async () => {
    render(<SetupPage />);
    await waitFor(() => expect(screen.getByTestId('setup-language-typewriter')).toBeTruthy());
    const headline = () => screen.getByTestId('setup-language-typewriter');
    const typed = () => (headline().textContent ?? '').replaceAll('|', '');
    const isOneLanguage = (text: string) =>
      'setup.languageTitleZh'.startsWith(text) || 'setup.languageTitleEn'.startsWith(text);

    // Both languages stay reachable to screen readers through the accessible name…
    expect(headline().getAttribute('aria-label')).toBe('setup.languageTitleZh / setup.languageTitleEn');
    // …while the visible text is always a prefix of exactly one of them.
    const first = typed();
    expect(isOneLanguage(first)).toBe(true);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000);
    });
    const later = typed();
    expect(later).not.toBe(first);
    expect(isOneLanguage(later)).toBe(true);
  });

  it('shows the full headline when reduced motion is requested', async () => {
    const originalMatchMedia = window.matchMedia;
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      value: (query: string) => ({
        matches: query.includes('prefers-reduced-motion'),
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      }),
    });
    try {
      render(<SetupPage />);
      const headline = await screen.findByTestId('setup-language-typewriter');
      expect(headline.textContent?.replaceAll('|', '')).toBe('setup.languageTitleZh');
    } finally {
      Object.defineProperty(window, 'matchMedia', { configurable: true, value: originalMatchMedia });
    }
  });

  // 问题 5（续）：密码复用项目既有的 passwordPolicy。
  it('rejects a password that violates the shared password policy', async () => {
    await advanceToAccountStep();
    fireEvent.change(screen.getByPlaceholderText('setup.usernamePlaceholder'), { target: { value: 'root-admin' } });
    const [passwordInput, confirmInput] = passwordInputs();
    // Matches WEAK_EXACT in utils/passwordPolicy.ts.
    fireEvent.change(passwordInput, { target: { value: 'Admin123456' } });
    fireEvent.change(confirmInput, { target: { value: 'Admin123456' } });

    clickNext();
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('passwordPolicy.weak'));
    expect(screen.queryByRole('checkbox')).toBeNull();
    expect(apiMocks.setupAdmin).not.toHaveBeenCalled();
  });

  it('rejects a username that ends with a separator', async () => {
    await advanceToAccountStep();
    const username = screen.getByPlaceholderText('setup.usernamePlaceholder');
    fireEvent.change(username, { target: { value: 'admin-' } });
    fireEvent.blur(username);
    expect(await screen.findByText('setup.usernameMustEndAlnum')).toBeTruthy();
  });

  // 问题 6（下）：外部集成放进向导，整步可跳过，且明确告知装完再配。
  it('offers the three optional integrations and lets the operator skip them all', async () => {
    await advanceToIntegrationsStep();
    expect(screen.getByText('setup.stepIntegrations')).toBeTruthy();
    expect(screen.getByText('setup.integrationsPostponed')).toBeTruthy();
    expect(screen.getByText('setup.integrationsPostgresTitle')).toBeTruthy();
    expect(screen.getByText('setup.integrationsPrometheusTitle')).toBeTruthy();
    expect(screen.getByText('setup.integrationsVictoriaTitle')).toBeTruthy();
    // Fields stay hidden until their own toggle is switched on.
    expect(screen.queryByLabelText('setup.integrationsPostgresDsn')).toBeNull();
    expect(screen.queryByLabelText('setup.integrationsVictoriaEndpoint')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'setup.integrationsSkip' }));
    await waitFor(() => expect(screen.getByText('setup.summaryTitle')).toBeTruthy());
    expect(screen.getByText('setup.integrationsSummaryNone')).toBeTruthy();
  });

  it('opens the first invalid integration and links the focused input to its error', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-postgres-toggle'));
    const username = screen.getByLabelText('setup.integrationsPostgresUsername');
    const host = screen.getByLabelText('setup.integrationsPostgresHost');
    fireEvent.change(host, { target: { value: '  ' } });
    fireEvent.click(screen.getByTestId('setup-integration-prometheus-toggle'));
    const path = screen.getByLabelText('setup.integrationsPrometheusPath');
    fireEvent.change(path, { target: { value: 'metrics' } });
    vi.mocked(apiClient.patch).mockClear();

    clickNext();
    expect(username.closest('[inert]')).toBeNull();
    expect(document.activeElement).toBe(username);
    expect(username.getAttribute('aria-invalid')).toBe('true');
    expect(username.getAttribute('aria-describedby')).toBe(screen.getByRole('alert').id);
    expect(host.hasAttribute('aria-invalid')).toBe(false);

    fireEvent.change(username, { target: { value: 'operator' } });
    expect(username.hasAttribute('aria-invalid')).toBe(false);
    expect(username.hasAttribute('aria-describedby')).toBe(false);
    expect(screen.queryByRole('alert')).toBeNull();
    clickNext();
    expect(document.activeElement).toBe(host);

    fireEvent.change(host, { target: { value: 'localhost' } });
    clickNext();
    expect(document.activeElement).toBe(path);
    expect(path.closest('[inert]')).toBeNull();
    expect(screen.getByRole('alert').textContent).toBe('setup.integrationsPathInvalid');
    expect(apiClient.patch).not.toHaveBeenCalled();
    fireEvent.change(path, { target: { value: '/metrics' } });
    clickNext();
    expect(await screen.findByText('setup.summaryTitle')).toBeTruthy();
  });

  it('uses expandable PostgreSQL fields and validates the port before continuing', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-postgres-toggle'));
    await waitFor(() => expect(screen.getByLabelText('setup.integrationsPostgresUsername')).toBeTruthy());
    expect(screen.getByLabelText('setup.integrationsPostgresPassword').getAttribute('type')).toBe('password');
    fireEvent.click(screen.getByRole('button', { name: 'setup.showPassword' }));
    expect(screen.getByLabelText('setup.integrationsPostgresPassword').getAttribute('type')).toBe('text');

    clickNext();
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('setup.integrationsPostgresFieldsRequired'));
    clickConnectionTest();
    expect(screen.getByRole('alert').textContent).toBe('setup.integrationsPostgresFieldsRequired');
    expect(toastMocks.error).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('setup.summaryTitle')).toBeNull();

    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresUsername'), { target: { value: 'cheesewaf' } });
    const port = screen.getByLabelText('setup.integrationsPostgresPort');
    fireEvent.change(port, { target: { value: '99999' } });
    clickNext();
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('setup.integrationsPostgresPortInvalid'));

    fireEvent.change(port, { target: { value: '1e3' } });
    vi.mocked(apiClient.post).mockClear();
    clickConnectionTest();
    expect(apiClient.post).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(port);
    expect(port.getAttribute('aria-describedby')).toBe(screen.getByRole('alert').id);
    fireEvent.click(screen.getByText('setup.integrationsPostgresTitle'));
    clickNext();
    expect(port.closest('[inert]')).toBeNull();
    expect(document.activeElement).toBe(port);
    expect(screen.getByRole('alert').textContent).toBe('setup.integrationsPostgresPortInvalid');
  });

  it('tests only the selected service but validates all enabled services before continuing', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-victoria-toggle'));
    fireEvent.click(screen.getByText('setup.integrationsPostgresTitle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresUsername'), { target: { value: 'cheesewaf' } });
    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresPassword'), { target: { value: ' test value ' } });

    apiMocks.unwrapAPIResponse.mockResolvedValueOnce({ connected: true });
    clickConnectionTest();
    expect(await screen.findByText('setup.integrationsConnectedTestOnly')).toBeTruthy();
    expect(apiClient.post).toHaveBeenLastCalledWith('/setup/integrations/postgres/test', {
      username: 'cheesewaf', password: ' test value ', host: '127.0.0.1', port: '5432',
      database: 'cheesewaf', ssl: false,
    }, expect.objectContaining({ signal: expect.anything() }));
    clickNext();
    expect(screen.getByRole('alert').textContent).toBe('setup.integrationsEndpointRequired');
    expect(screen.queryByText('setup.summaryTitle')).toBeNull();

    const endpoint = screen.getByLabelText('setup.integrationsVictoriaEndpoint');
    expect(endpoint.closest('[inert]')).toBeNull();
    expect(document.activeElement).toBe(endpoint);
    fireEvent.change(endpoint, {
      target: { value: ' http://127.0.0.1:9428/insert/jsonline ' },
    });
    apiMocks.unwrapAPIResponse.mockResolvedValueOnce({ connected: true, status_code: 405 });
    clickConnectionTest();
    const victoria = within(screen.getByTestId('setup-integration-victoria'));
    expect(await victoria.findByText('setup.integrationsConnectedTestOnly')).toBeTruthy();
    expect(apiClient.post).toHaveBeenLastCalledWith('/setup/integrations/victoria/test',
      { endpoint: 'http://127.0.0.1:9428/insert/jsonline' }, expect.objectContaining({ signal: expect.anything() }));
    fireEvent.click(screen.getByText('setup.integrationsPostgresTitle'));
    expect(screen.getByRole('status').textContent).toBe('setup.integrationsConnectedTestOnly');

    clickNext();
    expect(await screen.findByText('setup.summaryTitle')).toBeTruthy();
    expect(apiClient.patch).toHaveBeenLastCalledWith('/setup/draft', {
      integrations: expect.objectContaining({
        postgresEnabled: true, postgresDsn: '', victoriaEnabled: true,
        victoriaEndpoint: 'http://127.0.0.1:9428/insert/jsonline',
      }),
    }, expect.objectContaining({ signal: expect.anything() }));
    expect(JSON.stringify(vi.mocked(apiClient.patch).mock.calls)).not.toContain('test value');
  });

  it('ignores a late PostgreSQL success after a password edit and clears errors on retry', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-postgres-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresUsername'), { target: { value: 'cheesewaf' } });
    const first = startPendingTest();
    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresTable'), { target: { value: 'logs' } });
    expect(screen.getByRole('button', { name: 'setup.integrationsTesting' }).hasAttribute('disabled')).toBe(true);
    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresPassword'), { target: { value: 'changed' } });
    expect(first.signal?.aborted).toBe(true);

    toastMocks.error.mockReturnValueOnce('postgres-error');
    apiMocks.unwrapAPIResponse.mockRejectedValueOnce(new Error('database unavailable'));
    clickConnectionTest();
    expect(await screen.findByText('database unavailable')).toBeTruthy();
    await act(async () => first.succeed());
    expect(screen.queryByText('setup.integrationsConnectedTestOnly')).toBeNull();
    expect(toastMocks.error).toHaveBeenCalledTimes(1);

    const retry = startPendingTest();
    expect(screen.queryByText('database unavailable')).toBeNull();
    expect(toastMocks.dismiss).toHaveBeenCalledWith('postgres-error');
    await act(async () => retry.succeed());
    expect(screen.getByText('setup.integrationsConnectedTestOnly')).toBeTruthy();
  });

  it('keeps concurrent checks independent and discards late failures after editing or disabling', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-postgres-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsPostgresUsername'), { target: { value: 'cheesewaf' } });
    const postgres = startPendingTest();
    const toggle = screen.getByTestId('setup-integration-victoria-toggle');
    fireEvent.click(toggle);
    const endpoint = screen.getByLabelText('setup.integrationsVictoriaEndpoint');
    fireEvent.change(endpoint, { target: { value: 'http://logs.test/first' } });
    const first = startPendingTest();
    fireEvent.change(endpoint, { target: { value: 'http://logs.test/second' } });
    const second = startPendingTest();
    await act(async () => first.fail(new Error('old endpoint')));
    expect(first.signal?.aborted).toBe(true);
    expect(second.signal?.aborted).toBe(false);
    expect(postgres.signal?.aborted).toBe(false);
    fireEvent.click(toggle);
    expect(second.signal?.aborted).toBe(true);
    await act(async () => second.fail(new Error('disabled endpoint')));
    await act(async () => postgres.succeed());
    fireEvent.click(screen.getByText('setup.integrationsPostgresTitle'));
    expect(screen.getByRole('status').textContent).toBe('setup.integrationsConnectedTestOnly');
    expect(toastMocks.error).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('cancels checks when leaving the step or unmounting and never reports stale errors', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-victoria-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsVictoriaEndpoint'), { target: { value: 'http://logs.test' } });
    const first = startPendingTest();
    clickNext();
    expect(await screen.findByText('setup.summaryTitle')).toBeTruthy();
    expect(first.signal?.aborted).toBe(true);
    await act(async () => first.fail(new Error('already left')));
    fireEvent.click(screen.getByRole('button', { name: 'common.back' }));
    const second = startPendingTest();
    cleanup();
    expect(second.signal?.aborted).toBe(true);
    await act(async () => second.fail(new Error('unmounted')));
    expect(toastMocks.error).not.toHaveBeenCalled();
  });

  it('requires an explicit connected response for a successful test', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-victoria-toggle'));
    fireEvent.change(screen.getByLabelText('setup.integrationsVictoriaEndpoint'), { target: { value: 'http://logs.test' } });
    apiMocks.unwrapAPIResponse.mockResolvedValueOnce({ connected: false });
    clickConnectionTest();
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('setup.integrationsTestFailed'));
    expect(screen.queryByText('setup.integrationsConnectedTestOnly')).toBeNull();
  });

  it('rejects a VictoriaLogs endpoint that is not an http URL', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-victoria-toggle'));
    const endpoint = await screen.findByLabelText('setup.integrationsVictoriaEndpoint');
    fireEvent.change(endpoint, { target: { value: '127.0.0.1:9428' } });
    clickNext();
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('setup.integrationsEndpointInvalid'));
    expect(screen.queryByText('setup.summaryTitle')).toBeNull();
  });

  it('rejects a Prometheus metrics path that is not absolute', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-prometheus-toggle'));
    const path = await screen.findByLabelText('setup.integrationsPrometheusPath');
    fireEvent.change(path, { target: { value: 'metrics' } });
    clickNext();
    await waitFor(() => expect(toastMocks.error).toHaveBeenCalledWith('setup.integrationsPathInvalid'));
  });

  it('records an enabled integration in the review summary and says it applies after install', async () => {
    await advanceToIntegrationsStep();
    fireEvent.click(screen.getByTestId('setup-integration-prometheus-toggle'));
    await waitFor(() => expect(screen.getByLabelText('setup.integrationsPrometheusPath')).toBeTruthy());
    // The yaml default (/metrics) is prefilled, so the step accepts it as-is.
    clickNext();
    await waitFor(() => expect(screen.getByText('setup.summaryTitle')).toBeTruthy());
    expect(screen.getByText('setup.summaryIntegrations')).toBeTruthy();
    expect(screen.getByText('setup.integrationsPrometheusTitle')).toBeTruthy();
    expect(screen.getByText('setup.integrationsDeferred')).toBeTruthy();
  });
});
