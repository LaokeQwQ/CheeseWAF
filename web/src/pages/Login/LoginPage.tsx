import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { Navigate, useLocation, useNavigate } from 'react-router';
import { ArrowRight, Check, Fingerprint, MoveRight, RefreshCcw, ShieldCheck, X } from 'lucide-react';
import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
  toast,
} from '@/components/ui';
import { APIRequestError, beginPasskeyLogin, fetchLoginCaptcha, fetchPasskeyOptions, fetchSession, finishPasskeyLogin, isAuthenticatedFlag, login, sanitizeInternalReturnPath, verifyLoginCaptcha } from '../../api/client';
import { isPasskeyCancellation, isPasskeySupported, parsePasskeyRequestOptions, passkeyCredentialToJSON } from '../../utils/webauthn';
import { safeImageDataUri } from '../../features/captcha/protocol';
import BrandLogo from '../../components/BrandLogo';
import { CapLoginCaptcha } from './CapLoginCaptcha';
import { LoginField, type LoginFieldName } from './LoginField';
import { LoginOptionsNotice } from './LoginOptionsNotice';
import { LoginShell } from './LoginShell';
import { useLoginOptions } from './useLoginOptions';
import { useAppStore } from '../../stores';
import { isCanonicalUsername, usernameValidationError } from '../../utils/username';
import type {
  LoginCAPTCHAChallenge,
  LoginCAPTCHAPayload,
  LoginCAPTCHAResponse,
  LoginCapCAPTCHAChallenge,
  LoginOptions,
  LoginSliderCAPTCHAChallenge,
} from '../../types/api';

type LoginMethod = 'password' | 'passkey';
type SliderDrag = {
  pointerId: number;
  originX: number;
  startX: number;
  startedAt: number;
  bounds: DOMRect;
  scale: number;
  points: ReturnType<typeof sliderTrackPoint>[];
};
type CAPTCHAState = 'loading' | 'ready' | 'solving' | 'checking' | 'verified' | 'invalid' | 'disabled' | 'error';
type LoginCAPTCHAMode = 'slider' | 'pow';
type LoginCAPTCHAProvider = 'builtin' | 'cap';
const CAPTCHA_USERNAME_DEBOUNCE_MS = 300;
const CAPTCHA_RETRY_DELAY_MS = 1000;
const CAPTCHA_RETRY_MAX_FAILURES = 4;
const CAPTCHA_RETRY_MAX_DELAY_MS = 4000;

// Keep the real controls mounted and focusable throughout their reveal.
function LoginStep({ children }: { children: ReactNode }) {
  return <div className="signin-step"><div>{children}</div></div>;
}

export default function LoginPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const location = useLocation();
  const language = useAppStore((state) => state.language);
  const [pending, setPending] = useState<LoginMethod | null>(null);
  const [success, setSuccess] = useState<LoginMethod | null>(null);
  const loading = pending !== null || success !== null;
  const [error, setError] = useState('');
  const [invalidField, setInvalidField] = useState<LoginFieldName | null>(null);
  const [requires2FA, setRequires2FA] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const { load, retry } = useLoginOptions();
  const options = useMemo(() => load.status === 'ready' ? normalizeLoginOptions(load.options) : null, [load]);
  const [passkeyEnabled, setPasskeyEnabled] = useState(false);
  const [challenge, setChallenge] = useState<LoginCAPTCHAChallenge | null>(null);
  const [capChallenge, setCapChallenge] = useState<LoginCapCAPTCHAChallenge | null>(null);
  const [activeCaptchaProvider, setActiveCaptchaProvider] = useState<LoginCAPTCHAProvider>('builtin');
  const [powPayload, setPowPayload] = useState<LoginCAPTCHAPayload | null>(null);
  const [activeCaptchaMode, setActiveCaptchaMode] = useState<LoginCAPTCHAMode>('slider');
  const [slider, setSlider] = useState<LoginSliderCAPTCHAChallenge | null>(null);
  // A pointer move must not rescan both base64 images.
  const sliderImages = useMemo(() => ({
    image: safeCaptchaImageSource(slider?.image) || undefined,
    piece: safeCaptchaImageSource(slider?.piece) || undefined,
  }), [slider]);
  const [sliderX, setSliderX] = useState(0);
  const [sliderDone, setSliderDone] = useState(false);
  const [sliderPayload, setSliderPayload] = useState<LoginCAPTCHAPayload['slider'] | null>(null);
  const [captchaReceipt, setCaptchaReceipt] = useState<string | null>(null);
  const [sliderDragging, setSliderDragging] = useState(false);
  const [lastSliderDragMs, setLastSliderDragMs] = useState<number | null>(null);
  const [captchaState, setCaptchaState] = useState<CAPTCHAState>('loading');
  const [captchaSuccessHeight, setCaptchaSuccessHeight] = useState(0);
  const [captchaModalOpen, setCaptchaModalOpen] = useState(false);
  const mobileCaptcha = useMobileCaptchaMode();
  const dragRef = useRef<SliderDrag | null>(null);
  const captchaContentRef = useRef<HTMLDivElement | null>(null);
  const captchaGateRef = useRef<HTMLButtonElement | null>(null);
  const submitRef = useRef<HTMLButtonElement | null>(null);
  const captchaCloseTimerRef = useRef<number | null>(null);
  const captchaRefreshTimerRef = useRef<number | null>(null);
  const navigateTimerRef = useRef<number | null>(null);
  const captchaIssueSequenceRef = useRef(0);
  const captchaVerifySequenceRef = useRef(0);
  const usernameRef = useRef(username);
  const captchaUsernameRef = useRef('');
  const captchaUsernameTimerRef = useRef<number | null>(null);
  const captchaIssueControllerRef = useRef<AbortController | null>(null);
  const captchaVerifyControllerRef = useRef<AbortController | null>(null);
  const captchaPowControllerRef = useRef<AbortController | null>(null);
  const capVerifyChallengeRef = useRef('');
  const captchaRetryFailuresRef = useRef(0);
  const backgroundVideoRef = useRef<HTMLVideoElement | null>(null);
  const [sessionRedirect, setSessionRedirect] = useState(false);
  const stateFrom = (location.state as { from?: string } | null)?.from;
  const queryFrom = new URLSearchParams(location.search).get('returnTo');
  const from = sanitizeInternalReturnPath(queryFrom ?? stateFrom);

  useEffect(() => {
    if (!isAuthenticatedFlag()) return;
    let cancelled = false;
    void fetchSession().then(() => {
      if (!cancelled) setSessionRedirect(true);
    }).catch(() => {
      // A stale local auth marker should not block the login form.
    });
    return () => { cancelled = true; };
  }, []);

  const resetSliderMotion = useCallback(() => {
    dragRef.current = null;
    setSliderX(0);
    setSliderDragging(false);
  }, []);

  const resetSlider = useCallback(() => {
    resetSliderMotion();
    setSliderDone(false);
    setSliderPayload(null);
    setCaptchaReceipt(null);
    setLastSliderDragMs(null);
  }, [resetSliderMotion]);

  const cancelCaptchaWork = useCallback((clearChallenge = false) => {
    if (captchaUsernameTimerRef.current != null) {
      window.clearTimeout(captchaUsernameTimerRef.current);
      captchaUsernameTimerRef.current = null;
    }
    if (captchaCloseTimerRef.current != null) {
      window.clearTimeout(captchaCloseTimerRef.current);
      captchaCloseTimerRef.current = null;
    }
    if (captchaRefreshTimerRef.current != null) {
      window.clearTimeout(captchaRefreshTimerRef.current);
      captchaRefreshTimerRef.current = null;
    }
    captchaIssueControllerRef.current?.abort();
    captchaIssueControllerRef.current = null;
    captchaVerifyControllerRef.current?.abort();
    captchaVerifyControllerRef.current = null;
    captchaPowControllerRef.current?.abort();
    captchaPowControllerRef.current = null;
    captchaIssueSequenceRef.current += 1;
    captchaVerifySequenceRef.current += 1;
    if (clearChallenge) {
      captchaUsernameRef.current = '';
      capVerifyChallengeRef.current = '';
      setChallenge(null);
      setCapChallenge(null);
      setPowPayload(null);
      setSlider(null);
      resetSlider();
    }
  }, [resetSlider]);

  const handleFieldChange = useCallback((name: LoginFieldName, value: string) => {
    if (name === 'username') {
      if (value === usernameRef.current) return;
      usernameRef.current = value;
      cancelCaptchaWork(true);
      setCaptchaModalOpen(false);
      setCaptchaState(options?.captcha.enabled && isLoginUsernameReady(value) ? 'loading' : options?.captcha.enabled ? 'ready' : 'disabled');
      setRequires2FA(false);
      setTotpCode('');
      setUsername(value);
    } else if (name === 'password') {
      setPassword(value);
    } else {
      setTotpCode(value);
    }
    if (name === 'username' || name === invalidField) {
      setInvalidField(null);
      setError('');
    }
  }, [cancelCaptchaWork, invalidField, options?.captcha.enabled]);

  const applyCaptchaResponse = useCallback(async (response: Awaited<ReturnType<typeof fetchLoginCaptcha>>, activeOptions: LoginOptions | null, signal?: AbortSignal) => {
    if (!response.enabled) {
      setChallenge(null);
      setCapChallenge(null);
      setActiveCaptchaProvider('builtin');
      setPowPayload(null);
      setActiveCaptchaMode('slider');
      setSlider(null);
      resetSlider();
      setCaptchaState('disabled');
      return;
    }
    if (response.provider === 'cap') {
      if (!response.cap?.challenge_id || !response.cap.api_endpoint || !response.cap.wasm_url || !response.cap.hashwx_url) {
        throw new Error(t('login.captchaUnavailable'));
      }
      setActiveCaptchaProvider('cap');
      capVerifyChallengeRef.current = '';
      setCapChallenge(response.cap);
      setChallenge(null);
      setPowPayload(null);
      setSlider(null);
      resetSlider();
      captchaRetryFailuresRef.current = 0;
      setCaptchaState('ready');
      return;
    }
    if (response.provider && response.provider !== 'builtin') {
      throw new Error(t('login.captchaUnavailable'));
    }
    setActiveCaptchaProvider('builtin');
    setCapChallenge(null);
    capVerifyChallengeRef.current = '';
    const nextMode = resolveCAPTCHAMode(activeOptions, response.mode);
    const sliderMode = nextMode === 'slider';
    const needsPow = loginCAPTCHARequiresPow(activeOptions, nextMode, response);
    if (needsPow && !response.challenge) {
      throw new Error(t('login.captchaUnavailable'));
    }
    if (sliderMode && !response.slider) {
      throw new Error(t('login.captchaUnavailable'));
    }
    if (response.slider) {
      await preloadCaptchaImages(response.slider, signal);
    }
    if (signal?.aborted) {
      throw requestAbortError();
    }
    setActiveCaptchaMode(nextMode);
    setChallenge(response.challenge ?? null);
    setPowPayload(null);
    setSlider(response.slider ?? null);
    resetSlider();
    captchaRetryFailuresRef.current = 0;
    setCaptchaState('ready');
  }, [resetSlider, t]);

  const refreshCaptcha = useCallback(async (clearFeedback = true, requestedUsername = normalizeLoginUsername(usernameRef.current)) => {
    if (captchaRefreshTimerRef.current != null) {
      window.clearTimeout(captchaRefreshTimerRef.current);
      captchaRefreshTimerRef.current = null;
    }
    if (captchaCloseTimerRef.current != null) {
      window.clearTimeout(captchaCloseTimerRef.current);
      captchaCloseTimerRef.current = null;
    }
    if (!isLoginUsernameReady(requestedUsername) || normalizeLoginUsername(usernameRef.current) !== requestedUsername) {
      return;
    }
    captchaVerifyControllerRef.current?.abort();
    captchaVerifyControllerRef.current = null;
    captchaVerifySequenceRef.current += 1;
    const sequence = ++captchaIssueSequenceRef.current;
    const controller = new AbortController();
    captchaIssueControllerRef.current?.abort();
    captchaIssueControllerRef.current = controller;
    captchaPowControllerRef.current?.abort();
    captchaPowControllerRef.current = null;
    if (options && !options.captcha.enabled) {
      setCaptchaState('disabled');
      setChallenge(null);
      setCapChallenge(null);
      setPowPayload(null);
      setSlider(null);
      resetSlider();
      return;
    }
    setCapChallenge(null);
    capVerifyChallengeRef.current = '';
    if (options?.captcha.provider === 'cap') {
      setCaptchaReceipt(null);
    }
    resetSliderMotion();
    setCaptchaSuccessHeight(0);
    setCaptchaState('loading');
    if (clearFeedback) {
      setError('');
    }
    try {
      const response = await fetchLoginCaptcha(mobileCaptcha && options?.captcha.provider !== 'cap' ? 'pow' : undefined, controller.signal);
      if (controller.signal.aborted || sequence !== captchaIssueSequenceRef.current) {
        return;
      }
      captchaUsernameRef.current = requestedUsername;
      await applyCaptchaResponse(response, options, controller.signal);
      if (controller.signal.aborted || sequence !== captchaIssueSequenceRef.current || normalizeLoginUsername(usernameRef.current) !== requestedUsername) {
        return;
      }
    } catch (err) {
      if (isRequestAbort(err) || sequence !== captchaIssueSequenceRef.current) {
        return;
      }
      if (captchaUsernameRef.current === requestedUsername) {
        captchaUsernameRef.current = '';
      }
      // Do not mount the previous puzzle again while a manual retry is pending.
      setSlider(null);
      setCaptchaState('error');
      setError(err instanceof Error ? err.message : t('login.captchaUnavailable'));
    } finally {
      if (captchaIssueControllerRef.current === controller) {
        captchaIssueControllerRef.current = null;
      }
    }
  }, [applyCaptchaResponse, mobileCaptcha, options, resetSlider, resetSliderMotion, t]);

  useEffect(() => {
    if (load.status === 'offline') setCaptchaState('error');
    if (!options) return;
    let active = true;
    // Discover passkey support once after configuration succeeds; a slow
    // discovery response must not delay password login or trigger another GET.
    void fetchPasskeyOptions()
      .then((passkeyOptions) => {
        if (active) setPasskeyEnabled(passkeyOptions.enabled === true && isPasskeySupported());
      })
      .catch(() => { if (active) setPasskeyEnabled(false); });
    if (!options.captcha.enabled) {
      setChallenge(null);
      setCapChallenge(null);
      setPowPayload(null);
      setSlider(null);
      resetSlider();
      setCaptchaState('disabled');
    }
    return () => { active = false; };
  }, [load.status, options, resetSlider]);

  useEffect(() => {
    return () => {
      captchaIssueControllerRef.current?.abort();
      captchaIssueSequenceRef.current += 1;
      if (navigateTimerRef.current != null) {
        window.clearTimeout(navigateTimerRef.current);
        navigateTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!options?.captcha.enabled) {
      return undefined;
    }
    const requestedUsername = normalizeLoginUsername(username);
    cancelCaptchaWork(true);
    if (!isLoginUsernameReady(requestedUsername)) {
      setCaptchaState('ready');
      return undefined;
    }
    setCaptchaState('loading');
    captchaUsernameTimerRef.current = window.setTimeout(() => {
      captchaUsernameTimerRef.current = null;
      void refreshCaptcha(true, requestedUsername);
    }, CAPTCHA_USERNAME_DEBOUNCE_MS);
    return () => cancelCaptchaWork(true);
  }, [cancelCaptchaWork, mobileCaptcha, options?.captcha.enabled, refreshCaptcha, username]);

  useEffect(() => () => cancelCaptchaWork(true), [cancelCaptchaWork]);

  useEffect(() => {
    const currentUsername = normalizeLoginUsername(username);
    if (activeCaptchaProvider === 'cap' || !options?.captcha.enabled || !challenge || !isLoginUsernameReady(currentUsername) || captchaUsernameRef.current !== currentUsername || !loginCAPTCHARequiresPow(options, activeCaptchaMode)) {
      return undefined;
    }
    const currentChallenge = challenge;
    const currentMode = activeCaptchaMode;
    const controller = new AbortController();
    captchaPowControllerRef.current?.abort();
    captchaPowControllerRef.current = controller;
    async function solvePow() {
      try {
        setCaptchaState('solving');
        const number = await solveSHA256(currentChallenge.salt, currentChallenge.challenge, currentChallenge.max_number, controller.signal);
        if (controller.signal.aborted || captchaUsernameRef.current !== normalizeLoginUsername(usernameRef.current)) {
          return;
        }
        setPowPayload({
          mode: currentMode,
          algorithm: currentChallenge.algorithm,
          challenge: currentChallenge.challenge,
          number,
          salt: currentChallenge.salt,
          signature: currentChallenge.signature,
        });
        setCaptchaState('ready');
      } catch (err) {
        if (!isRequestAbort(err) && !controller.signal.aborted) {
          setCaptchaState('error');
          setError(err instanceof Error ? err.message : t('login.captchaUnavailable'));
        }
      }
    }
    solvePow();
    return () => {
      controller.abort();
      if (captchaPowControllerRef.current === controller) {
        captchaPowControllerRef.current = null;
      }
    };
  }, [activeCaptchaMode, activeCaptchaProvider, challenge, options, t, username]);

  useEffect(() => {
    if (!options?.captcha.enabled || captchaState === 'loading' || captchaState === 'checking' || captchaState === 'invalid' || captchaState === 'error' || captchaState === 'disabled') {
      return;
    }
    if (activeCaptchaProvider === 'cap') {
      if (captchaState !== 'verified') setCaptchaState('ready');
      return;
    }
    if ((!loginCAPTCHARequiresPow(options, activeCaptchaMode) || powPayload) && (activeCaptchaMode !== 'slider' || sliderDone)) {
      setCaptchaState('verified');
    } else if (captchaState !== 'solving') {
      setCaptchaState('ready');
    }
  }, [activeCaptchaMode, activeCaptchaProvider, captchaState, options, powPayload, sliderDone]);

  const background = options?.background;
  const rawBackgroundURL = background?.enabled ? background.url.trim() : '';
  const safeBackgroundURL = useMemo(() => cssURL(rawBackgroundURL), [rawBackgroundURL]);
  const backgroundKind = useMemo(() => resolveBackgroundKind(background?.type, safeBackgroundURL), [background?.type, safeBackgroundURL]);
  const prefersReducedMotion = usePrefersReducedMotion();
  const handleCapSolve = useCallback(async (capToken: string) => {
    if (!capChallenge || activeCaptchaProvider !== 'cap') return;
    if (capVerifyChallengeRef.current === capChallenge.challenge_id) return;
    const requestUsername = normalizeLoginUsername(usernameRef.current);
    if (!isLoginUsernameReady(requestUsername) || captchaUsernameRef.current !== requestUsername) return;
    const sequence = ++captchaVerifySequenceRef.current;
    const challengeID = capChallenge.challenge_id;
    capVerifyChallengeRef.current = challengeID;
    const controller = new AbortController();
    captchaVerifyControllerRef.current?.abort();
    captchaVerifyControllerRef.current = controller;
    setCaptchaState('checking');
    setError('');
    try {
      const result = await verifyLoginCaptcha({
        provider: 'cap',
        mode: 'cap',
        challenge_id: challengeID,
        token: capToken,
        username: requestUsername,
      }, controller.signal);
      if (controller.signal.aborted || sequence !== captchaVerifySequenceRef.current
        || capChallenge.challenge_id !== challengeID
        || requestUsername !== normalizeLoginUsername(usernameRef.current)
        || requestUsername !== captchaUsernameRef.current) return;
      if (!result.valid || !result.receipt) throw new Error('Cap verification rejected');
      setCaptchaSuccessHeight(captchaContentRef.current?.getBoundingClientRect().height ?? 0);
      setCaptchaReceipt(result.receipt);
      setCaptchaState('verified');
      setError('');
      if (captchaCloseTimerRef.current != null) window.clearTimeout(captchaCloseTimerRef.current);
      captchaCloseTimerRef.current = window.setTimeout(() => setCaptchaModalOpen(false), 1100);
    } catch (err) {
      if (isRequestAbort(err) || sequence !== captchaVerifySequenceRef.current || controller.signal.aborted) return;
      setCaptchaReceipt(null);
      setCaptchaState('invalid');
      setError('');
      scheduleCaptchaRefresh();
    } finally {
      if (captchaVerifyControllerRef.current === controller) captchaVerifyControllerRef.current = null;
    }
  }, [activeCaptchaProvider, capChallenge]);
  const handleCapError = useCallback(() => {
    setCaptchaState('error');
    setError(t('login.captchaUnavailable'));
  }, [t]);
  const showBackgroundVideo = Boolean(safeBackgroundURL && backgroundKind === 'video');
  const showBackgroundImage = Boolean(safeBackgroundURL && backgroundKind === 'image');
  const branding = options?.branding;
  const copyrightText = String(branding?.copyright ?? '').trim();
  const showProductVersion = branding?.show_version !== false && Boolean(branding?.product_version);
  const productVersion = String(branding?.product_version ?? '').trim();

  useEffect(() => {
    const video = backgroundVideoRef.current;
    if (!video || !prefersReducedMotion) {
      return undefined;
    }
    const showFirstFrame = () => {
      video.pause();
      video.currentTime = 0;
    };
    showFirstFrame();
    video.addEventListener('loadedmetadata', showFirstFrame);
    return () => video.removeEventListener('loadedmetadata', showFirstFrame);
  }, [safeBackgroundURL, prefersReducedMotion]);

  function completeLogin(method: LoginMethod) {
    setSuccess(method);
    toast.success(t('login.success'));
    if (navigateTimerRef.current != null) {
      window.clearTimeout(navigateTimerRef.current);
    }
    navigateTimerRef.current = window.setTimeout(() => {
      navigateTimerRef.current = null;
      navigate(from, { replace: true });
    }, 220);
  }

  // Let a just-closed verification dialog release focus before revealing the code field.
  useEffect(() => {
    if (requires2FA) document.getElementById('login-totp')?.focus();
  }, [requires2FA]);

  function showCodeError(message: string) {
    setInvalidField('totp');
    setError(message);
    const input = document.querySelector<HTMLInputElement>('#login-totp');
    input?.focus();
    input?.select();
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!options || loading) return;
    setError('');
    setInvalidField(null);
    try {
      const submittedUsername = normalizeLoginUsername(username);
      const usernameIssue = usernameValidationError(submittedUsername);
      if (usernameIssue) {
        setInvalidField('username');
        requestAnimationFrame(() => document.getElementById('login-username')?.focus());
        setError(usernameIssue === 'whitespace'
          ? localizedLoginText(t, 'login.usernameWhitespace', 'Username must not contain whitespace or invisible characters. Re-enter it without them.')
          : localizedLoginText(t, usernameIssue === 'required' ? 'login.usernameRequired' : 'login.usernameInvalid', 'Enter a valid username.'));
        return;
      }
      if (!password) {
        setInvalidField('password');
        requestAnimationFrame(() => document.getElementById('login-password')?.focus());
        setError(t('login.passwordRequired'));
        return;
      }
      if (requires2FA && !/^\d{6}$/.test(totpCode)) {
        showCodeError(t('login.totpRequired'));
        return;
      }
      if (options.captcha.enabled && (captchaState !== 'verified' || captchaUsernameRef.current !== submittedUsername)) {
        if (!captchaBusy && (activeCaptchaProvider === 'cap' || activeCaptchaMode === 'slider')) {
          void openCaptchaModal();
        }
        setError(localizedLoginText(t, 'login.captchaRequired', 'Complete browser verification first.'));
        return;
      }
      setPending('password');
      const captcha = await buildLoginCaptchaIfNeeded({
        options,
        challenge,
        powPayload,
        activeCaptchaMode,
        activeCaptchaProvider,
        capChallenge,
        slider,
        sliderPayload,
        captchaReceipt,
        setCaptchaState,
        notReadyMessage: localizedLoginText(t, 'login.captchaRequired', 'Complete browser verification first.'),
      });
      if (captcha) {
        captcha.username = submittedUsername;
      }
      await login(submittedUsername, password, totpCode || undefined, captcha);
      completeLogin('password');
    } catch (err) {
      // A late response must not reopen the previous account's verification step.
      if (usernameRef.current !== username) return;
      if (err instanceof APIRequestError && err.code === 'TWO_FA_REQUIRED') {
        setCaptchaModalOpen(false);
        setRequires2FA(true);
        await refreshCaptcha(false);
        return;
      }
      if (err instanceof APIRequestError && err.code === 'INVALID_CAPTCHA') {
        const message = t('login.captchaInvalid');
        setError(message);
        await refreshCaptcha(false);
        if (usernameRef.current === username) setCaptchaModalOpen(true);
        return;
      }
      const message = loginErrorMessage(err, t);
      if (err instanceof APIRequestError && err.code === 'INVALID_TWO_FA_CODE') {
        showCodeError(message);
      } else {
        setError(message);
      }
      if (options?.captcha.enabled) {
        await refreshCaptcha(false);
      }
    } finally {
      setPending(null);
    }
  }

  async function handlePasskeyLogin() {
    if (!options || loading) return;
    setError('');
    setInvalidField(null);
    const submittedUsername = normalizeLoginUsername(username);
    const usernameIssue = usernameValidationError(submittedUsername);
    if (usernameIssue) {
      setInvalidField('username');
      requestAnimationFrame(() => document.getElementById('login-username')?.focus());
      setError(usernameIssue === 'whitespace'
        ? localizedLoginText(t, 'login.usernameWhitespace', 'Username must not contain whitespace or invisible characters. Re-enter it without them.')
        : localizedLoginText(t, usernameIssue === 'required' ? 'login.usernameRequired' : 'login.usernameInvalid', 'Enter a valid username.'));
      return;
    }
    setPending('passkey');
    try {
      const begin = await beginPasskeyLogin(submittedUsername);
      const assertion = await navigator.credentials.get({
        publicKey: parsePasskeyRequestOptions(begin.publicKey),
      }) as PublicKeyCredential | null;
      if (!assertion) {
        setError(t('login.passkeyCancelled'));
        return;
      }
      await finishPasskeyLogin(submittedUsername, begin.session_token, passkeyCredentialToJSON(assertion));
      completeLogin('passkey');
    } catch (err) {
      if (usernameRef.current !== username) return;
      if (isPasskeyCancellation(err)) {
        setError(t('login.passkeyCancelled'));
      } else if (err instanceof APIRequestError && err.code === 'INVALID_CREDENTIALS') {
        setError(t('login.invalidCredentials'));
      } else if (err instanceof APIRequestError && err.code === 'PASSKEY_DISABLED') {
        setPasskeyEnabled(false);
        setError(t('login.passkeyUnavailable'));
      } else if (err instanceof Error && (err.name === 'NotSupportedError' || err.name === 'SecurityError')) {
        setError(t('login.passkeyUnavailable'));
      } else {
        setError(t('login.passkeyFailed'));
      }
    } finally {
      setPending(null);
    }
  }

  function handlePointerDown(event: PointerEvent<HTMLElement>) {
    if (!slider || !sliderInteractive) {
      return;
    }
    const thumb = event.target instanceof Element && event.target.closest('.auth-slider-thumb');
    if (!thumb || dragRef.current) return;
    if (captchaRefreshTimerRef.current != null) {
      window.clearTimeout(captchaRefreshTimerRef.current);
      captchaRefreshTimerRef.current = null;
    }
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    setError('');
    setSliderDragging(true);
    setSliderDone(false);
    setSliderPayload(null);
    setCaptchaReceipt(null);
    setLastSliderDragMs(null);
    setCaptchaState('ready');
    // The fixed track does not move during a drag. Measure before any animation
    // updates, and keep the non-visual trace out of React's render cycle.
    const bounds = event.currentTarget.getBoundingClientRect();
    const renderedTravel = bounds.width - thumb.getBoundingClientRect().width;
    const travel = getSliderLayoutTravel(slider);
    dragRef.current = {
      pointerId: event.pointerId, originX: event.clientX, startX: sliderX, startedAt: performance.now(),
      bounds, scale: renderedTravel > 0 && travel > 0 ? travel / renderedTravel : 1,
      points: [sliderTrackPoint(event, bounds, sliderX, 'down', 0)],
    };
  }

  function handlePointerMove(event: PointerEvent<HTMLElement>) {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId || !slider) {
      return;
    }
    const nextX = sliderDragPosition(event.clientX, drag, slider);
    setSliderX(nextX);
    const elapsed = performance.now() - drag.startedAt;
    if (drag.points.length >= 90) drag.points.shift();
    drag.points.push(sliderTrackPoint(event, drag.bounds, nextX, 'move', elapsed));
  }

  function cancelSliderDrag(event: PointerEvent<HTMLElement>) {
    if (dragRef.current?.pointerId === event.pointerId) resetSliderMotion();
  }

  async function verifySliderPosition(visualX: number, dragMs: number, currentSlider: LoginSliderCAPTCHAChallenge, track: SliderDrag['points'] = []) {
    if (visualX <= 0) {
      setCaptchaState('invalid');
      setError('');
      scheduleCaptchaRefresh();
      return;
    }
    const serverX = toServerSliderX(visualX, currentSlider);
    const sequence = ++captchaVerifySequenceRef.current;
    const requestUsername = normalizeLoginUsername(username);
    if (!isLoginUsernameReady(requestUsername) || captchaUsernameRef.current !== requestUsername) {
      setCaptchaState('error');
      setError(localizedLoginText(t, 'login.captchaUnavailable', 'Verification is unavailable. Please try again.'));
      return;
    }
    const controller = new AbortController();
    captchaVerifyControllerRef.current?.abort();
    captchaVerifyControllerRef.current = controller;
    setCaptchaState('checking');
    try {
      const nextSliderPayload = { token: currentSlider.token, x: serverX, drag_ms: dragMs, track: serializeSliderTrack(track, currentSlider, visualX, dragMs) };
      const verifyPayload: LoginCAPTCHAPayload = { mode: 'slider', username: requestUsername, slider: nextSliderPayload };
      if (loginCAPTCHARequiresPow(options, 'slider') && powPayload) {
        Object.assign(verifyPayload, powPayload, { mode: 'slider' });
      }
      const verification = await verifyLoginCaptcha(verifyPayload, controller.signal);
      if (controller.signal.aborted || sequence !== captchaVerifySequenceRef.current || slider?.token !== currentSlider.token || requestUsername !== normalizeLoginUsername(usernameRef.current) || requestUsername !== captchaUsernameRef.current) {
        return;
      }
      setCaptchaSuccessHeight(captchaContentRef.current?.getBoundingClientRect().height ?? 0);
      setSliderPayload(nextSliderPayload);
      setCaptchaReceipt(verification.receipt);
      setSliderDone(true);
      setCaptchaState('verified');
      setError('');
      if (captchaCloseTimerRef.current != null) {
        window.clearTimeout(captchaCloseTimerRef.current);
      }
      captchaCloseTimerRef.current = window.setTimeout(() => setCaptchaModalOpen(false), 1100);
    } catch (err) {
      if (isRequestAbort(err) || sequence !== captchaVerifySequenceRef.current || slider?.token !== currentSlider.token) {
        return;
      }
      setSliderPayload(null);
      setCaptchaReceipt(null);
      setSliderDone(false);
      setCaptchaState('invalid');
      setError('');
      scheduleCaptchaRefresh();
    } finally {
      if (captchaVerifyControllerRef.current === controller) {
        captchaVerifyControllerRef.current = null;
      }
    }
  }

  async function handlePointerUp(event: PointerEvent<HTMLElement>) {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId || !slider) {
      return;
    }
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    const currentSlider = slider;
    const finalVisualX = sliderDragPosition(event.clientX, drag, currentSlider);
    const elapsed = Math.max(0, Math.round(performance.now() - drag.startedAt));
    setLastSliderDragMs(elapsed);
    drag.points.push(sliderTrackPoint(event, drag.bounds, finalVisualX, 'up', elapsed));
    dragRef.current = null;
    setSliderDragging(false);
    setSliderX(0);
    setSliderDone(false);
    setSliderPayload(null);
    setCaptchaReceipt(null);
    await verifySliderPosition(finalVisualX, elapsed, currentSlider, drag.points);
  }

  function handleSliderKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (!slider || !sliderInteractive || dragRef.current) {
      return;
    }
    const trackWidth = getSliderLayoutTravel(slider);
    const coarseStep = Math.max(10, Math.round(trackWidth / 10));
    switch (event.key) {
      case 'ArrowLeft':
      case 'ArrowDown':
        event.preventDefault();
        setSliderX((x) => Math.max(0, x - 1));
        break;
      case 'ArrowRight':
      case 'ArrowUp':
        event.preventDefault();
        setSliderX((x) => Math.min(trackWidth, x + 1));
        break;
      case 'Home':
        event.preventDefault();
        setSliderX(0);
        break;
      case 'End':
        event.preventDefault();
        setSliderX(trackWidth);
        break;
      case 'PageUp':
        event.preventDefault();
        setSliderX((x) => Math.min(trackWidth, x + coarseStep));
        break;
      case 'PageDown':
        event.preventDefault();
        setSliderX((x) => Math.max(0, x - coarseStep));
        break;
      case 'Enter':
      case ' ':
        event.preventDefault();
        void verifySliderPosition(sliderX, slider.min_drag_ms, slider);
        break;
    }
  }

  function scheduleCaptchaRefresh() {
    if (captchaRefreshTimerRef.current != null) {
      window.clearTimeout(captchaRefreshTimerRef.current);
      captchaRefreshTimerRef.current = null;
    }
    if (captchaRetryFailuresRef.current >= CAPTCHA_RETRY_MAX_FAILURES) {
      setCaptchaState('error');
      setError(localizedLoginText(t, 'login.captchaUnavailable', 'Verification is unavailable. Please try again.'));
      return;
    }
    const delay = Math.min(CAPTCHA_RETRY_DELAY_MS * (1 << captchaRetryFailuresRef.current), CAPTCHA_RETRY_MAX_DELAY_MS);
    captchaRetryFailuresRef.current += 1;
    captchaRefreshTimerRef.current = window.setTimeout(() => {
      captchaRefreshTimerRef.current = null;
      void refreshCaptcha();
    }, delay);
  }

  const closeCaptchaModal = useCallback(() => {
    cancelCaptchaWork(true);
    setCaptchaModalOpen(false);
    setCaptchaState(options?.captcha.enabled ? 'ready' : 'disabled');
  }, [cancelCaptchaWork, options?.captcha.enabled]);

  if (sessionRedirect) {
    return <Navigate to={from} replace />;
  }

  async function openCaptchaModal() {
    if (captchaState === 'verified') {
      return;
    }
    if (!options?.captcha.enabled) {
      return;
    }
    const requestedUsername = normalizeLoginUsername(usernameRef.current);
    if (!isLoginUsernameReady(requestedUsername)) {
      return;
    }
    setCaptchaModalOpen(true);
    const hasChallenge = activeCaptchaProvider === 'cap' ? capChallenge : activeCaptchaMode === 'slider' && slider;
    if (captchaState === 'error' || !hasChallenge) {
      await refreshCaptcha(true, requestedUsername);
    }
  }

  const sliderMode = activeCaptchaMode === 'slider';
  const progress = slider ? sliderProgress(sliderX, slider) : 0;
  const sliderClass = ['auth-slider', sliderDone ? 'auth-slider-done' : '', sliderDragging ? 'auth-slider-dragging' : ''].filter(Boolean).join(' ');
  const sliderCopy = captchaState === 'checking'
    ? t('login.sliderChecking')
    : captchaState === 'invalid'
      ? t('login.sliderInvalid')
      : sliderDone
        ? t('login.sliderReleasedWithTime', { seconds: formatSeconds(lastSliderDragMs) })
        : t('login.sliderHint');
  const sliderInteractive = captchaState === 'ready' && !loading;
  const captchaBusy = captchaState === 'loading' || captchaState === 'solving' || captchaState === 'checking';
  const captchaGateDisabled = loading || captchaBusy || captchaState === 'verified';
  const showChallenge = captchaState !== 'error';

  function captchaDescription() {
    if (captchaState === 'verified') return t('login.captchaWidgetVerified');
    if (captchaState === 'error') return t('login.captchaUnavailable');
    if (captchaState === 'loading') return t('login.captchaState.loading');
    if (activeCaptchaProvider === 'cap') return t('login.capVerifyAriaLabel');
    return sliderMode ? t('login.captchaWidgetHint') : t('login.powHint');
  }

  const captchaControls = captchaModalOpen && (
    <div className="auth-captcha-widget-foot">
      <span className="auth-captcha-widget-brand"><BrandLogo /> <strong>CheeseWAF</strong></span>
      <div>
        <button
          type="button"
          onClick={() => void refreshCaptcha()}
          aria-label={t('login.captchaRefresh')}
          autoFocus={captchaState === 'error'}
          aria-busy={captchaState === 'loading'}
          disabled={captchaState === 'checking' || captchaState === 'loading'}
        >
          <RefreshCcw size={15} />
        </button>
        <button type="button" onClick={closeCaptchaModal} aria-label={t('login.captchaModalClose')}>
          <X size={16} />
        </button>
      </div>
    </div>
  );

  const backgroundMedia = showBackgroundVideo ? (
    <video
      ref={backgroundVideoRef}
      className="auth-background-media"
      src={safeBackgroundURL}
      autoPlay={!prefersReducedMotion}
      muted
      loop={!prefersReducedMotion}
      playsInline
      preload={prefersReducedMotion ? 'metadata' : 'auto'}
      aria-hidden="true"
    />
  ) : showBackgroundImage ? (
    <div className="auth-background-media auth-background-image" style={{ backgroundImage: `url("${safeBackgroundURL}")` }} />
  ) : null;

  return (
    <LoginShell
      background={backgroundMedia}
      reducedMotion={prefersReducedMotion}
      pauseGlobe={captchaModalOpen}
      copyright={copyrightText}
      version={showProductVersion ? productVersion : undefined}
      loadMs={load.loadMs}
    >
      <form className="signin-form" aria-labelledby="signin-title" onSubmit={handleSubmit}>
        <LoginField name="username" value={username} onChange={handleFieldChange} invalid={invalidField === 'username' && Boolean(error)} />
        <LoginField name="password" value={password} onChange={handleFieldChange} invalid={invalidField === 'password' && Boolean(error)} />
        {requires2FA && (
          <LoginStep>
            <LoginField name="totp" value={totpCode} onChange={handleFieldChange} invalid={invalidField === 'totp' && Boolean(error)} />
          </LoginStep>
        )}
        {load.status === 'offline' && <LoginOptionsNotice failure={load} onRetry={retry} />}
        {options?.captcha.enabled && isLoginUsernameReady(username) && (
          <LoginStep>
            <button
              type="button"
              className={`auth-captcha-gate auth-captcha-state-${captchaState}`}
              ref={captchaGateRef}
              onClick={openCaptchaModal}
              aria-haspopup="dialog"
              aria-expanded={captchaModalOpen}
              aria-busy={captchaBusy}
              disabled={captchaGateDisabled}
            >
              <span className="auth-captcha-gate-main">
                <span className="auth-captcha-gate-icon" aria-hidden="true">
                  <ShieldCheck size={16} />
                </span>
                <span className="auth-captcha-gate-label" aria-live="polite">{t(`login.captchaState.${captchaState}`)}</span>
              </span>
            </button>
          </LoginStep>
        )}
        {error && <p id="login-error" className="form-error" role="alert">{error}</p>}
        {success && <p className="sr-only" role="status">{t('login.success')}</p>}
        <div className="signin-actions">
          <Button
            type="submit"
            ref={submitRef}
            aria-busy={pending === 'password'}
            loading={pending === 'password'}
            disabled={!options || loading}
            data-success={success === 'password'}
          >
            {success === 'password' ? (
              <><Check size={16} aria-hidden="true" />{t('login.signedIn')}</>
            ) : (
              <>{t('login.submit')}{pending !== 'password' && <ArrowRight size={16} aria-hidden="true" />}</>
            )}
          </Button>
          {passkeyEnabled && (
            <LoginStep>
              <span className="signin-divider">{t('login.or')}</span>
              <Button
                type="button"
                variant="outline"
                aria-busy={pending === 'passkey'}
                loading={pending === 'passkey'}
                disabled={!options || loading}
                data-success={success === 'passkey'}
                onClick={() => void handlePasskeyLogin()}
              >
                {success === 'passkey' ? (
                  <><Check size={16} aria-hidden="true" />{t('login.signedIn')}</>
                ) : (
                  <>{pending !== 'passkey' && <Fingerprint size={16} aria-hidden="true" />}{t('login.passkey')}</>
                )}
              </Button>
            </LoginStep>
          )}
        </div>
      </form>
      <Dialog
        open={captchaModalOpen}
        modal={false}
        onOpenChange={(open) => {
          if (!open) {
            closeCaptchaModal();
          } else {
            setCaptchaModalOpen(true);
          }
        }}
      >
        <DialogContent
          className="auth-captcha-modal w-[min(94vw,368px)] max-w-[min(94vw,368px)] gap-0 overflow-hidden border p-0 sm:rounded-xl"
          showCloseButton={false}
          onCloseAutoFocus={(event) => {
            // This dialog can also open on submit. Respect focus moved by an outside click.
            if (document.activeElement !== document.body) return;
            event.preventDefault();
            const gate = captchaGateRef.current;
            (gate?.disabled ? submitRef.current : gate)?.focus();
          }}
        >
          <div className={`auth-captcha-widget auth-captcha-state-${captchaState}`}>
            <div className="auth-captcha-widget-head">
              <div>
                <DialogTitle className="text-base font-semibold leading-none tracking-tight">
                  {t('login.captchaWidgetTitle')}
                </DialogTitle>
                <DialogDescription className="text-sm text-muted-foreground" aria-live="polite">
                  {captchaDescription()}
                </DialogDescription>
              </div>
            </div>
            {captchaState === 'verified' ? (
              <div
                className="auth-captcha-success-slot"
                style={captchaSuccessHeight > 0 ? { minHeight: `${captchaSuccessHeight}px` } : undefined}
              >
                <div className="auth-slider-success" role="status">
                  <ShieldCheck size={18} />
                  <span>{activeCaptchaProvider === 'cap' ? t('login.captchaWidgetVerified') : t('login.sliderReleasedWithTime', { seconds: formatSeconds(lastSliderDragMs) })}</span>
                </div>
              </div>
            ) : showChallenge && activeCaptchaProvider === 'cap' && capChallenge ? (
              <div ref={captchaContentRef} className="grid min-h-24 place-items-center gap-2 px-4 py-5">
                <CapLoginCaptcha
                  challenge={capChallenge}
                  locale={language}
                  onSolve={handleCapSolve}
                  onError={handleCapError}
                />
                {captchaControls}
              </div>
            ) : showChallenge && sliderMode && slider ? (
              <div ref={captchaContentRef} className={sliderClass} style={{ '--slider-width': `${slider.width}px` } as CSSProperties}>
                <div className="auth-slider-stage" aria-label={t('login.sliderImage')} role="img" style={{ aspectRatio: `${slider.width} / ${slider.height}` }}>
                  <img className="auth-slider-image" src={sliderImages.image} width={slider.width} height={slider.height} alt="" draggable={false} />
                  {slider.piece && (
                    <img
                      className="auth-slider-piece"
                      src={sliderImages.piece}
                      width={slider.piece_size}
                      height={slider.piece_size}
                      alt={t('login.sliderPiece')}
                      draggable={false}
                      style={{
                        transform: `translateX(${(sliderX / Math.max(1, slider.piece_size)) * 100}%)`,
                        top: `${(slider.target_y / slider.height) * 100}%`,
                        width: `${(slider.piece_size / slider.width) * 100}%`,
                        height: 'auto',
                      }}
                    />
                  )}
                  {(captchaState === 'invalid' || captchaState === 'checking') && (
                    <div className="auth-slider-stage-tip" role={captchaState === 'checking' ? 'status' : undefined}>
                      {captchaState === 'invalid'
                        ? t('login.sliderInvalidRefreshing')
                        : t('login.sliderChecking')}
                    </div>
                  )}
                </div>
                {captchaState === 'invalid' && (
                  <div className="auth-slider-feedback" aria-live="polite">
                    <div>
                      <strong>{sliderCopy}</strong>
                      <span>{t('login.sliderReloading')}</span>
                    </div>
                  </div>
                )}
                <div
                  className={sliderX > 0 ? 'auth-slider-track auth-slider-track-progress' : 'auth-slider-track'}
                  onPointerDown={handlePointerDown}
                  onPointerMove={handlePointerMove}
                  onPointerUp={handlePointerUp}
                  onPointerCancel={cancelSliderDrag}
                  onLostPointerCapture={cancelSliderDrag}
                >
                  <span className="auth-slider-fill" style={{ transform: `scaleX(${progress})` }} />
                  <span className="auth-slider-position" style={{ '--thumb-x': `${progress * 100}%` } as CSSProperties}>
                    <button
                      type="button"
                      className={sliderDone ? 'auth-slider-thumb auth-slider-thumb-done' : 'auth-slider-thumb'}
                      autoFocus
                      role="slider"
                      aria-valuemin={0}
                      aria-valuemax={getSliderLayoutTravel(slider)}
                      aria-valuenow={toServerSliderX(sliderX, slider)}
                      aria-label={t('login.sliderLabel')}
                      aria-disabled={!sliderInteractive}
                      onKeyDown={handleSliderKeyDown}
                    >
                      <MoveRight size={18} />
                    </button>
                  </span>
                  <span className={sliderDone ? 'auth-slider-copy auth-slider-copy-done' : 'auth-slider-copy'}>{sliderCopy}</span>
                </div>
                {captchaControls}
              </div>
            ) : captchaControls}
          </div>
        </DialogContent>
      </Dialog>
    </LoginShell>
  );
}

async function buildLoginCaptchaIfNeeded({
  options,
  challenge,
  powPayload,
  activeCaptchaMode,
  activeCaptchaProvider,
  capChallenge,
  slider,
  sliderPayload,
  captchaReceipt,
  setCaptchaState,
  notReadyMessage,
}: {
  options: LoginOptions | null;
  challenge: LoginCAPTCHAChallenge | null;
  powPayload: LoginCAPTCHAPayload | null;
  activeCaptchaMode: LoginCAPTCHAMode;
  activeCaptchaProvider: LoginCAPTCHAProvider;
  capChallenge: LoginCapCAPTCHAChallenge | null;
  slider: LoginSliderCAPTCHAChallenge | null;
  sliderPayload: LoginCAPTCHAPayload['slider'] | null;
  captchaReceipt: string | null;
  setCaptchaState: (state: CAPTCHAState) => void;
  notReadyMessage: string;
}): Promise<LoginCAPTCHAPayload | undefined> {
  if (!options?.captcha.enabled) {
    return undefined;
  }
  if (activeCaptchaProvider === 'cap') {
    if (!capChallenge || !captchaReceipt) throw new Error(notReadyMessage);
    return { provider: 'cap', mode: 'cap', receipt: captchaReceipt };
  }
  const sliderMode = activeCaptchaMode === 'slider';
  const needsPow = loginCAPTCHARequiresPow(options, activeCaptchaMode);
  const payload: LoginCAPTCHAPayload = { mode: activeCaptchaMode };
  if (needsPow) {
    if (!challenge) {
      throw new Error(notReadyMessage);
    }
    if (!powPayload) {
      setCaptchaState('solving');
      throw new Error(notReadyMessage);
    }
    Object.assign(payload, powPayload);
  }
  if (sliderMode) {
    if (!slider || !sliderPayload || !captchaReceipt) {
      throw new Error(notReadyMessage);
    }
    payload.receipt = captchaReceipt;
  }
  return payload;
}

async function solveSHA256(salt: string, target: string, maxNumber: number, signal?: AbortSignal) {
  for (let number = 0; number <= maxNumber; number += 1) {
    throwIfAborted(signal);
    const hash = await sha256Hex(`${salt}${number}`);
    throwIfAborted(signal);
    if (hash === target) {
      return number;
    }
    if (number > 0 && number % 256 === 0) {
      await yieldToBrowser(signal);
    }
  }
  throw new Error('captcha challenge could not be solved');
}

async function sha256Hex(value: string) {
  if (!crypto.subtle) {
    return sha256HexFallback(value);
  }
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function sha256HexFallback(value: string) {
  const bytes = new TextEncoder().encode(value);
  const bitLength = bytes.length * 8;
  const paddedLength = (((bytes.length + 9 + 63) >> 6) << 6);
  const data = new Uint8Array(paddedLength);
  data.set(bytes);
  data[bytes.length] = 0x80;
  const view = new DataView(data.buffer);
  view.setUint32(paddedLength - 4, bitLength, false);

  const hash = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];
  const k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const w = new Array<number>(64);

  for (let offset = 0; offset < data.length; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = hash;
    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + k[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    hash[0] = (hash[0] + a) >>> 0;
    hash[1] = (hash[1] + b) >>> 0;
    hash[2] = (hash[2] + c) >>> 0;
    hash[3] = (hash[3] + d) >>> 0;
    hash[4] = (hash[4] + e) >>> 0;
    hash[5] = (hash[5] + f) >>> 0;
    hash[6] = (hash[6] + g) >>> 0;
    hash[7] = (hash[7] + h) >>> 0;
  }
  return hash.map((item) => item.toString(16).padStart(8, '0')).join('');
}

function rotr(value: number, bits: number) {
  return (value >>> bits) | (value << (32 - bits));
}

function resolveCAPTCHAMode(options: LoginOptions | null, responseMode?: string): LoginCAPTCHAMode {
  return String(responseMode || options?.captcha.mode || 'slider').toLowerCase() === 'pow' ? 'pow' : 'slider';
}

function loginCAPTCHARequiresPow(options: LoginOptions | null, mode?: LoginCAPTCHAMode, response?: LoginCAPTCHAResponse) {
  const resolvedMode = mode ?? resolveCAPTCHAMode(options, response?.mode);
  if (resolvedMode !== 'slider') {
    return true;
  }
  return Boolean(options?.captcha.slider?.pow_enabled || response?.challenge);
}

function useMobileCaptchaMode() {
  const query = '(max-width: 640px), (pointer: coarse)';
  const [matches, setMatches] = useState(() => (typeof window !== 'undefined' ? window.matchMedia(query).matches : false));
  useEffect(() => {
    if (typeof window === 'undefined') {
      return undefined;
    }
    const media = window.matchMedia(query);
    const handleChange = () => setMatches(media.matches);
    handleChange();
    media.addEventListener('change', handleChange);
    return () => media.removeEventListener('change', handleChange);
  }, []);
  return matches;
}

function usePrefersReducedMotion() {
  const query = '(prefers-reduced-motion: reduce)';
  const [matches, setMatches] = useState(() => (typeof window !== 'undefined' ? window.matchMedia(query).matches : false));
  useEffect(() => {
    if (typeof window === 'undefined') {
      return undefined;
    }
    const media = window.matchMedia(query);
    const handleChange = () => setMatches(media.matches);
    handleChange();
    media.addEventListener('change', handleChange);
    return () => media.removeEventListener('change', handleChange);
  }, []);
  return matches;
}

function clamp(value: number, min: number, max: number) {
  return Math.max(min, Math.min(max, value));
}

function formatSeconds(milliseconds: number | null) {
  return ((milliseconds ?? 0) / 1000).toFixed(2);
}

function getSliderLayoutTravel(slider: LoginSliderCAPTCHAChallenge) {
  return slider.track_width || Math.max(0, slider.width - slider.piece_size);
}

function sliderDragPosition(clientX: number, drag: SliderDrag, slider: LoginSliderCAPTCHAChallenge) {
  const delta = (clientX - drag.originX) * drag.scale;
  return Math.round(clamp(drag.startX + delta, 0, getSliderLayoutTravel(slider)));
}

function sliderProgress(value: number, slider: LoginSliderCAPTCHAChallenge) {
  const travel = getSliderLayoutTravel(slider);
  return travel > 0 ? clamp(value / travel, 0, 1) : 0;
}

function toServerSliderX(visualX: number, slider: LoginSliderCAPTCHAChallenge) {
  const serverTravel = getSliderLayoutTravel(slider);
  if (serverTravel <= 0) {
    return Math.round(clamp(visualX, 0, serverTravel));
  }
  return Math.round(clamp(visualX, 0, serverTravel));
}

function sliderTrackPoint(
  event: PointerEvent<HTMLElement>,
  rect: DOMRect,
  sliderX: number,
  type: 'down' | 'move' | 'up',
  elapsedMs: number,
) {
  return {
    x: Math.round(sliderX),
    y: Math.round(Number.isFinite(rect.height) && rect.height > 0 ? event.clientY - rect.top : 0),
    t: Math.max(0, Math.round(elapsedMs)),
    type,
  };
}

function serializeSliderTrack(
  points: SliderDrag['points'],
  slider: LoginSliderCAPTCHAChallenge,
  finalVisualX: number,
  dragMs: number,
) {
  const normalized = points.slice(-96).map((point) => ({
    ...point,
    x: toServerSliderX(point.x, slider),
    y: Math.round(point.y),
    t: Math.max(0, Math.round(point.t)),
  }));
  if (normalized.length === 0) {
    normalized.push({ x: 0, y: 0, t: 0, type: 'down' });
  }
  const first = normalized[0];
  if (first.type !== 'down') {
    normalized.unshift({ x: 0, y: first.y || 0, t: 0, type: 'down' });
  }
  const last = normalized[normalized.length - 1];
  const finalX = toServerSliderX(finalVisualX, slider);
  if (last.type !== 'up') {
    normalized.push({ x: finalX, y: last.y || 0, t: Math.max(0, Math.round(dragMs)), type: 'up' });
  } else {
    normalized[normalized.length - 1] = { ...last, x: finalX, t: Math.max(0, Math.round(dragMs)), type: 'up' };
  }
  return JSON.stringify(normalized);
}

function loginErrorMessage(error: unknown, t: TFunction) {
  if (error instanceof APIRequestError) {
    switch (error.code) {
      case 'INVALID_CREDENTIALS':
        return t('login.invalidCredentials');
      case 'INVALID_TWO_FA_CODE':
        return t('login.invalidTotp');
      case 'REQUEST_TIMEOUT':
        return t('login.requestTimeout');
      case 'NETWORK_ERROR':
        return t('login.networkError');
      default:
        return error.message || t('login.failed');
    }
  }
  return error instanceof Error ? error.message : t('login.failed');
}

function resolveBackgroundKind(type: string | undefined, url: string) {
  const normalized = String(type || 'auto').toLowerCase();
  if (normalized === 'image' || normalized === 'video') {
    return normalized;
  }
  return /\.(mp4|webm|ogg|mov)(?:[?#].*)?$/i.test(url) ? 'video' : 'image';
}

function cssURL(value: string) {
  const trimmed = String(value ?? '').trim();
  if (!trimmed) {
    return '';
  }
  // Block CSS escape / injection sequences and non-URL values.
  if (/[);{}]/.test(trimmed)) {
    return '';
  }
  if (!/^(https?:\/\/|\/|data:image\/(?:png|jpe?g|gif|webp|avif))/i.test(trimmed)) {
    return '';
  }
  return trimmed.replace(/["\\\n\r]/g, '');
}

function normalizeLoginOptions(value: LoginOptions | null | undefined): LoginOptions {
  return {
    captcha: {
      enabled: value?.captcha?.enabled ?? true,
      provider: value?.captcha?.provider === 'cap' ? 'cap' : 'builtin',
      mode: value?.captcha?.mode || 'slider',
      algorithm: value?.captcha?.algorithm ?? 'SHA-256',
      max_number: value?.captcha?.max_number ?? 75000,
      slider: value?.captcha?.slider ?? {
        width: 320,
        height: 150,
        piece_size: 42,
        tolerance: 6,
        min_drag_ms: 450,
        pow_enabled: false,
        pow_max_number: 12000,
      },
    },
    background: {
      enabled: value?.background?.enabled ?? false,
      type: value?.background?.type || 'auto',
      url: value?.background?.url || '',
    },
    branding: {
      copyright: String(value?.branding?.copyright ?? '').trim(),
      show_version: value?.branding?.show_version !== false,
      product_version: String(value?.branding?.product_version ?? '').trim(),
    },
  };
}

function requestAbortError() {
  return new DOMException('Request aborted', 'AbortError');
}

function throwIfAborted(signal?: AbortSignal) {
  if (signal?.aborted) {
    throw requestAbortError();
  }
}

function yieldToBrowser(signal?: AbortSignal) {
  throwIfAborted(signal);
  return new Promise<void>((resolve, reject) => {
    const timer = window.setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, 0);
    const onAbort = () => {
      window.clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      reject(requestAbortError());
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function normalizeLoginUsername(value: string) {
  return value;
}

function isLoginUsernameReady(value: string) {
  return isCanonicalUsername(value);
}

function localizedLoginText(t: TFunction, key: string, fallback: string) {
  const value = String(t(key));
  return value === key ? fallback : value;
}

function safeCaptchaImageSource(value: string | undefined | null): string {
  if (!value) {
    return '';
  }
  return safeImageDataUri(value) || '';
}

async function preloadCaptchaImages(slider: LoginSliderCAPTCHAChallenge, signal?: AbortSignal) {
  const sources = [slider.image, slider.piece].map(safeCaptchaImageSource).filter((source): source is string => Boolean(source));
  await Promise.all(sources.map((source) => preloadImage(source, signal)));
}

function preloadImage(source: string, signal?: AbortSignal) {
  if (signal?.aborted) return Promise.reject(requestAbortError());
  return new Promise<void>((resolve, reject) => {
    const image = new Image();
    const cleanup = () => {
      signal?.removeEventListener('abort', onAbort);
      image.onload = null;
      image.onerror = null;
    };
    const onAbort = () => {
      cleanup();
      image.src = '';
      reject(requestAbortError());
    };
    image.onload = () => {
      cleanup();
      resolve();
    };
    image.onerror = () => {
      cleanup();
      reject(new Error('CAPTCHA image failed to load'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    image.src = source;
  });
}

function isRequestAbort(error: unknown) {
  return error instanceof DOMException && error.name === 'AbortError';
}
