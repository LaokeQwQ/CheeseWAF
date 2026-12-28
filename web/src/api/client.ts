import axios, { type AxiosResponse } from 'axios';
import type { CaptchaChallenge, CaptchaResponse, CaptchaType, CaptchaVerifyResult } from '../features/captcha/protocol';
import { queryClient } from '../queryClient';
import i18n from '../i18n';
import type { ACMEIssueRequest, ACMEIssueResponse, ACMEDNSProvider, AIApprovalList, AIApprovalRequest, AIConfig, AIEventsAnalysisResponse, AIModelConfig, AIModelInfo, AIProviderOpsResponse, AISelfLearningReport, AIUsageSnapshot, AIAssistantReply, AIAssistantTraceEvent, AIToolDefinition, AIToolExecution, APISecSummary, AttackAnalysis, AttackMapAggregateQuery, AttackMapAggregateResponse, AuditEntry, BlockPageConfig, BlockPagePreview, BlockTemplate, ClusterAnsiblePackage, ClusterAnsiblePlan, ClusterAuditList, ClusterBootstrapPlan, ClusterBootstrapPlanRequest, ClusterConfigVersionRecord, ClusterConsensusSnapshot, ClusterDeploymentCheckResponse, ClusterDeploymentRequest, ClusterDeploymentRunResult, ClusterDeploymentTask, ClusterDeploymentTaskList, ClusterJoinTokenCreateRequest, ClusterJoinTokenList, ClusterNodeCertificateRotateRequest, ClusterNodeCertificateRotateResponse, ClusterNodeList, ClusterRollingJob, ClusterRollingUpgradeRequest, ClusterStatus, ClusterTrafficPeersResponse, CreateManagementAPITokenRequest, CreateManagementAPITokenResponse, EdgeConfig, HealthStatus, IPAccessRule, IPReputationEntry, IPRulesResponse, LogQuery, LogResponse, LoginCAPTCHAPayload, LoginCAPTCHAResponse, LoginOptions, ManagementAPITokenList, PasskeyCredentialList, PasskeyOptions, PasskeyPublicKeyOptions, MapBoundaryResponse, MonitorSummary, NginxImportSite, Notification, NotificationFilter, NotificationList, ProtectionConfig, ReviewDecision, ReviewItem, ReviewQuery, ReviewResponse, Rule, RuntimeStats, ScheduledTask, Site, StorageCleanupResult, StorageStats, SystemConfig, ThreatIntelIndicator, ThreatIntelProvider, TOTPSetup, User, VersionInfo } from '../types/api';
import type { ScheduledTaskHistoryEntry, TimeSyncStatus } from '../types/api';
import type { OTAStatus } from '../types/api';
import { cacheAccount, clearAccount } from '../authProfile';

export const apiClient = axios.create({
  baseURL: '/api',
  timeout: 10_000,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
});

const AI_REQUEST_TIMEOUT_MS = 300_000;
// Cap siteverify permits a 30s server budget; leave room for its response.
const CAP_VERIFY_TIMEOUT_MS = 35_000;
/** Legacy key cleared on logout; sessions use HttpOnly cookies, not localStorage. */
const tokenStorageKey = 'cheesewaf-token';
const authFlagKey = 'cheesewaf-authed';
const csrfCookieName = 'cheesewaf_csrf';
const csrfHeaderName = 'X-CSRF-Token';
const legacySetupTokenStorageKey = 'cheesewaf-setup-token';
const sessionRefreshThrottleKey = 'cheesewaf-last-refresh';
const sessionRefreshThrottleMs = 10 * 60_000;
const setupTokenHeaderName = 'X-CheeseWAF-Setup-Token';
let refreshPromise: Promise<void> | null = null;
let authGeneration = 0;
let authRedirectScheduled = false;
let authRedirectLocationForTest: AuthRedirectLocation | null = null;
let cachedCSRF = '';
let setupTokenValue = '';

type AuthResponse = {
  token?: string;
  csrf?: string;
  session_cookie?: boolean;
  user: { id?: string; subject?: string; username: string; role: string; scopes?: string[] };
};
type AuthRedirectLocation = Pick<Location, 'pathname' | 'assign'> & Partial<Pick<Location, 'search' | 'hash'>>;

function readCSRFCookie(): string {
  if (typeof document === 'undefined') {
    return cachedCSRF;
  }
  const parts = document.cookie.split(';');
  for (const cookieName of [`__Host-${csrfCookieName}`, csrfCookieName]) {
    for (const part of parts) {
      const [name, ...rest] = part.trim().split('=');
      if (name === cookieName) {
        try {
          return decodeURIComponent(rest.join('=') || '');
        } catch {
          continue;
        }
      }
    }
  }
  return cachedCSRF;
}

export function getCSRFToken(): string {
  const fromCookie = readCSRFCookie();
  if (fromCookie) {
    cachedCSRF = fromCookie;
  }
  return cachedCSRF;
}

export function setCSRFToken(token: string) {
  cachedCSRF = token || '';
}

export function markAuthenticated(yes: boolean) {
  if (yes) {
    sessionStorage.setItem(authFlagKey, '1');
  } else {
    sessionStorage.removeItem(authFlagKey);
  }
}

export function isAuthenticatedFlag(): boolean {
  return sessionStorage.getItem(authFlagKey) === '1' || !!readCSRFCookie();
}

type SetupLocation = Pick<Location, 'hash' | 'pathname' | 'search'>;
type SetupHistory = Pick<History, 'replaceState' | 'state'>;

/**
 * Backward-compatible hydration hook for setup mutations. The status endpoint
 * intentionally cannot return credentials, so this only accepts an existing
 * in-memory value or captures the current URL fragment.
 */
export async function hydrateSetupTokenFromStatus(
  fetcher: typeof fetch = fetch,
): Promise<string> {
  void fetcher;
  clearLegacySetupTokenStorage();
  const existing = setupToken() || captureSetupTokenFromFragment();
  if (existing) {
    return existing;
  }
  // The server deliberately never exposes setup credentials through status.
  // A bare /setup page must use the explicit in-memory input instead.
  return '';
}

export function captureSetupTokenFromFragment(
  locationRef: SetupLocation = window.location,
  historyRef: SetupHistory = window.history,
): string {
  clearLegacySetupTokenStorage();
  const rawFragment = locationRef.hash.startsWith('#') ? locationRef.hash.slice(1) : locationRef.hash;
  const params = new URLSearchParams(rawFragment);
  const token = (params.get('setup_token') ?? '').trim();
  if (!token) {
    return '';
  }
  setupTokenValue = token;
  params.delete('setup_token');
  const remaining = params.toString();
  historyRef.replaceState(historyRef.state, '', `${locationRef.pathname}${locationRef.search}${remaining ? `#${remaining}` : ''}`);
  return token;
}

function setupToken(): string {
  return setupTokenValue;
}

export function hasSetupToken(): boolean {
  return setupToken() !== '';
}

function clearSetupToken() {
  setupTokenValue = '';
  clearLegacySetupTokenStorage();
}

export function resetSetupTokenForTest() {
  clearSetupToken();
}

/**
 * Installs a manually entered first-install token for this browser session.
 * The value intentionally lives only in memory and is attached by the request
 * interceptor to setup mutations; it is never persisted to browser storage.
 */
export function setSetupTokenForSession(token: string) {
  clearLegacySetupTokenStorage();
  setupTokenValue = token.trim();
}

function clearLegacySetupTokenStorage() {
  try {
    sessionStorage.removeItem(legacySetupTokenStorageKey);
  } catch {
    // Browser storage may be unavailable; the active token remains memory-only.
  }
}

function isSetupMutation(method: string, requestURL: string): boolean {
  const path = requestPath(requestURL);
  return (method === 'post' && (
    path === '/setup'
    || path === '/setup/probe'
    || path === '/setup/integrations/postgres/test'
    || path === '/setup/integrations/victoria/test'
  ))
    || (method === 'patch' && path === '/setup/draft');
}

function clearLegacyTokenStorage() {
  try {
    localStorage.removeItem(tokenStorageKey);
  } catch {
    /* ignore */
  }
}

apiClient.interceptors.request.use(async (config) => {
  const url = String(config.url ?? '');
  const method = String(config.method ?? 'get').toLowerCase();
  if (isSetupMutation(method, url)) {
    await hydrateSetupTokenFromStatus();
    const token = setupToken();
    if (token) {
      config.headers[setupTokenHeaderName] = token;
    }
  }
  // Cookie session: credentials already include HttpOnly JWT. Attach CSRF on mutations.
  const path = requestPath(url);
  if (['post', 'put', 'patch', 'delete'].includes(method) && !isCSRFExemptPath(path)) {
    const csrf = getCSRFToken();
    if (csrf) {
      config.headers[csrfHeaderName] = csrf;
    }
  }
  // Soft refresh via cookie when SPA is authed (no JWT in localStorage).
  if (isAuthenticatedFlag() && !isRefreshExemptPath(path)) {
    await refreshSessionIfNeeded();
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (isSessionInvalidAuthFailure(error)) {
      handleUnauthorizedAuthFailure();
    }
    return Promise.reject(error);
  },
);

export function handleUnauthorizedAuthFailure(locationRef: AuthRedirectLocation = authRedirectLocationForTest ?? window.location) {
  authGeneration += 1;
  clearLegacyTokenStorage();
  markAuthenticated(false);
  clearAccount();
  setCSRFToken('');
  queryClient.clear();
  const path = locationRef.pathname;
  if (path === '/login' || path === '/setup' || authRedirectScheduled) {
    return;
  }
  authRedirectScheduled = true;
  const returnTo = sanitizeInternalReturnPath(`${path}${locationRef.search || ''}${locationRef.hash || ''}`);
  locationRef.assign(`/login?returnTo=${encodeURIComponent(returnTo)}`);
}

export function sanitizeInternalReturnPath(value: string | null | undefined) {
  if (!value || !value.startsWith('/') || value.startsWith('//')) {
    return '/';
  }
  try {
    const parsed = new URL(value, 'https://cheesewaf.invalid');
    if (parsed.origin !== 'https://cheesewaf.invalid' || parsed.pathname === '/login' || parsed.pathname === '/setup') {
      return '/';
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return '/';
  }
}

export function setAuthRedirectLocationForTest(locationRef: AuthRedirectLocation | null) {
  authRedirectLocationForTest = locationRef;
}

export function resetAuthRedirectStateForTest() {
  authRedirectScheduled = false;
  authRedirectLocationForTest = null;
}

function isSessionRefreshDue(): boolean {
  try {
    const raw = sessionStorage.getItem(sessionRefreshThrottleKey);
    if (!raw) {
      return true;
    }
    const at = Number(raw);
    return Number.isFinite(at) && (Date.now() - at) > sessionRefreshThrottleMs;
  } catch {
    return true;
  }
}

function markSessionRefresh() {
  try {
    sessionStorage.setItem(sessionRefreshThrottleKey, String(Date.now()));
  } catch {
    /* ignore */
  }
}

async function refreshSessionIfNeeded() {
  // Cookie sessions are refreshed at most every 10 minutes via /auth/refresh
  // (HttpOnly cookie). Avoid hammering: only one in-flight refresh, and skip
  // entirely when a recent refresh already ran. Refresh failures are soft: the
  // originating request still proceeds so the response interceptor can handle 401.
  if (refreshPromise) {
    try {
      await refreshPromise;
    } catch {
      /* handled by caller path */
    }
    return;
  }
  if (!isSessionRefreshDue()) {
    return;
  }
  try {
    await refreshSession();
  } catch {
    // Best-effort: let the actual request run its course.
  }
}

export async function refreshSession() {
  if (!refreshPromise) {
    const generation = authGeneration;
    refreshPromise = apiClient
      .post<Envelope<AuthResponse>>('/auth/refresh', {})
      .then((response) => {
        if (response.data.error || !response.data.data) {
          throw new APIRequestError(
            response.data.error?.message ?? 'Unable to refresh session',
            response.data.error?.code,
            response.status,
            errorLookupID(response.data.error, response),
          );
        }
        if (generation !== authGeneration) {
          return;
        }
        if (response.data.data.csrf) {
          setCSRFToken(response.data.data.csrf);
        }
        markAuthenticated(true);
        markSessionRefresh();
        clearLegacyTokenStorage();
        cacheAccount(response.data.data.user);
      })
      .finally(() => {
        refreshPromise = null;
      });
  }
  await refreshPromise;
}

type Envelope<T> = {
  data?: T;
  error?: {
    code: string;
    message: string;
    trace_id?: string;
    event_id?: string;
  };
};

export class APIRequestError extends Error {
  code?: string;
  status?: number;
  traceID?: string;
  rawMessage: string;
  data?: unknown;
  approval?: AIApprovalRequest;

  constructor(message: string, code?: string, status?: number, traceID?: string, data?: unknown) {
    const displayMessage = localizedAPIErrorMessage(message, code, status);
    super(traceID ? `${displayMessage} · ${i18n.t('common.apiErrors.traceID', { id: traceID })}` : displayMessage);
    this.name = 'APIRequestError';
    this.rawMessage = message;
    this.code = code;
    this.status = status;
    this.traceID = traceID;
    this.data = data;
    if (code === 'AI_APPROVAL_CONTINUE_STATUS_RECONCILED') {
      this.approval = data as AIApprovalRequest;
    }
  }
}

const apiErrorTranslationKeys: Record<string, string> = {
  NETWORK_ERROR: 'common.apiErrors.network',
  REQUEST_TIMEOUT: 'common.apiErrors.timeout',
  CAPTCHA_UNAVAILABLE: 'login.captchaUnavailable',
  CAPTCHA_CAPACITY_REACHED: 'common.apiErrors.captchaCapacityReached',
  CAPTCHA_ERROR: 'common.apiErrors.captchaFailure',
};

function localizedAPIErrorMessage(message: string, code?: string, status?: number): string {
  const codeKey = code ? apiErrorTranslationKeys[code] : undefined;
  const genericHTTPFailure = /^Request failed with status code \d+$/i.test(message);
  const statusKey = !codeKey && genericHTTPFailure ? apiHTTPErrorTranslationKey(status) : undefined;
  const key = codeKey ?? statusKey;
  return key ? i18n.t(key, { status }) : message;
}

function apiHTTPErrorTranslationKey(status?: number): string | undefined {
  if (!status) return undefined;
  if (status === 401) return 'common.apiErrors.unauthorized';
  if (status === 403) return 'common.apiErrors.forbidden';
  if (status === 404) return 'common.apiErrors.notFound';
  if (status === 409) return 'common.apiErrors.conflict';
  if (status === 413) return 'common.apiErrors.requestTooLarge';
  if (status === 429) return 'common.apiErrors.rateLimited';
  if (status === 502) return 'common.apiErrors.badGateway';
  if (status === 503) return 'common.apiErrors.serviceUnavailable';
  if (status === 504) return 'common.apiErrors.gatewayTimeout';
  if (status >= 500) return 'common.apiErrors.serverError';
  return 'common.apiErrors.httpStatus';
}

const sessionInvalidErrorCodes = new Set(['UNAUTHORIZED', 'SESSION_EXPIRED', 'SESSION_INVALID']);

function apiErrorCode(payload: unknown): string | undefined {
  if (!payload || typeof payload !== 'object') {
    return undefined;
  }
  const value = payload as { code?: unknown; error?: unknown };
  if (typeof value.code === 'string') {
    return value.code;
  }
  if (typeof value.error === 'string') {
    return value.error;
  }
  if (value.error && typeof value.error === 'object' && typeof (value.error as { code?: unknown }).code === 'string') {
    return (value.error as { code: string }).code;
  }
  return undefined;
}

export function isSessionInvalidAuthFailure(error: unknown): boolean {
  if (error instanceof APIRequestError) {
    return error.status === 401 && Boolean(error.code && sessionInvalidErrorCodes.has(error.code));
  }
  if (!axios.isAxiosError(error) || error.response?.status !== 401) {
    return false;
  }
  const code = apiErrorCode(error.response.data);
  return Boolean(code && sessionInvalidErrorCodes.has(code));
}

export async function unwrapAPIResponse<T>(promise: Promise<AxiosResponse<Envelope<T>>>): Promise<T> {
  try {
    const response = await promise;
    if (response.data.error) {
      throw new APIRequestError(response.data.error.message, response.data.error.code, response.status, errorLookupID(response.data.error, response), response.data.data);
    }
    return response.data.data as T;
  } catch (error) {
    if (axios.isAxiosError<Envelope<unknown>>(error)) {
      const apiError = error.response?.data?.error;
      if (apiError) {
        throw new APIRequestError(apiError.message, apiError.code, error.response?.status, errorLookupID(apiError, error.response), error.response?.data?.data);
      }
      const traceID = responseLookupID(error.response);
      if (error.code === 'ECONNABORTED' || error.message.toLowerCase().includes('timeout')) {
        const timeout = Number(error.config?.timeout ?? apiClient.defaults.timeout ?? 0);
        const seconds = timeout > 0 ? Math.round(timeout / 1000) : 0;
        throw new APIRequestError(
          seconds > 0 ? `Request timed out after ${seconds}s. Check the upstream service or try again.` : 'Request timed out. Check the upstream service or try again.',
          'REQUEST_TIMEOUT',
          error.response?.status,
          traceID,
        );
      }
      if (!error.response) {
        throw new APIRequestError(
          'Network request failed. Check the API base URL, provider availability, firewall, or server-side proxy logs.',
          'NETWORK_ERROR',
          undefined,
          traceID,
        );
      }
      if (error.response?.status) {
        throw new APIRequestError(error.message, undefined, error.response.status, traceID);
      }
    }
    throw error;
  }
}

/** @deprecated Prefer unwrapAPIResponse; kept for call sites during migration. */
export const unwrap = unwrapAPIResponse;

function errorLookupID(error?: Envelope<unknown>['error'], response?: AxiosResponse<unknown>) {
  return error?.event_id ?? error?.trace_id ?? responseLookupID(response);
}

function responseLookupID(response?: AxiosResponse<unknown>) {
  const headers = response?.headers as (AxiosResponse<unknown>['headers'] & { get?: (name: string) => unknown }) | undefined;
  const value = headers?.get?.('x-cheesewaf-event-id')
    ?? headers?.['x-cheesewaf-event-id']
    ?? headers?.get?.('x-cheesewaf-trace-id')
    ?? headers?.['x-cheesewaf-trace-id'];
  if (Array.isArray(value)) {
    return value[0];
  }
  return typeof value === 'string' ? value : undefined;
}

function fetchResponseTraceID(response?: Response) {
  return response?.headers.get('x-cheesewaf-event-id') ?? response?.headers.get('x-cheesewaf-trace-id') ?? undefined;
}

export function fetchLoginOptions() {
  return unwrap<LoginOptions>(apiClient.get('/auth/login-options'));
}

export function issueCaptchaLabChallenge(type: CaptchaType, signal?: AbortSignal) {
  const request = signal
    ? apiClient.post('/captcha/lab/challenges', { type }, { signal })
    : apiClient.post('/captcha/lab/challenges', { type });
  return unwrap<CaptchaChallenge>(request);
}

export function verifyCaptchaLabChallenge(response: CaptchaResponse, signal?: AbortSignal) {
  const request = signal
    ? apiClient.post('/captcha/lab/verify', response, { signal })
    : apiClient.post('/captcha/lab/verify', response);
  return unwrap<CaptchaVerifyResult>(request);
}

export function fetchLoginCaptcha(mode?: 'slider' | 'pow', signal?: AbortSignal) {
  return unwrap<LoginCAPTCHAResponse>(apiClient.post('/auth/captcha', mode ? { mode } : {}, { signal }));
}

export function verifyLoginCaptcha(captcha: LoginCAPTCHAPayload, signal?: AbortSignal) {
  const config = captcha.provider === 'cap' ? { signal, timeout: CAP_VERIFY_TIMEOUT_MS } : { signal };
  return unwrap<{ valid: boolean; receipt: string; expires_in_ms?: number }>(apiClient.post('/auth/captcha/verify', captcha, config));
}

function applyAuthenticatedSession(result: AuthResponse) {
  queryClient.clear();
  if (result.csrf) {
    setCSRFToken(result.csrf);
  }
  markAuthenticated(true);
  clearLegacyTokenStorage();
  cacheAccount(result.user);
}

export async function login(username: string, password: string, totpCode?: string, captcha?: LoginCAPTCHAPayload) {
  authGeneration += 1;
  const result = await unwrap<AuthResponse>(
    apiClient.post('/auth/login', { username, password, totp_code: totpCode, captcha }),
  );
  applyAuthenticatedSession(result);
  return result;
}

export function fetchPasskeyOptions() {
  return unwrap<PasskeyOptions>(apiClient.get('/auth/passkey/options'));
}

export function beginPasskeyLogin(username: string) {
  return unwrap<PasskeyPublicKeyOptions>(apiClient.post('/auth/passkey/login/begin', { username }));
}

export async function finishPasskeyLogin(username: string, sessionToken: string, credential: unknown) {
  authGeneration += 1;
  const result = await unwrap<AuthResponse>(
    apiClient.post('/auth/passkey/login/finish', { username, session_token: sessionToken, credential }),
  );
  applyAuthenticatedSession(result);
  return result;
}

export function beginPasskeyRegistration(name?: string) {
  return unwrap<PasskeyPublicKeyOptions>(apiClient.post('/auth/passkey/register/begin', name ? { name } : {}));
}

export function finishPasskeyRegistration(sessionToken: string, credential: unknown, name?: string) {
  return unwrap<{ credential: { id: string; name: string } }>(
    apiClient.post('/auth/passkey/register/finish', { session_token: sessionToken, credential, ...(name ? { name } : {}) }),
  );
}

export function fetchPasskeyCredentials() {
  return unwrap<PasskeyCredentialList>(apiClient.get('/auth/passkey/credentials'));
}

export function deletePasskeyCredential(id: string) {
  return unwrap<{ deleted: boolean }>(apiClient.delete(`/auth/passkey/credentials/${encodeURIComponent(id)}`));
}

export async function logout() {
  // Invalidate in-flight refresh responses before asking the server to revoke
  // the session. This prevents a late refresh from reviving local auth state.
  authGeneration += 1;
  const result = await unwrap<{ revoked: boolean }>(apiClient.post('/auth/logout', {}));
  // Only clear local state after server confirms logout success
  markAuthenticated(false);
  setCSRFToken('');
  clearLegacyTokenStorage();
  clearAccount();
  return result;
}

export async function fetchSession() {
  const result = await unwrap<AuthResponse & { session_cookie?: boolean }>(apiClient.get('/auth/session'));
  applyAuthenticatedSession(result);
  return result;
}

/** One-shot migration: legacy Bearer in localStorage → HttpOnly cookie session. */
export async function bootstrapSessionFromLegacyToken(): Promise<boolean> {
  const legacy = localStorage.getItem(tokenStorageKey);
  if (!legacy) {
    return false;
  }
  try {
    const response = await apiClient.post<Envelope<AuthResponse>>(
      '/auth/session/bootstrap',
      {},
      { headers: { Authorization: `Bearer ${legacy}` } },
    );
    if (response.data.error || !response.data.data) {
      clearLegacyTokenStorage();
      return false;
    }
    if (response.data.data.csrf) {
      setCSRFToken(response.data.data.csrf);
    }
    markAuthenticated(true);
    cacheAccount(response.data.data.user);
    clearLegacyTokenStorage();
    return true;
  } catch {
    clearLegacyTokenStorage();
    return false;
  }
}

export async function setupAdmin(username: string, password: string, adminListen = '', adminStrategy = '', profile = '') {
  const result = await unwrap<{
    user: { username: string; role: string };
    setup_complete?: boolean;
    security_entry_path?: string;
  }>(
    apiClient.post('/setup', {
      username,
      password,
      admin_listen: adminListen,
      admin_strategy: adminStrategy,
      admin_public: adminStrategy === 'public_tls',
      profile,
    }),
  );
  clearSetupToken();
  return result;
}

export function fetchSites() {
  return unwrap<Site[]>(apiClient.get('/sites'));
}

export function fetchSite(id: string) {
  return unwrap<Site>(apiClient.get(`/sites/${encodeURIComponent(id)}`));
}

export function createSite(site: Partial<Site>) {
  return unwrap<Site>(apiClient.post('/sites', site));
}

export function updateSite(id: string, site: Partial<Site>) {
  return unwrap<Site>(apiClient.put(`/sites/${encodeURIComponent(id)}`, site));
}

export function deleteSite(id: string) {
  return unwrap<{ deleted: boolean }>(apiClient.delete(`/sites/${encodeURIComponent(id)}`));
}

export function fetchACMEProviders() {
  return unwrap<ACMEDNSProvider[]>(apiClient.get('/acme/providers'));
}

export function issueSiteACMECertificate(siteId: string, payload: ACMEIssueRequest) {
  return unwrap<ACMEIssueResponse>(apiClient.post(`/sites/${encodeURIComponent(siteId)}/acme/issue`, payload, { timeout: 180_000 }));
}

/**
 * 进程运行时快照。后端路由：GET /stats（router.go:167，权限 read:monitor）。
 *
 * **已核实：刻意不接 UI，这不是待接线项。**
 * 该端点返回的是 `GET /monitor`（`fetchMonitorSummary`）快照的**子集**：
 * uptime_seconds / goroutines / process_count / memory_alloc / sites 五个字段与
 * `MonitorSnapshot` 同名同义，第六个 `status` 是 handler 里写死的常量 "running"。
 * 而 /monitor 的数据前端已经在用 —— Dashboard 与 MonitorPage 都持有 `['monitor-summary']`
 * 缓存，再为 /stats 加一块面板等于把同一批数字换个接口重画一遍，并且多一路轮询。
 *
 * 保留 wrapper 的理由（与 outputs/dead-code-frontend-2026-08-29.md 的判定一致）：
 * 后端路由还活着，3 行 wrapper 省不下什么，删掉却会让"这个功能到底有没有"变成
 * 只有读后端代码才知道的事。返回类型已收窄为 `RuntimeStats`，字段含义见该类型定义。
 */
export function fetchStats() {
  return unwrap<RuntimeStats>(apiClient.get('/stats'));
}

export async function fetchHealth(): Promise<HealthStatus> {
  const response = await axios.get<{ data?: HealthStatus }>('/health', { timeout: 2500 });
  const health = response.data?.data;
  if (!health || typeof health.status !== 'string' || !Number.isFinite(health.uptime_seconds)) {
    throw new APIRequestError('Health endpoint returned an invalid response.', 'HEALTH_RESPONSE_INVALID', response.status);
  }
  return health;
}

export function fetchLogs(params: LogQuery = {}) {
  return unwrap<LogResponse>(apiClient.get('/logs', { params }));
}

export function fetchAttackMapAggregate(params: AttackMapAggregateQuery = {}) {
  return unwrap<AttackMapAggregateResponse>(apiClient.get('/attack-map/aggregate', { params }));
}

export function fetchReviewItems(params: ReviewQuery = {}) {
  return unwrap<ReviewResponse>(apiClient.get('/review', { params }));
}

export function decideReviewItem(id: string, decision: ReviewDecision) {
  return unwrap<ReviewItem>(apiClient.post(`/review/${encodeURIComponent(id)}/decide`, { decision }));
}

export async function fetchLogEvent(reference: string) {
  const byTrace = await fetchLogs({ limit: 10, trace_id: reference });
  const direct = byTrace.items.find((entry) => entry.trace_id === reference || entry.id === reference);
  if (direct) {
    return direct;
  }
  const byID = await fetchLogs({ limit: 1, id: reference });
  const fallback = byID.items.find((entry) => entry.id === reference || entry.trace_id === reference);
  if (!fallback) {
    throw new APIRequestError('Log event not found', 'LOG_NOT_FOUND', 404);
  }
  return fallback;
}

export function fetchMonitorSummary() {
  return unwrap<MonitorSummary>(apiClient.get('/monitor'));
}

export function fetchClusterStatus() {
  return unwrap<ClusterStatus>(apiClient.get('/cluster/status'));
}

export function fetchClusterJoinTokens() {
  return unwrap<ClusterJoinTokenList>(apiClient.get('/cluster/join-tokens'));
}

export function createClusterJoinToken(payload: ClusterJoinTokenCreateRequest) {
  return unwrap<ClusterJoinTokenList['items'][number]>(apiClient.post('/cluster/join-tokens', payload));
}

export function revokeClusterJoinToken(id: string) {
  return unwrap<{ revoked: boolean; id: string }>(apiClient.delete(`/cluster/join-tokens/${encodeURIComponent(id)}`));
}

export function fetchClusterNodes() {
  return unwrap<ClusterNodeList>(apiClient.get('/cluster/nodes'));
}

export function rotateClusterNodeCertificate(nodeID: string, payload: ClusterNodeCertificateRotateRequest) {
  return unwrap<ClusterNodeCertificateRotateResponse>(apiClient.post(`/cluster/nodes/${encodeURIComponent(nodeID)}/rotate-certificate`, payload));
}

export function generateClusterAnsiblePackage(payload: ClusterAnsiblePlan) {
  return unwrap<ClusterAnsiblePackage>(apiClient.post('/cluster/deploy/ansible', payload));
}

/**
 * 集群部署预检（SSH 连通性），同步执行。
 *
 * 后端路由：POST /cluster/deploy/check（router.go:189，write:cluster）
 * 前端入口：ClusterPage 部署向导 SSH 分支的「快速预检（同步）」按钮。
 *
 * 与 `startClusterDeploymentTask({action:'check'})` 的区别：这个是同步的，不建任务、
 * 不进任务列表，成功时直接把预检结果和授权一起返回。
 *
 * 失败语义：SSH 不通时后端只回 400 CLUSTER_SSH_INVALID，CheckResult 被丢弃，
 * 因此这里拿到的 result 一定是 ok=true 的。
 *
 * 注意方向：这个接口不是「要先授权才能调」，而是「调成功才签发授权」——
 * 返回的 authorization.handle 可喂给 startClusterDeploymentTask 的固定动作，
 * 绑定 host/user/port/host_key_sha256，一次性、5 分钟有效。
 */
export function checkClusterDeployment(payload: ClusterDeploymentRequest) {
  return unwrap<ClusterDeploymentCheckResponse>(apiClient.post('/cluster/deploy/check', payload, { timeout: 60_000 }));
}

// Note: there used to be a runClusterDeployment() wrapper pointing at
// POST /cluster/deploy/run. That route was never registered on the backend —
// synchronous deploys were migrated to the asynchronous task API below
// (startClusterDeploymentTask + fetchClusterDeploymentTask, wired into
// ClusterPage). It was removed rather than left to mislead; the backend
// ClusterDeployRun handler stays, unused, for the time being.

export function startClusterDeploymentTask(payload: ClusterDeploymentRequest) {
  return unwrap<ClusterDeploymentTask>(apiClient.post('/cluster/deploy/tasks', payload, { timeout: 15_000 }));
}

export function fetchClusterDeploymentTask(id: string) {
  return unwrap<ClusterDeploymentTask>(apiClient.get(`/cluster/deploy/tasks/${encodeURIComponent(id)}`));
}

export function fetchClusterDeploymentTasks() {
  return unwrap<ClusterDeploymentTaskList>(apiClient.get('/cluster/deploy/tasks'));
}

export function fetchClusterAudit() {
  return unwrap<ClusterAuditList>(apiClient.get('/cluster/audit'));
}

export function createClusterBootstrapPlan(payload: ClusterBootstrapPlanRequest) {
  return unwrap<ClusterBootstrapPlan>(apiClient.post('/cluster/orchestrate/bootstrap', payload));
}

export function startClusterRollingUpgrade(payload: ClusterRollingUpgradeRequest) {
  return unwrap<ClusterRollingJob>(apiClient.post('/cluster/orchestrate/rolling-upgrade', payload, { timeout: 15_000 }));
}

export function fetchClusterRollingUpgrade(id: string) {
  return unwrap<ClusterRollingJob>(apiClient.get(`/cluster/orchestrate/rolling-upgrade/${encodeURIComponent(id)}`));
}

/**
 * 集群滚动升级任务列表。
 *
 * 后端路由：GET /cluster/orchestrate/rolling-upgrade（router.go:200，read:cluster）
 * 前端入口：ClusterPage「滚动升级」卡片里的任务列表表格。
 *
 * 注意：后端 RollingManager.List() 遍历 map，返回顺序是随机的，
 * 前端必须自己排序后再展示，否则表格行会无规律跳动。
 */
export function fetchClusterRollingUpgrades() {
  return unwrap<{ items: ClusterRollingJob[]; total: number }>(apiClient.get('/cluster/orchestrate/rolling-upgrade'));
}

export function fetchClusterTrafficPeers(mode?: string, region?: string, stickyKey?: string) {
  const params = new URLSearchParams();
  if (mode) params.set('mode', mode);
  if (region) params.set('region', region);
  if (stickyKey) params.set('sticky_key', stickyKey);
  const query = params.toString();
  return unwrap<ClusterTrafficPeersResponse>(apiClient.get(`/cluster/traffic/peers${query ? `?${query}` : ''}`));
}

export function fetchClusterConsensus() {
  return unwrap<ClusterConsensusSnapshot>(apiClient.get('/cluster/consensus'));
}

/**
 * 向集群提议新配置版本，写进一致性日志。
 *
 * 后端路由：POST /cluster/consensus/config-version（router.go:206，write:cluster）
 * 前端入口：ClusterPage「配置版本提议」卡片。
 *
 * 失败语义：整体失败，没有部分成功。非 Leader、配置写被冻结、未拿到本地 node id
 * 都会返回 409 CLUSTER_CONSENSUS_REJECTED；保护模式下还会先被
 * rejectClusterConfigWriteIfFrozen 拦成 423。错误信息要原样透给用户，
 * 里面带了 leader/role，用户才知道为什么被拒。
 */
export function proposeClusterConfigVersion(payload: { version: string; message?: string }) {
  return unwrap<ClusterConfigVersionRecord>(apiClient.post('/cluster/consensus/config-version', payload));
}

export function startClusterRollingRollback(id: string) {
  return unwrap<ClusterRollingJob>(apiClient.post(`/cluster/orchestrate/rolling-upgrade/${encodeURIComponent(id)}/rollback`, {}));
}

/**
 * 上报节点流量探测结果（success/failure），驱动调度器的熔断器。
 *
 * 后端路由：POST /cluster/traffic/peers/report（router.go:204，write:cluster）
 * 前端入口：ClusterPage 节点表格 / 移动端卡片每行的「上报成功」「上报失败」，
 * 两个方向都过 ConfirmDialog 二次确认。
 *
 * 关键约束（和 /cluster/nodes 的返回不是一回事）：后端只认心跳注册表里的 node_id，
 * 而 /cluster/nodes 是「join 注册 ∪ 运行时节点」的并集。从未心跳过的节点会拿到
 * 400 CLUSTER_TRAFFIC_INVALID「must be a registered cluster node」，
 * 这个错误要原样展示，别自己翻译成含糊的提示。
 *
 * 副作用：连续 3 次 failure 会打开熔断器，节点从健康调度里被摘掉 30 秒；
 * success 直接清空计数。所以这不是无害的探针上报。
 */
export function reportClusterTrafficPeer(nodeId: string, report: 'failure' | 'success') {
  return unwrap<{ ok: boolean; node_id: string; report: string }>(
    apiClient.post('/cluster/traffic/peers/report', { node_id: nodeId, report }),
  );
}

export function fetchAPISecEndpoints() {
  return unwrap<APISecSummary>(apiClient.get('/apisec/endpoints'));
}

export function validateAPIRequest(payload: Record<string, unknown>) {
  return unwrap<{ findings: Array<Record<string, unknown>> }>(apiClient.post('/apisec/validate', payload));
}

export function fetchAuditEntries() {
  return unwrap<AuditEntry[]>(apiClient.get('/audit'));
}

export function fetchNotifications(params: { page?: number; limit?: number; filter?: NotificationFilter } = {}) {
  return unwrap<NotificationList>(apiClient.get('/notifications', { params }));
}

export function updateNotification(id: string, patch: { read?: boolean; pinned?: boolean }) {
  return unwrap<Notification>(apiClient.patch(`/notifications/${encodeURIComponent(id)}`, patch));
}

export function markAllNotificationsRead() {
  return unwrap<{ updated: number }>(apiClient.post('/notifications/read-all', {}));
}

export function clearNotifications() {
  return unwrap<{ deleted: number }>(apiClient.delete('/notifications'));
}

export function fetchUsers() {
  return unwrap<User[]>(apiClient.get('/users'));
}

export function createUser(user: Partial<User> & { password?: string }) {
  return unwrap<User>(apiClient.post('/users', user));
}

export function updateUser(id: string, user: Partial<User> & { password?: string }) {
  return unwrap<User>(apiClient.put(`/users/${encodeURIComponent(id)}`, user));
}

export function setupUser2FA(id: string) {
  return unwrap<TOTPSetup>(apiClient.post(`/users/${encodeURIComponent(id)}/2fa/setup`));
}

export function enableUser2FA(id: string, secret: string, code: string) {
  return unwrap<User>(apiClient.post(`/users/${encodeURIComponent(id)}/2fa/enable`, { secret, code }));
}

export function disableUser2FA(id: string, password: string, code: string) {
  return unwrap<User>(apiClient.post(`/users/${encodeURIComponent(id)}/2fa/disable`, { password, code }));
}

export function recoverUser2FA(id: string, password: string, confirmUsername: string) {
  return unwrap<User>(apiClient.post(`/users/${encodeURIComponent(id)}/2fa/recover`, { password, confirm_username: confirmUsername }));
}

export function fetchSystemConfig() {
  return unwrap<SystemConfig>(apiClient.get('/system'));
}

export function fetchOTAStatus() {
  return unwrap<OTAStatus>(apiClient.get('/system/ota'));
}

export function fetchTimeSyncStatus() {
  return unwrap<TimeSyncStatus>(apiClient.get('/system/time-sync'));
}

export function reselectTimeSync() {
  return unwrap<TimeSyncStatus>(apiClient.post('/system/time-sync/reselect', {}));
}

export function syncTimeNow() {
  return unwrap<TimeSyncStatus>(apiClient.post('/system/time-sync/sync', {}));
}

export function fetchVersion() {
  return unwrap<VersionInfo>(apiClient.get('/version'));
}

/**
 * 外部地图边界数据（**全国/省级轮廓**，非区县）。后端已注册（router.go:207）。
 *
 * 后端路由：GET /system/map/china-boundary
 *
 * ## 状态：已评估 —— 因地图合规考虑**不接入**。不是待接线项，请勿顺手补上接线。
 *
 * 返回体：`{ enabled, source_type, source, license, review_id, attribution, geojson }`。
 * `geojson` 是运维在「系统设置 → 地图数据」里配的**任意** file/URL 源原样透传，
 * 后端只校验它是「至少含 1 个 feature 的 FeatureCollection」。
 *
 * 不接入的四个理由（详见调研结论）：
 *
 * 1. **审图号错配（决定性理由）。** 端点里的 `review_id` 只是把配置里的字符串回显出来，
 *    validator.go:1778 只要求 `license` 或 `review_id` **非空**，既不校验格式，也无法验证
 *    被分发的 GeoJSON 是否真的对应那个审图号。而地图页角标 `attackMap.chinaApproval` 是
 *    **硬编码字面量** GS(2024)0650 / GS(2025)5996，只随 `chinaBoundaryEnabled` 开关，
 *    不随实际数据源变化。一旦把本端点接进国界轮廓，就会出现「挂 GS(2024)0650 审图号、
 *    画来源不明的界线」—— 审图号是核发给**特定数据**的，这属于违规使用。
 * 2. **本端点只能落在国界轮廓这一格，而那正是最不能换的几何。** 内置省界包
 *    （china_province.geojson.gz，审图号 GS(2024)0650）已经离线内置、无需网络。
 *    「想用外部数据」的诉求已由 `/{adcode}` 端点在**区县**粒度满足（见下），
 *    且该路径在界面上如实标注为「外部区县级边界」。国界轮廓没有任何增量收益。
 * 3. **接口不声明坐标系，代码库也没有任何 GCJ-02/WGS84 转换。** 国内地图数据大量是
 *    GCJ-02，接入后若运维喂的是 GCJ-02，国界会整体偏移 300~500m，同样是违规画法。
 * 4. **默认配置 `enabled:false`**，接进来对绝大多数部署只是多一个必然返回空的请求。
 *
 * ## 十段线 / 黄岩岛 / 审图号并不依赖本接口（这点已核实，改别的不用担心）
 *
 * 合规几何只来自内置静态资源 `public/map/china/ten_dash.geojson`、`huangyan.geojson`、
 * `china_borders.geojson.gz`，由 `loadChinaComplianceAssets()` 加载，**与任何后端接口无关**。
 * 渲染三重 fail-closed：`isChinaBoundaryEnabled()`（enabled 且 license/review_id 非空）
 * → `buildChinaComplianceFeatures()`（!enabled 直接返回 null）
 * → `OsmAttackMap.syncChina()`（`complianceVisible = mode==='china' && chinaBoundaryEnabled`）。
 * 因此外部源既补不了也删不掉十段线/黄岩岛——这条链路是安全的。
 *
 * ## 同族的 `/{adcode}` 端点（fetchChinaMapBoundaryByCode）**已接线**
 *
 * 见 AttackMapPage.tsx:125-138，作为 `mergeChinaBoundaries()` 里 rank 最高的 external 层，
 * 仅用于**区县**级补充。若将来要收紧，优先复查那里：它同样存在「角标写死审图号、
 * 区县却来自外部源」的错配（图例 `boundaryExternalDistrict` 有披露，角标没有）。
 */
export function fetchChinaMapBoundary() {
  return unwrap<MapBoundaryResponse>(apiClient.get('/system/map/china-boundary'));
}

export function fetchChinaMapBoundaryByCode(adcode: string) {
  return unwrap<MapBoundaryResponse>(apiClient.get(`/system/map/china-boundary/${encodeURIComponent(adcode)}`));
}

export function updateSystemConfig(payload: Partial<SystemConfig>) {
  return unwrap<SystemConfig>(apiClient.put('/system', payload));
}

export function fetchManagementAPITokens() {
  return unwrap<ManagementAPITokenList>(apiClient.get('/system/api-tokens'));
}

export function createManagementAPIToken(payload: CreateManagementAPITokenRequest) {
  return unwrap<CreateManagementAPITokenResponse>(apiClient.post('/system/api-tokens', payload));
}

export function revokeManagementAPIToken(id: string) {
  return unwrap<{ revoked: boolean }>(apiClient.delete(`/system/api-tokens/${encodeURIComponent(id)}`));
}

export function testStorageBackend(backend: string, storage: SystemConfig['storage']) {
  return unwrap<{ ok: boolean; backend: string }>(apiClient.post('/system/storage/test', { backend, storage }));
}

export function fetchRules(siteId?: string) {
  return unwrap<Rule[]>(apiClient.get('/rules', { params: { site_id: siteId } }));
}

export function fetchRulesExample(format = 'yaml') {
  return apiClient.get<Blob>('/rules/example', { params: { format }, responseType: 'blob' }).then((response) => response.data);
}

export function exportCustomRules(siteId: string, format = 'yaml') {
  return apiClient.get<Blob>('/rules/export', {
    params: { site_id: siteId, format },
    responseType: 'blob',
  }).then((response) => response.data);
}

export function importCustomRules(siteId: string, body: string, contentType: string) {
  return unwrap<{ site_id: string; count: number }>(apiClient.post('/rules/import', body, {
    params: { site_id: siteId },
    headers: { 'Content-Type': contentType },
    transformRequest: [(data) => data],
  }));
}

export function createRule(rule: Partial<Rule>) {
  return unwrap<Rule>(apiClient.post('/rules', rule));
}

export function updateRule(id: string, rule: Partial<Rule>) {
  return unwrap<Rule>(apiClient.put(`/rules/${encodeURIComponent(id)}`, rule));
}

export function deleteRule(id: string) {
  return unwrap<{ deleted: boolean }>(apiClient.delete(`/rules/${encodeURIComponent(id)}`));
}

export function fetchProtection() {
  return unwrap<ProtectionConfig>(apiClient.get('/protection'));
}

export function updateIPProtection(ip: ProtectionConfig['ip']) {
  return unwrap<ProtectionConfig['ip']>(apiClient.put('/protection/ip', ip));
}

export function updateProtectionPolicy(policy: ProtectionConfig['policy']) {
  return unwrap<ProtectionConfig['policy']>(apiClient.put('/protection/policy', policy));
}

export async function fetchIPRules() {
  const response = await unwrap<IPRulesResponse>(apiClient.get('/ip'));
  return normalizeIPRulesResponse(response);
}

export function updateIPTags(tags: Record<string, string[]>) {
  return unwrap<Record<string, string[]>>(apiClient.put('/ip/tags', tags));
}

export function updateIPAccessRules(rules: IPAccessRule[]) {
  return unwrap<IPAccessRule[]>(apiClient.put('/ip/access-rules', rules));
}

export function updateIPReputationOverrides(overrides: Record<string, number>) {
  return unwrap<Record<string, number>>(apiClient.put('/ip/reputation-overrides', overrides));
}

export function updateThreatIntelProviders(providers: ThreatIntelProvider[]) {
  return unwrap<ThreatIntelProvider[]>(apiClient.put('/ip/threat-intel/providers', providers));
}

export function importThreatIntel(payload: {
  format: string;
  contents: string;
  source: string;
  severity: string;
  action: string;
  confidence?: number;
  labels: string[];
  expires_at?: string;
}) {
  return unwrap<{ imported: number; total: number }>(apiClient.post('/ip/threat-intel/import', payload));
}

export function syncThreatIntel(providerId?: string) {
  return unwrap<{ imported: number; total: number; results: Array<Record<string, unknown>> }>(
    apiClient.post('/ip/threat-intel/sync', providerId ? { provider_id: providerId } : {}),
  );
}

export function testThreatIntelProvider(provider: ThreatIntelProvider) {
  return unwrap<{ ok: boolean; count: number }>(apiClient.post('/ip/threat-intel/test', {
    ...provider,
    provider_id: provider.id,
  }));
}

export function lookupThreatIntel(providerId: string, ip: string) {
  return unwrap<{ ip: string; imported: number; items: Array<Record<string, unknown>> }>(
    apiClient.post('/ip/threat-intel/lookup', { provider_id: providerId, ip }),
  );
}

export function adoptThreatIntel(items: Array<Record<string, unknown>>) {
  return unwrap<{ imported: number; total: number; items: Array<Record<string, unknown>> }>(
    apiClient.post('/ip/threat-intel/lookup/adopt', { items }),
  );
}

export async function exportThreatIntel(format: 'csv' | 'stix') {
  const response = await apiClient.get('/ip/threat-intel/export', {
    params: { format },
    responseType: 'blob',
  });
  return response.data as Blob;
}

export function updateACLProtection(acl: ProtectionConfig['acl']) {
  return unwrap<ProtectionConfig['acl']>(apiClient.put('/protection/acl', acl));
}

export function updateRateLimit(ratelimit: ProtectionConfig['ratelimit']) {
  return unwrap<ProtectionConfig['ratelimit']>(apiClient.put('/protection/ratelimit', ratelimit));
}

export function updateBotProtection(bot: ProtectionConfig['bot']) {
  return unwrap<ProtectionConfig['bot']>(apiClient.put('/protection/bot', bot));
}

function normalizeIPRulesResponse(response: IPRulesResponse): IPRulesResponse {
  const raw = response as unknown as Partial<IPRulesResponse> | null | undefined;
  const entries = asArray(raw?.entries).map(normalizeIPEntry);
  return {
    whitelist: asStringArray(raw?.whitelist),
    blacklist: asStringArray(raw?.blacklist),
    access_rules: asArray(raw?.access_rules).map(normalizeIPAccessRule),
    reputation_overrides: asNumberRecord(raw?.reputation_overrides),
    tags: asStringArrayRecord(raw?.tags),
    threat_intel: asArray(raw?.threat_intel).map(normalizeThreatIntel),
    providers: asArray(raw?.providers).map(normalizeThreatIntelProvider),
    geoip: {
      enabled: Boolean(raw?.geoip?.enabled),
      database: raw?.geoip?.database ?? '',
      precision_database: raw?.geoip?.precision_database ?? '',
      blocked_countries: asStringArray(raw?.geoip?.blocked_countries),
      country_cidrs: asStringArrayRecord(raw?.geoip?.country_cidrs),
    },
    entries,
  };
}

function normalizeIPEntry(entry: Partial<IPReputationEntry> | null | undefined): IPReputationEntry {
  const stats = entry?.stats;
  return {
    ip: entry?.ip ?? '',
    list: entry?.list ?? 'monitor',
    reputation: Number(entry?.reputation ?? 80),
    reputation_override: typeof entry?.reputation_override === 'number' ? entry.reputation_override : undefined,
    tags: asStringArray(entry?.tags),
    intel: asArray(entry?.intel).map(normalizeThreatIntel),
    access_rules: asArray(entry?.access_rules).map(normalizeIPAccessRuleRef),
    stats: {
      total: Number(stats?.total ?? 0),
      blocked: Number(stats?.blocked ?? 0),
      by_type: asNumberRecord(stats?.by_type),
    },
  };
}

function normalizeIPAccessRule(rule: Partial<IPAccessRule> | null | undefined): IPAccessRule {
  return {
    id: rule?.id ?? '',
    name: rule?.name ?? '',
    description: rule?.description ?? '',
    action: rule?.action ?? 'allow',
    scope: rule?.scope ?? 'global',
    site_id: rule?.site_id ?? '',
    path_prefix: rule?.path_prefix ?? '',
    entries: asStringArray(rule?.entries),
    enabled: rule?.enabled ?? true,
  };
}

function normalizeIPAccessRuleRef(rule: Partial<IPAccessRule> | null | undefined) {
  return normalizeIPAccessRule(rule);
}

function normalizeThreatIntel(indicator: Partial<ThreatIntelIndicator> | null | undefined): ThreatIntelIndicator {
  return {
    id: indicator?.id ?? '',
    value: indicator?.value ?? '',
    type: indicator?.type ?? 'ip',
    severity: indicator?.severity ?? 'medium',
    source: indicator?.source ?? '',
    labels: asStringArray(indicator?.labels),
    action: indicator?.action,
    confidence: typeof indicator?.confidence === 'number' ? indicator.confidence : undefined,
    enabled: indicator?.enabled,
    expires_at: indicator?.expires_at,
  };
}

function normalizeThreatIntelProvider(provider: Partial<ThreatIntelProvider> | null | undefined): ThreatIntelProvider {
  return {
    id: provider?.id ?? '',
    name: provider?.name ?? '',
    type: provider?.type ?? 'generic',
    endpoint: provider?.endpoint ?? '',
    api_key: provider?.api_key ?? '',
    auth_type: provider?.auth_type ?? 'bearer',
    format: provider?.format ?? 'stix',
    action: provider?.action ?? 'challenge',
    min_severity: provider?.min_severity ?? 'high',
    interval: provider?.interval ?? 24 * 60 * 60 * 1_000_000_000,
    headers: provider?.headers ?? {},
    notes: provider?.notes ?? '',
    enabled: provider?.enabled ?? true,
  };
}

function asArray<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

function asStringArray(value: string[] | null | undefined): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function asStringArrayRecord(value: Record<string, string[]> | null | undefined): Record<string, string[]> {
  if (!value || typeof value !== 'object') {
    return {};
  }
  return Object.fromEntries(Object.entries(value).map(([key, list]) => [key, asStringArray(list)]));
}

function asNumberRecord(value: Record<string, number> | null | undefined): Record<string, number> {
  if (!value || typeof value !== 'object') {
    return {};
  }
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, Number(item ?? 0)]));
}

export function fetchTasks() {
  return unwrap<ScheduledTask[]>(apiClient.get('/scheduler/tasks'));
}

export function updateTasks(tasks: ScheduledTask[]) {
  return unwrap<ScheduledTask[]>(apiClient.put('/scheduler/tasks', tasks));
}

/**
 * 定时任务执行历史。后端已注册（router.go:273）。
 *
 * 后端路由：GET /scheduler/history
 * 前端入口：运维任务页的「执行历史」面板（pages/Operations/OperationsPage.tsx），
 * 由 React Query 的 `['taskHistory']` 查询驱动。调度器未激活时后端返回空数组。
 */
export function fetchTaskHistory() {
  return unwrap<ScheduledTaskHistoryEntry[]>(apiClient.get('/scheduler/history'));
}

export function fetchStorageStats() {
  return unwrap<StorageStats>(apiClient.get('/storage'));
}

export function cleanupStorage() {
  return unwrap<StorageCleanupResult>(apiClient.post('/storage/cleanup'));
}

export function reclaimSystemResources(target: 'memory' | 'swap' | 'all') {
  return unwrap<{ ok: boolean; target: string; actions: Array<{ name: string; ok: boolean; message?: string }> }>(
    apiClient.post('/system/reclaim', { target }),
  );
}

export function exportBackup() {
  return unwrap<Record<string, unknown>>(apiClient.post('/backup/export'));
}

/**
 * 备份恢复。后端已注册（router.go:299），但 handler 目前返回 501（未实现）。
 *
 * 后端路由：POST /backup/restore
 * 状态：后端能力可用，前端暂无 UI 入口 —— 这是待接线项，不是死代码。
 */
export function restoreBackup(payload: unknown) {
  return unwrap<Record<string, unknown>>(apiClient.post('/backup/restore', payload));
}

export function fetchBlockTemplates() {
  return unwrap<BlockTemplate[]>(apiClient.get('/block-pages/templates'));
}

export function fetchBlockPageConfig() {
  return unwrap<BlockPageConfig>(apiClient.get('/block-pages/config'));
}

export function updateBlockPageConfig(payload: BlockPageConfig) {
  return unwrap<BlockPageConfig>(apiClient.put('/block-pages/config', payload));
}

export function previewBlockPageConfig(payload: BlockPageConfig, signal?: AbortSignal) {
  return unwrap<BlockPagePreview>(apiClient.post('/block-pages/preview', payload, { signal }));
}

export function uploadBlockPageHTML(file: File, templateID?: string) {
  const form = new FormData();
  form.append('file', file);
  if (templateID) {
    form.append('template_id', templateID);
  }
  return unwrap<{ config: BlockPageConfig; filename: string; bytes: number }>(
    apiClient.post('/block-pages/upload', form, { headers: { 'Content-Type': 'multipart/form-data' } }),
  );
}

export function deleteCustomBlockPage() {
  return unwrap<BlockPageConfig>(apiClient.delete('/block-pages/custom'));
}

/**
 * 把 nginx 配置原文交给后端解析出站点候选（后端路由：POST /nginx/import）。
 *
 * 注意后端语义（见 internal/api/handler/ops.go:ImportNginx）：
 * - 这个接口只做**解析**，不落库。它返回解析出的 server 块，不会创建任何站点；
 *   真正建站要走 createSite。
 * - 请求体是纯文本，超过 1 MiB 会被拒（NGINX_IMPORT_TOO_LARGE）；
 *   只有读取请求体失败、超大、或单行超过 4 MiB 才会报错，其余情况一律返回
 *   解析结果——包括一个空数组，不会因为"没解析到东西"而报错。
 * - 能解析多少返回多少：既没有 server_name 也没有 proxy_pass 的 server 块会被
 *   静默丢弃，不会体现在返回值里。
 *
 * 前端入口：站点管理页的「从 Nginx 导入」对话框（web/src/pages/Sites/SitesPage.tsx）。
 */
export function importNginx(contents: string) {
  return unwrap<NginxImportSite[]>(apiClient.post('/nginx/import', contents, {
    headers: { 'Content-Type': 'text/plain' },
  }));
}

export function fetchEdgePolicy() {
  return unwrap<EdgeConfig>(apiClient.get('/edge'));
}

export function updateEdgePolicy(edge: EdgeConfig) {
  return unwrap<EdgeConfig>(apiClient.put('/edge', edge));
}

export function fetchAIConfig() {
  return unwrap<AIConfig>(apiClient.get('/ai/config'));
}

export function updateAIConfig(config: AIConfig) {
  return unwrap<AIConfig>(apiClient.put('/ai/config', config));
}

export function fetchAIModels(config?: Pick<AIModelConfig, 'provider' | 'api_base'> & { api_key?: string; allow_private_api_base?: boolean; model_list_path?: string; target?: 'assistant' | 'reasoning' | string }) {
  if (config) {
    return unwrap<{ items: AIModelInfo[]; total: number }>(apiClient.post('/ai/models', config, { timeout: 60_000 }));
  }
  return unwrap<{ items: AIModelInfo[]; total: number }>(apiClient.get('/ai/models', { timeout: 60_000 }));
}

export function fetchAIOpsUsage(query: { range: '1d' | '7d' | '30d' | '90d' | 'custom'; start?: string; end?: string }) {
  return unwrap<AIUsageSnapshot>(apiClient.get('/ai/ops/usage', { params: query }));
}

export function fetchAIOpsProviders() {
  return unwrap<AIProviderOpsResponse>(apiClient.get('/ai/ops/providers'));
}

export function testAIConnection(config: Pick<AIModelConfig, 'provider' | 'api_base' | 'model'> & { api_key?: string; allow_private_api_base?: boolean; target?: 'assistant' | 'reasoning' | string }) {
  return unwrap<{ ok: boolean; target: string }>(apiClient.post('/ai/test', config, { timeout: 60_000 }));
}

export function analyzeLog(entry: Record<string, unknown>, language?: string) {
  return unwrap<AttackAnalysis>(apiClient.post('/ai/analyze', { ...entry, language }, { timeout: AI_REQUEST_TIMEOUT_MS }));
}

export function analyzeLogReference(reference: string, language?: string) {
  return unwrap<AttackAnalysis>(apiClient.post('/ai/analyze', { reference, language }, { timeout: AI_REQUEST_TIMEOUT_MS }));
}

export async function analyzeLogReferenceStream(
  reference: string,
  language = '',
  onTrace?: (event: AIAssistantTraceEvent) => void,
  signal?: AbortSignal,
) {
  const response = await authenticatedFetch('/api/ai/analyze/stream', '/ai/analyze/stream', {
    method: 'POST',
    signal,
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ reference, language }),
  });
  const traceID = fetchResponseTraceID(response);
  if (!response.ok) {
    const errorBody = await readableFetchError(response);
    throw new APIRequestError(errorBody.message, errorBody.code ?? 'AI_ANALYSIS_STREAM_FAILED', response.status, errorBody.traceID ?? traceID);
  }
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json') || response.headers.get('x-cheesewaf-stream-fallback') === 'json') {
    const payload = await response.json() as Envelope<AttackAnalysis>;
    if (payload.error) {
      throw new APIRequestError(payload.error.message, payload.error.code, response.status, payload.error.event_id ?? payload.error.trace_id ?? traceID);
    }
    return payload.data as AttackAnalysis;
  }
  if (!response.body) {
    throw new APIRequestError('Streaming response body is not available.', 'AI_ANALYSIS_STREAM_UNAVAILABLE', response.status, traceID);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalAnalysis: AttackAnalysis | null = null;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split(/\n\n/);
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        const event = parseSSEBlock(part);
        if (!event) continue;
        if (event.event === 'trace') {
          onTrace?.(event.data as AIAssistantTraceEvent);
        } else if (event.event === 'done') {
          finalAnalysis = event.data as AttackAnalysis;
        } else if (event.event === 'error') {
          const payload = event.data as { message?: string; code?: string; event_id?: string; trace_id?: string };
          throw new APIRequestError(payload.message || 'AI analysis stream failed.', payload.code || 'AI_ANALYSIS_STREAM_FAILED', response.status, payload.event_id ?? payload.trace_id ?? traceID);
        }
      }
    }
    if (buffer.trim()) {
      const event = parseSSEBlock(buffer);
      if (event?.event === 'done') {
        finalAnalysis = event.data as AttackAnalysis;
      }
    }
  } catch (error) {
    if (error instanceof APIRequestError) {
      throw error;
    }
    if ((error as DOMException)?.name === 'AbortError') {
      throw new APIRequestError('AI analysis request was cancelled.', 'AI_ANALYSIS_CANCELLED', response.status, traceID);
    }
    throw new APIRequestError(
      streamInterruptedMessage('AI analysis stream was interrupted before completion', error),
      'AI_ANALYSIS_STREAM_INTERRUPTED',
      response.status,
      traceID,
      error,
    );
  }
  if (!finalAnalysis) {
    throw new APIRequestError(
      streamInterruptedMessage('AI analysis stream ended without a final result', 'missing final done event'),
      'AI_ANALYSIS_STREAM_INCOMPLETE',
      response.status,
      traceID,
    );
  }
  return finalAnalysis;
}

export function analyzeEvents(payload: { limit?: number; action?: string; category?: string; client_ip?: string; trace_id?: string; start?: string; end?: string; language?: string }) {
  return unwrap<AIEventsAnalysisResponse>(apiClient.post('/ai/events/analyze', payload, { timeout: AI_REQUEST_TIMEOUT_MS }));
}

export async function analyzeEventsStream(
  payload: { limit?: number; action?: string; category?: string; client_ip?: string; trace_id?: string; start?: string; end?: string; language?: string },
  onItem?: (analysis: AttackAnalysis) => void,
  onTrace?: (event: AIAssistantTraceEvent) => void,
  signal?: AbortSignal,
) {
  const response = await authenticatedFetch('/api/ai/events/analyze/stream', '/ai/events/analyze/stream', {
    method: 'POST',
    signal,
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });
  const traceID = fetchResponseTraceID(response);
  if (!response.ok) {
    const errorBody = await readableFetchError(response);
    throw new APIRequestError(errorBody.message, errorBody.code ?? 'AI_EVENTS_ANALYSIS_STREAM_FAILED', response.status, errorBody.traceID ?? traceID);
  }
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json') || response.headers.get('x-cheesewaf-stream-fallback') === 'json') {
    const envelope = await response.json() as Envelope<AIEventsAnalysisResponse>;
    if (envelope.error) {
      throw new APIRequestError(envelope.error.message, envelope.error.code, response.status, envelope.error.event_id ?? envelope.error.trace_id ?? traceID);
    }
    return envelope.data as AIEventsAnalysisResponse;
  }
  if (!response.body) {
    throw new APIRequestError('AI events analysis stream is not available.', 'AI_EVENTS_ANALYSIS_STREAM_UNAVAILABLE', response.status, traceID);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalResult: AIEventsAnalysisResponse | null = null;
  const pendingItems: AttackAnalysis[] = [];
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split(/\n\n/);
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        const event = parseSSEBlock(part);
        if (!event) {
          continue;
        }
        if (event.event === 'trace') {
          onTrace?.(event.data as AIAssistantTraceEvent);
        } else if (event.event === 'item') {
          pendingItems.push(event.data as AttackAnalysis);
        } else if (event.event === 'done') {
          finalResult = event.data as AIEventsAnalysisResponse;
        } else if (event.event === 'error') {
          const errorPayload = event.data as { message?: string; code?: string; event_id?: string; trace_id?: string };
          throw new APIRequestError(errorPayload.message || 'AI events analysis stream failed.', errorPayload.code || 'AI_EVENTS_ANALYSIS_STREAM_FAILED', response.status, errorPayload.event_id ?? errorPayload.trace_id ?? traceID);
        }
      }
    }
    if (buffer.trim()) {
      const event = parseSSEBlock(buffer);
      if (event?.event === 'done') {
        finalResult = event.data as AIEventsAnalysisResponse;
      }
    }
  } catch (error) {
    if (error instanceof APIRequestError) {
      throw error;
    }
    if ((error as DOMException)?.name === 'AbortError') {
      throw new APIRequestError('AI events analysis was cancelled.', 'AI_EVENTS_ANALYSIS_CANCELLED', response.status, traceID);
    }
    throw new APIRequestError(
      streamInterruptedMessage('AI events analysis stream was interrupted before completion', error),
      'AI_EVENTS_ANALYSIS_STREAM_INTERRUPTED',
      response.status,
      traceID,
      error,
    );
  }
  if (!finalResult) {
    throw new APIRequestError(
      streamInterruptedMessage('AI events analysis stream ended without a final result', 'missing final done event'),
      'AI_EVENTS_ANALYSIS_STREAM_INCOMPLETE',
      response.status,
      traceID,
    );
  }
  for (const item of pendingItems) {
    onItem?.(item);
  }
  return finalResult;
}

export function askAIAssistant(message: string, limit = 30, language?: string, deepThink = false) {
  return unwrap<AIAssistantReply>(apiClient.post('/ai/assistant', { message, limit, language, deep_think: deepThink }, { timeout: AI_REQUEST_TIMEOUT_MS }));
}

export async function askAIAssistantStream(
  message: string,
  limit = 30,
  language = '',
  deepThink = false,
  onTrace?: (event: AIAssistantTraceEvent) => void,
  signal?: AbortSignal,
) {
  const response = await authenticatedFetch('/api/ai/assistant/stream', '/ai/assistant/stream', {
    method: 'POST',
    signal,
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ message, limit, language, deep_think: deepThink }),
  });
  const traceID = fetchResponseTraceID(response);
  if (!response.ok) {
    const errorBody = await readableFetchError(response);
    throw new APIRequestError(errorBody.message, errorBody.code ?? 'AI_ASSISTANT_STREAM_FAILED', response.status, errorBody.traceID ?? traceID);
  }
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json') || response.headers.get('x-cheesewaf-stream-fallback') === 'json') {
    const payload = await response.json() as Envelope<AIAssistantReply>;
    if (payload.error) {
      throw new APIRequestError(payload.error.message, payload.error.code, response.status, payload.error.event_id ?? payload.error.trace_id ?? traceID);
    }
    return payload.data as AIAssistantReply;
  }
  if (!response.body) {
    throw new APIRequestError('Streaming response body is not available.', 'AI_ASSISTANT_STREAM_UNAVAILABLE', response.status);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalReply: AIAssistantReply | null = null;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split(/\n\n/);
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        const event = parseSSEBlock(part);
        if (!event) {
          continue;
        }
        if (event.event === 'trace') {
          onTrace?.(event.data as AIAssistantTraceEvent);
        } else if (event.event === 'done') {
          finalReply = event.data as AIAssistantReply;
        } else if (event.event === 'error') {
          const payload = event.data as { message?: string; code?: string; event_id?: string; trace_id?: string };
          throw new APIRequestError(payload.message || 'AI assistant stream failed.', payload.code || 'AI_ASSISTANT_STREAM_FAILED', response.status, payload.event_id ?? payload.trace_id ?? traceID);
        }
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      const event = parseSSEBlock(buffer);
      if (event?.event === 'done') {
        finalReply = event.data as AIAssistantReply;
      }
    }
  } catch (error) {
    if (error instanceof APIRequestError) {
      throw error;
    }
    if ((error as DOMException)?.name === 'AbortError') {
      throw new APIRequestError('AI assistant request was cancelled.', 'AI_ASSISTANT_CANCELLED', response.status, traceID);
    }
    throw new APIRequestError(
      streamInterruptedMessage('AI assistant stream was interrupted before completion', error),
      'AI_ASSISTANT_STREAM_INTERRUPTED',
      response.status,
      traceID,
      error,
    );
  }
  if (!finalReply) {
    throw new APIRequestError(
      streamInterruptedMessage('AI assistant stream ended without a final answer', 'missing final done event'),
      'AI_ASSISTANT_STREAM_INCOMPLETE',
      response.status,
      traceID,
    );
  }
  return finalReply;
}

export async function continueAIApprovalStream(
  approvalID: string,
  message: string,
  limit = 30,
  language = '',
  deepThink = false,
  onTrace?: (event: AIAssistantTraceEvent) => void,
  signal?: AbortSignal,
) {
  const response = await authenticatedFetch(`/api/ai/tools/approvals/${encodeURIComponent(approvalID)}/continue/stream`, '/ai/tools/approvals/continue/stream', {
    method: 'POST',
    signal,
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ message, limit, language, deep_think: deepThink }),
  });
  const traceID = fetchResponseTraceID(response);
  if (!response.ok) {
    const errorBody = await readableFetchError(response);
    throw new APIRequestError(errorBody.message, errorBody.code ?? 'AI_APPROVAL_CONTINUE_FAILED', response.status, errorBody.traceID ?? traceID);
  }
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json') || response.headers.get('x-cheesewaf-stream-fallback') === 'json') {
    const payload = await response.json() as Envelope<AIAssistantReply>;
    if (payload.error) {
      throw new APIRequestError(payload.error.message, payload.error.code, response.status, payload.error.event_id ?? payload.error.trace_id ?? traceID);
    }
    return payload.data as AIAssistantReply;
  }
  if (!response.body) {
    throw new APIRequestError('AI approval continuation stream is not available.', 'AI_APPROVAL_CONTINUE_STREAM_UNAVAILABLE', response.status);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalReply: AIAssistantReply | null = null;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split(/\n\n/);
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        const event = parseSSEBlock(part);
        if (!event) {
          continue;
        }
        if (event.event === 'trace') {
          onTrace?.(event.data as AIAssistantTraceEvent);
        } else if (event.event === 'done') {
          finalReply = event.data as AIAssistantReply;
        } else if (event.event === 'error') {
          const payload = event.data as { message?: string; code?: string; event_id?: string; trace_id?: string };
          throw new APIRequestError(payload.message || 'AI approval continuation failed.', payload.code || 'AI_APPROVAL_CONTINUE_FAILED', response.status, payload.event_id ?? payload.trace_id ?? traceID);
        }
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      const event = parseSSEBlock(buffer);
      if (event?.event === 'done') {
        finalReply = event.data as AIAssistantReply;
      }
    }
  } catch (error) {
    if (error instanceof APIRequestError) {
      throw error;
    }
    if ((error as DOMException)?.name === 'AbortError') {
      throw new APIRequestError('AI approval continuation was cancelled.', 'AI_APPROVAL_CONTINUE_CANCELLED', response.status, traceID);
    }
    throw await reconcileApprovalStreamFailure(approvalID, response, traceID, error);
  }
  if (!finalReply) {
    throw await reconcileApprovalStreamFailure(approvalID, response, traceID, 'missing final done event');
  }
  return finalReply;
}

export function runAISelfLearning(payload: { dry_run?: boolean; language?: string } = {}) {
  return unwrap<AISelfLearningReport>(apiClient.post('/ai/self-learning/run', payload, { timeout: AI_REQUEST_TIMEOUT_MS }));
}

export function fetchAITools() {
  return unwrap<AIToolDefinition[]>(apiClient.get('/ai/tools'));
}

/**
 * 已评估（2026-08-29）：**不接 UI**。修改本函数前请先读完这段，别直接当"待接线项"接出去。
 *
 * ## 结论一：这不是绕过审批流的后门（已逐行核实后端链路）
 *
 * handler 链路：internal/api/handler/ai_tools.go:36 ExecuteAITool
 *   -> ai_tools.go:272 executeAssistantTool -> internal/ai/assistant.go:28 Assistant.ExecuteTool。
 *
 * - 对 Modify/Destructive 工具（当前注册表只注册了 set_bot_challenge / set_protection_level
 *   两个 Modify，无 Destructive），assistant.go:41 强制要求 approval_id；为空时只走
 *   CreateForWithPreview 建一张 pending 审批单就返回，**根本不会调用 tool.Execute** ——
 *   internal/api/handler/ai_test.go:1182 用 "policy changed before approval" 断言了这点。
 * - 带 approval_id 时，internal/ai/approval.go:317 BeginExecutionForWithPreview 做 7 项校验：
 *   存在 / 未过期 / status == approved / 请求者 subject+session 一致 / 工具名一致 /
 *   参数摘要(sha256+salt)一致 / preview 摘要一致，任一不过即拒绝。
 * - 双人在环不受影响：pending -> approved 只能走 POST /ai/tools/approvals/{id}/approve，
 *   其 canDecideAIApproval（ai_tools.go:77）对 sensitivity >= Modify 禁止自批准
 *   （含换 session 重新登录）。请求者永远无法独自执行自己发起的写操作。
 * - 一次性：执行后 status -> executing -> executed，同一 approval_id 复用返回 400
 *   （ai_test.go:1225）。
 *
 * ## 结论二：仍然不接，三条理由
 *
 * 1. **历史理由，现已修复（2026-08-29）。** 曾经本端点对 ReadOnly 工具跳过审批校验直接
 *    tool.Execute（assistant.go:41 分支），随后对非空 approval_id 调 MarkExecuted，
 *    而 finishExecution 不校验请求者，可污染他人 in-flight 审批单终态。
 *    现已两层修复：① assistant.go 给该分支补 else，只读工具直接忽略 approval_id（入口锁）；
 *    ② approval.go:387 finishExecution 加 requesterMatches 校验，MarkExecuted /
 *    MarkExecutionFailed 签名改为带 actor（store 锁，编译期强制）。两层独立互补，
 *    均有变异测试验证。此条理由不再成立。
 *
 *    **仍需注意**：只读工具误传 approval_id 时会"先执行、后返回 400"，UI 易踩。
 *    （执行本身无害，但调用方会拿到 400。）
 * 2. **功能上零增量。** 正常流程已完整接线：askAIAssistantStream 建单 -> approveAIApproval
 *    -> continueAIApprovalStream 执行并出 AI 总结（AIAssistant.tsx）。本端点只是把"执行"
 *    这一刀单独暴露出来，没有任何 continue/stream 覆盖不到的场景。
 * 3. **可观测性更弱。** 本端点不产出 trace、不做 AI 总结，只有 HTTP 层 auditor 中间件与
 *    审批单据落盘（两条路共有）；continue/stream 额外回传逐事件 trace。
 *
 * ## 附：关于"ai_tools.go 测试覆盖率 0%"的记忆——已核实为不实
 * 全量 go test ./internal/api/handler/ 实测（covermode=count）该文件 54 个函数平均 77.3%：
 * ExecuteAITool 87.5%、executeAssistantTool 89.5%、canDecideAIApproval 75.0%。
 * 真正接近 0% 的反而是**前端正在用的** ContinueAIApprovalStream(0%) / canContinueAIApproval(0%)
 * / continueAIApproval(16%)。
 *
 * 后端路由：POST /ai/tools/execute（internal/api/router.go:289，require("use:ai") + aiUseLimit）
 * 前端现状：无任何调用方。保留此函数仅供 e2e / 排障手工调用，勿在 UI 中接线。
 */
export function executeAITool(name: string, args: Record<string, unknown> = {}, approvalID = '') {
  return unwrap<AIToolExecution>(apiClient.post('/ai/tools/execute', { name, args, approval_id: approvalID }));
}

export function approveAIApproval(id: string) {
  return unwrap<AIApprovalRequest>(apiClient.post(`/ai/tools/approvals/${encodeURIComponent(id)}/approve`, {}));
}

export function fetchAIApprovals(params?: { status?: string }) {
  return unwrap<AIApprovalList | AIApprovalRequest[]>(apiClient.get('/ai/tools/approvals', { params })).then((data) => (
    Array.isArray(data) ? { items: data, total: data.length } : data
  ));
}

export function fetchAIApproval(id: string) {
  return unwrap<AIApprovalRequest>(apiClient.get(`/ai/tools/approvals/${encodeURIComponent(id)}`));
}

export function rejectAIApproval(id: string) {
  return unwrap<AIApprovalRequest>(apiClient.post(`/ai/tools/approvals/${encodeURIComponent(id)}/reject`, {}));
}

async function authenticatedFetch(input: RequestInfo | URL, requestURL: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  const method = String(init.method ?? 'GET').toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const csrf = getCSRFToken();
    if (csrf) {
      headers.set(csrfHeaderName, csrf);
    }
  }
  const response = await fetch(input, { ...init, headers, credentials: 'same-origin' });
  if (response.status === 401) {
    try {
      const payload = await response.clone().json();
      const code = apiErrorCode(payload);
      if (code && sessionInvalidErrorCodes.has(code)) {
        handleUnauthorizedAuthFailure();
      }
    } catch {
      // A 401 without the canonical API error contract is not enough to destroy local session state.
    }
  }
  return response;
}

export function parseSSEBlock(block: string) {
  const lines = block.split(/\r?\n/);
  let event = 'message';
  const data: string[] = [];
  for (const line of lines) {
    if (line.startsWith('event:')) {
      event = line.slice(6).trim();
    } else if (line.startsWith('data:')) {
      data.push(line.slice(5).trimStart());
    }
  }
  if (data.length === 0) {
    return null;
  }
  try {
    return { event, data: JSON.parse(data.join('\n')) as unknown };
  } catch {
    return null;
  }
}

function requestPath(requestURL: string): string {
  try {
    return new URL(requestURL, 'https://cheesewaf.invalid').pathname.replace(/^\/api(?=\/|$)/, '') || '/';
  } catch {
    return '';
  }
}

function isCSRFExemptPath(path: string): boolean {
  return path === '/auth/login' || path === '/auth/captcha' || path === '/auth/captcha/verify'
    || path === '/setup' || path === '/setup/probe' || path === '/setup/draft';
}

function isRefreshExemptPath(path: string): boolean {
  return path === '/auth/login' || path === '/auth/refresh' || path === '/auth/logout'
    || path === '/auth/session' || path === '/setup' || path === '/setup/status'
    || path === '/setup/probe' || path === '/setup/draft';
}

async function reconcileApprovalStreamFailure(approvalID: string, response: Response, traceID: string | undefined, cause: unknown) {
  try {
    const approval = await fetchAIApproval(approvalID);
    return new APIRequestError(
      streamInterruptedMessage(`AI approval continuation stream ended while the server reports ${approval.status}`, cause),
      'AI_APPROVAL_CONTINUE_STATUS_RECONCILED',
      response.status,
      traceID,
      approval,
    );
  } catch (lookupError) {
    if (lookupError instanceof APIRequestError && lookupError.code === 'AI_APPROVAL_CONTINUE_STATUS_RECONCILED') {
      return lookupError;
    }
    return new APIRequestError(
      streamInterruptedMessage('AI approval continuation status could not be confirmed', cause),
      'AI_APPROVAL_CONTINUE_STATUS_UNKNOWN',
      response.status,
      traceID,
      lookupError,
    );
  }
}

async function readableFetchError(response: Response): Promise<{ message: string; code?: string; traceID?: string }> {
  const text = await response.text().catch(() => '');
  if (!text) {
    return { message: `${response.status} ${response.statusText}`, traceID: fetchResponseTraceID(response) };
  }
  try {
    const parsed = JSON.parse(text) as Envelope<unknown>;
    return {
      message: parsed.error?.message || text,
      code: apiErrorCode(parsed),
      traceID: parsed.error?.event_id ?? parsed.error?.trace_id ?? fetchResponseTraceID(response),
    };
  } catch {
    return { message: text, traceID: fetchResponseTraceID(response) };
  }
}

function streamInterruptedMessage(prefix: string, error: unknown) {
  const cause = error instanceof Error ? error.message : String(error || '');
  const detail = cause.trim() ? ` Cause: ${cause.trim()}.` : '';
  return `${prefix}.${detail} The server keeps the stream alive with heartbeats; check provider latency, reverse proxy buffering, or network stability.`;
}
