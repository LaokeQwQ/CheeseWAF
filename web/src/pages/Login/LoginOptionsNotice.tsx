import { useTranslation } from 'react-i18next';
import { AlertTriangle, Clock3, RefreshCcw, Server, WifiOff } from 'lucide-react';
import { Button } from '@/components/ui';
import { APIRequestError } from '../../api/client';
import type { LoginOptionsFailure } from './useLoginOptions';

type LoginOptionsErrorKind = 'network' | 'timeout' | 'gateway' | 'unavailable' | 'server' | 'unknown';

function classifyLoginOptionsError(error: unknown): LoginOptionsErrorKind {
  const apiError = error instanceof APIRequestError ? error : null;
  const code = apiError?.code;
  const status = apiError?.status;
  const message = error instanceof Error ? error.message : String(error ?? '');
  if (code === 'NETWORK_ERROR' || /network|fetch|connect/i.test(message)) return 'network';
  if (code === 'REQUEST_TIMEOUT' || status === 408 || status === 504 || /timeout|timed out/i.test(message)) return 'timeout';
  if (status === 502 || /bad gateway|gateway/i.test(message)) return 'gateway';
  if (status === 503 || /unavailable|temporarily unavailable/i.test(message)) return 'unavailable';
  if ((status ?? 0) >= 500 || /server error|internal server/i.test(message)) return 'server';
  return 'unknown';
}

function LoginOptionsErrorIcon({ kind }: { kind: LoginOptionsErrorKind }) {
  if (kind === 'network') return <WifiOff size={20} strokeWidth={1.8} />;
  if (kind === 'timeout') return <Clock3 size={20} strokeWidth={1.8} />;
  if (kind === 'gateway' || kind === 'unavailable' || kind === 'server') return <Server size={20} strokeWidth={1.8} />;
  return <AlertTriangle size={20} strokeWidth={1.8} />;
}

export function LoginOptionsNotice({ failure, onRetry }: { failure: LoginOptionsFailure; onRetry: () => void }) {
  const { t } = useTranslation();
  const { error, retrying } = failure;
  const kind = classifyLoginOptionsError(error);
  const detail = error instanceof APIRequestError && error.status === 502
    ? t('login.optionsError.gateway.detail')
    : error instanceof Error && error.message.trim() ? error.message : t('login.optionsLoadFailed');

  return (
    <div
      className={`login-options-error login-options-error-${kind}${retrying ? ' login-options-error-loading' : ''}`}
      role="alert"
      aria-live="polite"
      aria-busy={retrying}
    >
      <span className="login-options-error-icon" aria-hidden="true">
        <LoginOptionsErrorIcon kind={kind} />
      </span>
      <strong>{t(`login.optionsError.${kind}.title`)}</strong>
      <Button type="button" className="login-options-retry-button" variant="ghost" size="sm" loading={retrying} aria-busy={retrying} onClick={onRetry}>
        {!retrying && <RefreshCcw size={14} aria-hidden="true" />}
        <span>{t('common.retry')}</span>
      </Button>
      <p>{detail}</p>
    </div>
  );
}
