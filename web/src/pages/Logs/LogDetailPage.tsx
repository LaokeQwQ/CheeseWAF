import type { Translator } from '@/i18n';
import { useQuery } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams, useSearchParams } from 'react-router';
import { ArrowLeft, FileText } from 'lucide-react';
import { Spinner } from '@/components/ui';
import { fetchLogEvent } from '../../api/client';
import PolicyDecisionCard from '../../components/PolicyDecisionCard';
import QueryErrorState from '../../components/QueryErrorState';
import type { LogEntry } from '../../types/api';
import { displaySeverity, formatLogLocation } from '../../utils/display';
import { logActionLabel, logIdentity, logParams, readLogFilters } from './logFilters';
import LogAnalysis from './LogAnalysis';
import './logs.css';
import './logDetail.css';

export default function LogDetailPage() {
  const { t } = useTranslation();
  const [params] = useSearchParams();
  const query = logParams(readLogFilters(params)).toString();
  const { traceId = '' } = useParams();
  const { data: event, isLoading, error, isFetching, refetch } = useQuery({
    queryKey: ['log-detail', traceId],
    queryFn: () => fetchLogEvent(traceId),
    enabled: Boolean(traceId),
    retry: false,
  });

  return (
    <section className="page-surface log-detail-page">
      <header className="log-heading">
        <h1>{t('logs.eventDetail')}</h1>
        <Link className="record-back" to={{ pathname: '/logs', search: query }} replace>
          <ArrowLeft size={16} aria-hidden="true" />
          {t('logs.backToLogs')}
        </Link>
      </header>
      {isLoading && <div className="flex justify-center py-16"><Spinner /></div>}
      {error && <QueryErrorState message={error.message} retrying={isFetching} onRetry={() => void refetch()} />}
      {event && (
        <>
          <RecordSummary entry={event} />
          <LogAnalysis key={traceId} reference={event.trace_id || event.id || traceId} />
          <PolicyDecisionCard metadata={event.metadata} />
          <RequestEvidence entry={event} />
        </>
      )}
    </section>
  );
}

function RecordSummary({ entry }: { entry: LogEntry }) {
  const { t, i18n } = useTranslation();
  const { Icon, category } = logIdentity(entry, t);
  return (
    <section className="record-surface">
      <div className="record-heading">
        <h2>
          <Icon size={18} aria-hidden="true" />
          {category}
        </h2>
        <span className="log-outcome" data-action={entry.action}>{logActionLabel(entry.action, t)}</span>
        {entry.severity && <span className="record-severity">{displaySeverity(entry.severity, t)}</span>}
        <time dateTime={entry.timestamp}>{formatTime(entry.timestamp, i18n?.resolvedLanguage)}</time>
      </div>
      <div className="record-request">
        <strong><span className="sr-only">{t('logs.method')}: </span>{entry.method || '—'}</strong>
        <code><span className="sr-only">{t('logs.path')}: </span>{entry.uri || '—'}</code>
        <span>{t('logs.status')} <b>{entry.status_code || '—'}</b></span>
        <span>{t('logs.latency')} <b>{formatLatency(entry.latency)}</b></span>
      </div>
      <dl className="record-facts">
        <DetailKV label={t('logs.source')} value={entry.client_ip} />
        <DetailKV label={t('dashboard.ipLocation')} value={formatLogLocation(entry, t)} />
        <DetailKV label={t('logs.site')} value={entry.site_id} />
        <DetailKV label={t('logs.detector')} value={entry.detector_id} />
        <DetailKV label={t('logs.trace')} value={entry.trace_id || entry.id} />
      </dl>
      <OpsSignalsCard metadata={entry.metadata} t={t} />
    </section>
  );
}

function RequestEvidence({ entry }: { entry: LogEntry }) {
  const { t } = useTranslation();
  const fields = [
    { label: t('logs.message'), value: entry.message },
    { label: t('logs.payload'), value: entry.payload },
    { label: t('logs.userAgent'), value: entry.user_agent },
    { label: t('logs.metadata'), value: formatMetadata(entry.metadata) },
  ].filter((field) => field.value?.trim());
  return (
    <section className="record-surface">
      <div className="record-heading">
        <h2><FileText size={17} aria-hidden="true" />{t('logs.requestEvidence')}</h2>
      </div>
      {fields.length ? (
        <dl className="record-evidence">
          {fields.map(({ label, value }) => (
            <DetailKV key={label} label={label} value={<pre>{value}</pre>} />
          ))}
        </dl>
      ) : <p className="record-empty">{t('common.noData')}</p>}
    </section>
  );
}

function DetailKV({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{value || '—'}</dd>
    </div>
  );
}

function OpsSignalsCard({
  metadata,
  t,
}: {
  metadata?: Record<string, unknown>;
  t: Translator;
}) {
  if (!metadata) {
    return null;
  }
  const budgetExhausted = metadata.detection_budget_exhausted === true || metadata.detection_budget_exhausted === 'true';
  const budgetPolicy = typeof metadata.budget_exhausted_policy === 'string' ? metadata.budget_exhausted_policy : '';
  const semanticSkipped = typeof metadata.semantic_skipped === 'string' ? metadata.semantic_skipped : '';
  const anomaly = metadata.semantic_anomaly_score;
  const anomalyText = typeof anomaly === 'number' && Number.isFinite(anomaly)
    ? String(anomaly)
    : typeof anomaly === 'string' && anomaly.trim()
      ? anomaly
      : '';
  if (!budgetExhausted && !budgetPolicy && !semanticSkipped && !anomalyText) {
    return null;
  }
  return (
    <section className="record-signals">
      <h3>{t('logs.opsSignals')}</h3>
      <dl className="record-facts">
        {budgetExhausted ? <DetailKV label={t('logs.budgetExhausted')} value={t('common.enabled')} /> : null}
        {budgetPolicy ? <DetailKV label={t('logs.budgetPolicy')} value={budgetPolicy} /> : null}
        {semanticSkipped ? <DetailKV label={t('logs.semanticSkipped')} value={semanticSkipped} /> : null}
        {anomalyText ? <DetailKV label={t('logs.anomalyScore')} value={anomalyText} /> : null}
      </dl>
    </section>
  );
}

function formatMetadata(metadata?: Record<string, unknown>) {
  if (!metadata || Object.keys(metadata).length === 0) {
    return '';
  }
  return JSON.stringify(metadata, null, 2);
}

function formatTime(value: string, locale?: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value || '-';
  }
  return date.toLocaleString(locale);
}

function formatLatency(nanoseconds: number) {
  if (!Number.isFinite(nanoseconds) || nanoseconds <= 0) {
    return '0ms';
  }
  return `${(nanoseconds / 1_000_000).toFixed(1)}ms`;
}
