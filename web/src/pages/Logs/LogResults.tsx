import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ChevronLeft, ChevronRight, RefreshCw, SearchX } from 'lucide-react';
import { Button, Empty } from '@/components/ui';
import { fetchLogs } from '../../api/client';
import QueryErrorState from '../../components/QueryErrorState';
import { usePollingVisibility } from '../../hooks/usePollingVisibility';
import type { LogEntry } from '../../types/api';
import { formatLogLocation } from '../../utils/display';
import { logActionLabel, logIdentity, logRequestFilters, type LogFilters } from './logFilters';

const PAGE_SIZE = 8;
type Cursor = { time: string; id: string };
type Snapshot = { watermark: Cursor; before: Cursor[]; total: number };

function cursorFor(entry?: LogEntry): Cursor | undefined {
  const id = entry?.id || entry?.trace_id;
  return entry?.timestamp && id ? { time: entry.timestamp, id } : undefined;
}

type ResultsProps = {
  filters: LogFilters;
  query: string;
  filtered: boolean;
  clear: () => void;
};

export default function LogResults({ filters, query, filtered, clear }: ResultsProps) {
  const { t } = useTranslation();
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [refreshing, setRefreshing] = useState(false);
  const before = snapshot?.before.at(-1);
  const page = (snapshot?.before.length ?? 0) + 1;
  const interval = usePollingVisibility(snapshot || filters.end ? false : 8_000);
  const request = {
    ...logRequestFilters(filters),
    limit: PAGE_SIZE,
    before: before?.time,
    before_id: before?.id,
    watermark: snapshot?.watermark.time,
    watermark_id: snapshot?.watermark.id,
  };
  const { data, isLoading, isError, isFetching, refetch } = useQuery({
    queryKey: ['logs', request],
    queryFn: () => fetchLogs(request),
    refetchInterval: interval,
    retry: false,
  });
  const rows = data?.items ?? [];
  const total = snapshot?.total ?? data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const watermark = snapshot?.watermark ?? cursorFor(rows[0]);
  const next = cursorFor(rows.at(-1));

  // Freeze the total and newest entry only when leaving page one. A poll
  // cannot replace an active cursor, and returning to page one goes live again.
  function advance() {
    if (!watermark || !next || page >= pages) return;
    setSnapshot({ watermark, total, before: [...(snapshot?.before ?? []), next] });
  }

  function back() {
    if (!snapshot) return;
    setSnapshot(snapshot.before.length === 1 ? undefined : { ...snapshot, before: snapshot.before.slice(0, -1) });
  }

  return (
    <>
      <div className="log-body" aria-busy={isLoading || refreshing}>
        <div className="log-columns log-labels" aria-hidden="true">
          <span className="log-type">{t('logs.category')}</span>
          <span className="log-ip">{t('logs.source')}</span>
          <span className="log-path">{t('logs.path')}</span>
          <span className="log-action">{t('logs.action')}</span>
          <span className="log-time">{t('logs.time')}</span>
        </div>
        {isLoading ? (
          <div aria-label={t('common.loading')} role="status">
            {Array.from({ length: 4 }, (_, i) => <div key={i} className="log-skeleton" aria-hidden="true" />)}
          </div>
        ) : isError ? (
          <QueryErrorState onRetry={() => void refetch()} retrying={isFetching} />
        ) : rows.length === 0 ? (
          <Empty description={t(filtered ? 'logs.noMatch' : 'common.noData')}>
            <SearchX size={24} aria-hidden="true" />
            {filtered && <Button variant="link" onClick={clear}>{t('logs.clearFilters')}</Button>}
          </Empty>
        ) : (
          <ul className="log-list">
            {rows.map((entry, index) => (
              <li key={entry.id || entry.trace_id || index}>
                <LogRow entry={entry} query={query} />
              </li>
            ))}
          </ul>
        )}
      </div>

      {((!isError && !isLoading) || snapshot) && (
        <footer className="log-footer">
          <div className="log-count" aria-live="polite">
            {t('logs.results', { count: total })}
          </div>
          {!isError && (
            <div className="log-update">
              <span>{t(snapshot || filters.end ? 'logs.snapshot' : 'logs.refreshInterval')}</span>
              <Button
                variant="ghost"
                size="icon"
                aria-label={t('common.refresh')}
                title={t('common.refresh')}
                aria-busy={refreshing}
                disabled={refreshing}
                onClick={async () => {
                  setRefreshing(true);
                  try { await refetch(); } finally { setRefreshing(false); }
                }}
              >
                <RefreshCw size={15} aria-hidden="true" />
              </Button>
            </div>
          )}
          {pages > 1 && (
            <div className="log-pager">
              <Button size="icon" variant="outline" aria-label={t('common.prev')} disabled={!snapshot} onClick={back}>
                <ChevronLeft size={15} aria-hidden="true" />
              </Button>
              <span aria-live="polite">{page} / {pages}</span>
              <Button size="icon" variant="outline" aria-label={t('common.nextPage')}
                disabled={!watermark || !next || isError || page >= pages} onClick={advance}>
                <ChevronRight size={15} aria-hidden="true" />
              </Button>
            </div>
          )}
        </footer>
      )}
    </>
  );
}

function LogRow({ entry, query }: { entry: LogEntry; query: string }) {
  const { t, i18n } = useTranslation();
  const trace = entry.trace_id || entry.id;
  const location = formatLogLocation(entry, t);
  const { Icon, category } = logIdentity(entry, t);
  const action = logActionLabel(entry.action, t);
  const time = Date.parse(entry.timestamp);
  const timestamp = Number.isFinite(time) ? new Date(time) : undefined;
  const language = i18n?.resolvedLanguage;
  const contents = (
    <>
      <span className="log-type" title={category}>
        <Icon size={16} aria-hidden="true" />
        <span>{category}</span>
      </span>
      <code className="log-trace" title={trace}>{trace || '—'}</code>
      <span className="log-ip" title={entry.client_ip}>{entry.client_ip || '—'}</span>
      <span className="log-geo" title={location}>{location}</span>
      <span className="log-path" title={entry.uri}>
        <span>{entry.method}</span>
        <code>{entry.uri || '—'}</code>
      </span>
      <span className="log-context" title={entry.site_id}>
        {entry.status_code || '—'}{entry.site_id && <> · {entry.site_id}</>}
      </span>
      <span className="log-action log-outcome" data-action={entry.action}>{action}</span>
      <time className="log-time" dateTime={entry.timestamp} title={timestamp?.toLocaleString(language)}>
        {timestamp?.toLocaleTimeString(language, { hourCycle: 'h23' }) ?? '—'}
      </time>
      <span className="log-date">{timestamp?.toLocaleDateString(language)}</span>
      {trace && <ChevronRight className="log-chevron" size={16} aria-hidden="true" />}
    </>
  );
  if (!trace) return <div className="log-columns log-row">{contents}</div>;
  return (
    <Link
      className="log-columns log-row"
      to={{ pathname: '/logs/' + encodeURIComponent(trace), search: query }}
      title={t('logs.viewDetail')}
    >
      <span className="sr-only">{t('logs.viewDetail')}: </span>
      {contents}
    </Link>
  );
}
