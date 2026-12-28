import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Activity, Clock3, Info, ShieldCheck } from 'lucide-react';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui';
import { percent } from '../../utils/uiFormat';
import QueryErrorState from '../../components/QueryErrorState';
import { formatStamp, logsLink, number, type OverviewSummary } from './overviewModel';
import { ChartZoom, PulseChart, TrafficChart } from './TrafficChart';
import type { Overview } from './useOverview';

function SampleNote({ summary }: { summary: OverviewSummary }) {
  const { t } = useTranslation();
  if (!summary.sampled) return null;
  const values = { total: number(summary.total), count: number(summary.requests) };
  const hint = t('dashboard.sampleInfo', values);
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button type="button" className="overview-sample" aria-label={hint}>
          <Info size={14} /> {t('dashboard.sample', values)}
        </button>
      </TooltipTrigger>
      <TooltipContent>{hint}</TooltipContent>
    </Tooltip>
  );
}

function LivePulse({ data, paused }: { data: Overview; paused: boolean }) {
  const { t } = useTranslation();
  const { live, pulse } = data;
  if (live.isError) return <QueryErrorState title={t('dashboard.realtime') + ' · ' + t('common.loadFailed')} retrying={live.isFetching} onRetry={() => void live.refetch()} />;
  return (
    <div className="overview-live" aria-label={t('dashboard.realtime')} data-paused={paused}>
      <span className="overview-live-label"><Activity size={16} />{paused ? t('dashboard.autoRefreshPaused') : t('dashboard.last60s')}</span>
      {pulse && <>
        <PulseChart pulse={pulse} />
        <div className="overview-live-counts">
          <span>{t('dashboard.liveRate')}<b>{Number((pulse.total / 60).toFixed(1))}/s</b></span>
          <span>{t('dashboard.liveRequests')}<b>{number(pulse.total)}</b></span>
          <span>{t('dashboard.liveBlocked')}<b>{pulse.sampled ? '≥' : ''}{number(pulse.blocked)}</b></span>
        </div>
        <SampleNote summary={pulse} />
      </>}
    </div>
  );
}

export function TrafficPanel({ data, paused }: { data: Overview; paused: boolean }) {
  const { t } = useTranslation();
  const { summary, periodLogs, siteId } = data;
  const [zoom, setZoom] = useState(1);
  const window = periodLogs.data;
  const unavailable = !window || !summary || periodLogs.isError;
  return (
    <section className="overview-panel overview-traffic">
      <header className="overview-heading">
        <h2>{t('dashboard.totals')}</h2>
        {window && !unavailable && (summary.sampled
          ? <SampleNote summary={summary} />
          : <span className="overview-times">{formatStamp(window.start, 'full')} – {formatStamp(window.end, 'full')}</span>
        )}
        {!unavailable && summary.requests > 0 && summary.points.length > 2 && <ChartZoom zoom={zoom} setZoom={setZoom} />}
      </header>
      {unavailable ? (
        <div className="overview-blank">
          {periodLogs.isError
            ? <QueryErrorState retrying={periodLogs.isFetching} onRetry={() => void periodLogs.refetch()} />
            : t('common.loading')}
        </div>
      ) : (
        <>
          <div className="overview-readings">
            <Link to={logsLink(window, siteId, { kind: 'all' })}>
              <span><i />{t('dashboard.totalRequests')}</span>
              <strong>{number(summary.requests)}</strong>
            </Link>
            <Link to={logsLink(window, siteId, { action: 'block' })}>
              <span><i className="overview-block" />{t('dashboard.totalBlocked')}</span>
              <strong>{number(summary.blocked)}</strong>
            </Link>
            <div>
              <span><ShieldCheck size={14} />{t('dashboard.blockRate')}</span>
              <strong>{percent(summary.blocked, summary.requests)}</strong>
            </div>
            <div title={t('dashboard.responseSpeedHint')}>
              <span><Clock3 size={14} />{t('dashboard.responseSpeed')}</span>
              <strong>{summary.latency ?? '—'}{summary.latency && <small>ms</small>}</strong>
            </div>
          </div>
          {summary.requests ? (
            <TrafficChart key={zoom} summary={summary} zoom={zoom} />
          ) : (
            <div className="overview-blank"><Activity size={32} />{summary.sampled ? t('common.noData') : t('dashboard.noTraffic')}</div>
          )}
        </>
      )}
      <LivePulse data={data} paused={paused} />
    </section>
  );
}
