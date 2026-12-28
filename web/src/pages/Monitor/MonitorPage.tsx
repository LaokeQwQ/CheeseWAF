import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Pause, Play, RefreshCw } from 'lucide-react';
import { fetchMonitorSummary } from '../../api/client';
import QueryErrorState from '../../components/QueryErrorState';
import { usePollingVisibility } from '../../hooks/usePollingVisibility';
import { AlertQueue } from './AlertQueue';
import { NotifierChannels } from './NotifierChannels';
import { RuntimePanel } from './RuntimePanel';
import './monitoring.css';

const intervalSeconds = 15;

export default function MonitorPage() {
  const { t, i18n } = useTranslation();
  const client = useQueryClient();
  const [paused, setPaused] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const interval = usePollingVisibility(paused ? false : intervalSeconds * 1000);
  const monitor = useQuery({
    queryKey: ['monitor-summary'],
    enabled: !paused,
    refetchOnWindowFocus: !paused,
    queryFn: fetchMonitorSummary,
    refetchInterval: interval,
    refetchOnReconnect: !paused,
    retry: false,
  });
  const snapshot = monitor.data?.snapshot;
  const updatedAt = Date.parse(snapshot?.generated_at ?? '') || monitor.dataUpdatedAt;
  const toggle = t(paused ? 'dashboard.resumeAutoRefresh' : 'dashboard.pauseAutoRefresh');

  async function refresh() {
    setRefreshing(true);
    try {
      await Promise.all([
        monitor.refetch(),
        client.refetchQueries({ queryKey: ['monitor-notifiers'], type: 'active' }),
      ]);
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <section className="monitoring" aria-labelledby="monitor-title">
      <header className="monitoring-bar">
        <h1 id="monitor-title">{t('monitor.title')}</h1>
        {!!updatedAt && (
          <time dateTime={new Date(updatedAt).toISOString()}>
            {t('monitor.updated', { time: new Date(updatedAt).toLocaleTimeString(i18n?.language, { hourCycle: 'h23' }) })}
          </time>
        )}
        <div className="monitoring-controls">
          <button type="button" onClick={() => setPaused(!paused)} aria-pressed={paused} aria-label={toggle} title={toggle}>
            {paused ? <Play size={15} /> : <Pause size={15} />}
            {intervalSeconds}s
          </button>
          <button type="button" onClick={refresh} aria-label={t('dashboard.manualRefresh')} title={t('dashboard.manualRefresh')}
            disabled={refreshing || monitor.isFetching} aria-busy={refreshing}>
            <RefreshCw size={15} />
          </button>
        </div>
      </header>

      {monitor.isError && (
        <QueryErrorState onRetry={() => void monitor.refetch()} retrying={monitor.isFetching} />
      )}
      <div className="monitoring-layout">
        <div className="monitoring-stream">
          {(!monitor.isError || monitor.data) && (
            <AlertQueue alerts={monitor.data?.alerts ?? []} loading={monitor.isLoading} />
          )}
          <NotifierChannels />
        </div>
        {(!monitor.isError || snapshot) && <RuntimePanel snapshot={snapshot} loading={monitor.isLoading} />}
      </div>
    </section>
  );
}
