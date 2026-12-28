import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router';
import { fetchLogs, fetchMonitorSummary, fetchSites } from '../../api/client';
import { currentAccount, hasScope } from '../../authProfile';
import { usePageVisibility } from '../../hooks/usePollingVisibility';
import { logQuery, readPeriod, summarize, windowFor, withPeriod, type Period } from './overviewModel';

async function fetchWindow(period: Period | 1, site: string, limit: number) {
  // Keep the requested bounds with the response so that slow requests,
  // background updates and paused charts cannot shift bucket positions.
  const window = windowFor(period);
  return { ...window, response: await fetchLogs(logQuery(window, site, limit)) };
}

export function useOverview(interval: number, paused: boolean) {
  const [params, setParams] = useSearchParams();
  const account = useMemo(currentAccount, []);
  const period = useMemo(() => readPeriod(params), [params]);
  const canMonitor = hasScope(account, 'read:monitor');
  const canReadLogs = hasScope(account, 'read:logs');
  const canReadSites = hasScope(account, 'read:sites');
  const canReclaim = hasScope(account, 'write:system');
  const siteId = canReadSites && canReadLogs ? params.get('site_id') ?? '' : '';
  const visible = usePageVisibility();
  const poll = !paused && visible;
  const defaults = { refetchOnWindowFocus: !paused, retry: false };
  // Disabling polling alone does not block invalidations from realtime events.
  // A newly selected window still needs an initial load while paused.
  const observe = ({ state }: { state: { dataUpdatedAt: number; errorUpdatedAt: number } }) =>
    poll || (!state.dataUpdatedAt && !state.errorUpdatedAt);
  const monitor = useQuery({
    ...defaults,
    queryKey: ['monitor-summary'],
    queryFn: fetchMonitorSummary,
    refetchInterval: poll ? interval : false,
    enabled: (query) => canMonitor && observe(query),
    staleTime: interval * 0.8,
  });
  const sites = useQuery({
    ...defaults,
    queryKey: ['sites'],
    queryFn: fetchSites,
    enabled: (query) => canReadSites && observe(query),
    refetchInterval: poll ? 60_000 : false,
    staleTime: 60_000,
  });
  const periodLogs = useQuery({
    ...defaults,
    queryKey: ['dashboard-period-logs', period, siteId],
    queryFn: () => fetchWindow(period, siteId, 1000),
    enabled: (query) => canReadLogs && observe(query) && (typeof period === 'number' || !query.state.dataUpdatedAt),
    refetchInterval: poll && typeof period === 'number' ? 10_000 : false,
    staleTime: 9_000,
  });
  const live = useQuery({
    ...defaults,
    queryKey: ['dashboard-live-logs', siteId],
    queryFn: () => fetchWindow(1, siteId, 180),
    enabled: (query) => canReadLogs && observe(query),
    refetchInterval: poll ? interval : false,
    staleTime: interval * 0.8,
  });
  const summary = useMemo(() => periodLogs.data && summarize(periodLogs.data), [periodLogs.data]);
  const pulse = useMemo(() => live.data && summarize(live.data, true), [live.data]);
  function selectPeriod(next: Period) {
    setParams((prev) => withPeriod(prev, next));
  }

  function selectSite(id: string) {
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      if (id) next.set('site_id', id);
      else next.delete('site_id');
      return next;
    });
  }

  async function refresh() {
    await Promise.all([
      canMonitor && monitor.refetch(),
      canReadSites && sites.refetch(),
      canReadLogs && periodLogs.refetch(),
      canReadLogs && live.refetch(),
    ]);
  }

  return {
    canMonitor, canReadLogs, canReadSites, canReclaim, siteId, selectSite, period, selectPeriod,
    summary, pulse, monitor, sites, periodLogs, live, refresh,
  };
}

export type Overview = ReturnType<typeof useOverview>;
