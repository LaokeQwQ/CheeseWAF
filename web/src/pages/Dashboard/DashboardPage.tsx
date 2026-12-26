import type { Translator } from '@/i18n';
import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Activity, Bot, ChevronRight, Code2, Cpu, Database, DoorOpen, FileWarning, Fingerprint, Gauge, Globe, HardDrive, Maximize2, MemoryStick, Network, Pause, Play, Recycle, RotateCcw, Server, Shield, ShieldAlert, ShieldCheck, Terminal, Zap, type LucideIcon } from 'lucide-react';
import {
  Badge,
  Button,
  Input,
  Progress,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Spinner,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
  toast,
} from '@/components/ui';
import { fetchLogs, fetchMonitorSummary, fetchSites, reclaimSystemResources } from '../../api/client';
import QueryErrorState from '../../components/QueryErrorState';
import type { LogEntry, LogQuery } from '../../types/api';
import { displayAction, displayCategory, formatLogLocation } from '../../utils/display';
import { usePollingVisibility } from '../../hooks/usePollingVisibility';

const threatColors = ['var(--accent-danger)', 'var(--accent-warning)', 'var(--accent-purple)', 'var(--accent-info)'];
const threatCategoryIcons: Record<string, LucideIcon> = {
  acl: Network,
  apisec: Network,
  api_security: Network,
  bot: Bot,
  challenge: Shield,
  custom_rule: Code2,
  detection_budget: Gauge,
  detection_incomplete: Gauge,
  fingerprint: Fingerprint,
  geoip: Globe,
  ip_access: Network,
  lfi: FileWarning,
  log4shell: Code2,
  nosqli: Database,
  protocol_enforcement: ShieldCheck,
  ratelimit: Gauge,
  rce: Terminal,
  request_too_large: FileWarning,
  response: Activity,
  semantic: Activity,
  sqli: Database,
  shellshock: Terminal,
  ssrf: Globe,
  ssti: Code2,
  threat_intel: ShieldAlert,
  tamper: ShieldAlert,
  webshell: Code2,
  xss: Code2,
  xxe: FileWarning,
  waiting_room: DoorOpen,
};
const nonThreatCategoryKeys = new Set([
  'access',
  'allow',
  'adapter_telemetry',
  'cache',
  'cache_hit',
  'detection_budget',
  'detection_incomplete',
  'health',
  'normal',
  'other',
  'pass',
  'proxy_error',
  'redirect',
  'ui_error',
  'unknown',
]);
const realtimeWindowSeconds = 60;
const totalsRefreshMs = 10_000;
const refreshOptions = [1000, 3000, 5000, 10000];
const customStatsRangeValue = -1;
/** Wheel-zoom floor: never show a thinner slice than this fraction of the period. */
const CHART_MIN_WINDOW_RATIO = 0.25;
/**
 * Minimum horizontal scale per bucket (px). Time labels like "08:42" need ~40px+;
 * below this they ellipsis into "0....".
 */
const CHART_MIN_BUCKET_WIDTH_PX = 48;
const statsRangeOptions = [
  { value: 30, labelKey: 'dashboard.last30m' },
  { value: 60, labelKey: 'dashboard.last60m' },
  { value: 360, labelKey: 'dashboard.last6h' },
  { value: 1440, labelKey: 'dashboard.last24h' },
  { value: 10080, labelKey: 'dashboard.last7d' },
  { value: customStatsRangeValue, labelKey: 'dashboard.customRange' },
];
const defaultCustomRange = () => {
  const end = new Date();
  const start = new Date(end.getTime() - 6 * 60 * 60 * 1000);
  return [start.toISOString(), end.toISOString()] as [string, string];
};

export default function DashboardPage() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [statsRange, setStatsRange] = useState(60);
  const [refreshMs, setRefreshMs] = useState(3000);
  const [customRange, setCustomRange] = useState<[string, string]>(() => defaultCustomRange());
  /** 1 = full period; lower = wheel-zoom into the latest segment. */
  const [chartWindowRatio, setChartWindowRatio] = useState(1);
  const totalsChartRef = useRef<HTMLDivElement | null>(null);
  // Hooks must run unconditionally, so the visibility-aware intervals are
  // always computed and the pause flag is applied to the results afterwards.
  const [livePaused, setLivePaused] = useState(false);
  const liveVisibility = usePollingVisibility(refreshMs);
  const totalsVisibility = usePollingVisibility(totalsRefreshMs);
  const sitesVisibility = usePollingVisibility(60_000);
  const liveRefreshInterval = livePaused ? false : liveVisibility;
  const totalsRefreshInterval = livePaused ? false : totalsVisibility;
  const sitesRefreshInterval = livePaused ? false : sitesVisibility;

  useEffect(() => {
    const el = totalsChartRef.current;
    if (!el) {
      return undefined;
    }
    function onWheel(event: globalThis.WheelEvent) {
      // Keep vertical wheel as chart zoom (original behavior); horizontal trackpad pan still scrolls.
      if (Math.abs(event.deltaY) < Math.abs(event.deltaX)) {
        return;
      }
      event.preventDefault();
      setChartWindowRatio((value) =>
        Math.max(CHART_MIN_WINDOW_RATIO, Math.min(1, Number((value + (event.deltaY > 0 ? 0.1 : -0.1)).toFixed(2)))),
      );
    }
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  const { data: monitor, isLoading: loadingMonitor, isFetching: fetchingMonitor, isError: monitorError, refetch: refetchMonitor } = useQuery({
    queryKey: ['monitor-summary'],
    queryFn: fetchMonitorSummary,
    refetchInterval: liveRefreshInterval,
    retry: false,
    staleTime: Math.max(1000, Math.floor(refreshMs * 0.8)),
  });
  const { data: periodLogs, isLoading: loadingPeriod, isFetching: fetchingPeriod, isError: periodLogsError, dataUpdatedAt: periodUpdatedAt, refetch: refetchPeriodLogs } = useQuery({
    queryKey: ['dashboard-period-logs', statsRange, customRange],
    queryFn: () => fetchLogs(buildStatsQuery(statsRange, customRange, statsRange === customStatsRangeValue ? 2500 : 1500)),
    refetchInterval: totalsRefreshInterval,
    retry: false,
    staleTime: 20_000,
  });
  const { data: liveLogs, isLoading: loadingLive, isFetching: fetchingLive, isError: liveLogsError, refetch: refetchLiveLogs } = useQuery({
    queryKey: ['dashboard-live-logs'],
    queryFn: () => fetchLogs(buildWindowQuery(realtimeWindowSeconds, 180)),
    refetchInterval: liveRefreshInterval,
    retry: false,
    staleTime: Math.max(1000, Math.floor(refreshMs * 0.8)),
  });
  const { data: sites, refetch: refetchSites } = useQuery({
    queryKey: ['sites'],
    queryFn: fetchSites,
    refetchInterval: sitesRefreshInterval,
    retry: false,
    staleTime: 60_000,
  });
  const reclaimMutation = useMutation({
    mutationFn: reclaimSystemResources,
    onSuccess: (result) => {
      const actions = Array.isArray(result.actions) ? result.actions : [];
      const message = `${t('dashboard.reclaimResult')}: ${actions.filter((item) => item.ok).length}/${actions.length}`;
      if (result.ok) {
        toast.success(message);
      } else {
        toast.warning(message);
      }
      queryClient.invalidateQueries({ queryKey: ['monitor-summary'] });
    },
    onError: (error) => toast.error(error.message),
  });
  const snapshot = monitor?.snapshot;
  const entries = Array.isArray(periodLogs?.items) ? periodLogs.items : [];
  const liveEntries = Array.isArray(liveLogs?.items) ? liveLogs.items : [];
  const siteItems = Array.isArray(sites) ? sites : [];
  const hasSiteItems = Array.isArray(sites);
  // Recompute relative windows whenever period logs refetch so the chart end advances with "now".
  const statsWindow = useMemo(() => statsWindowFromState(statsRange, customRange), [customRange, statsRange, periodUpdatedAt]);
  const customRangeLocal = useMemo(() => customRange.map(toDateTimeLocalValue) as [string, string], [customRange]);
  const traffic = useMemo(() => buildTraffic(entries, statsWindow.start, statsWindow.end), [entries, statsWindow.end, statsWindow.start]);
  const visibleTraffic = useMemo(() => sliceVisibleTraffic(traffic, chartWindowRatio), [chartWindowRatio, traffic]);
  const securityEntries = useMemo(() => entries.filter(isSecurityEvent), [entries]);
  const visibleSecurityEntries = useMemo(() => securityEntries.slice(0, 6), [securityEntries]);
  const liveSeries = useMemo(() => buildRealtimeSeries(liveEntries, realtimeWindowSeconds), [liveEntries]);
  const threats = useMemo(() => buildThreatMix(entries, t), [entries, t]);
  const averageLatency = useMemo(() => averageRequestLatency(entries), [entries]);
  const periodRequests = traffic.reduce((sum, point) => sum + point.count, 0);
  const periodBlockedCount = useMemo(() => {
    const startTime = statsWindow.start.getTime();
    const endTime = statsWindow.end.getTime();
    return entries.filter((entry) => {
      if (entry.action !== 'block') {
        return false;
      }
      const time = Date.parse(entry.timestamp);
      return Number.isFinite(time) && time >= startTime && time <= endTime + 60_000;
    }).length;
  }, [entries, statsWindow.end, statsWindow.start]);
  const liveRequests = typeof liveLogs?.total === 'number' ? liveLogs.total : liveEntries.length;
  const liveBlockedCount = liveEntries.filter((entry) => entry.action === 'block').length;
  const siteCount = hasSiteItems ? siteItems.length : snapshot?.sites ?? 0;
  const enabledSiteCount = siteItems.filter((site) => site.enabled !== false).length;
  const siteDelta = hasSiteItems
    ? t('dashboard.sitesEnabled', { enabled: enabledSiteCount, total: siteItems.length })
    : snapshot
      ? t('dashboard.sitesFromRuntime')
      : t('dashboard.sitesLoading');
  const host = snapshot?.host;
  const swapEnabled = (host?.swap_total ?? 0) > 0;
  const windowsHost = host?.os?.toLowerCase() === 'windows';
  const canReclaimSwap = swapEnabled && host?.os?.toLowerCase() === 'linux';
  const cpuPercent = clampPercent(host?.cpu_percent ?? 0);
  const memoryHostPercent = clampPercent(host?.memory_percent ?? 0);
  const diskPercent = clampPercent(host?.disk_percent ?? 0);
  const swapPercent = clampPercent(host?.swap_percent ?? 0);
  const cpuCount = host?.cpu_count ?? 0;
  const load1 = host?.load1 ?? 0;
  const loadPercent = clampPercent(cpuCount > 0 ? (load1 / cpuCount) * 100 : load1 * 25);
  const loading = (loadingMonitor && !monitor) || (loadingPeriod && !periodLogs);
  const refreshingLiveResources = fetchingMonitor || fetchingLive;
  const maxTraffic = Math.max(...visibleTraffic.map((point) => point.count), 1);
  const yMax = niceAxisMax(maxTraffic);
  const yMid = formatNumber(yMax / 2);
  // Enforce min scale so 24h/7d axis labels (e.g. 08:42) stay readable and scroll instead of crushing.
  const chartMinWidthPx = Math.max(visibleTraffic.length * CHART_MIN_BUCKET_WIDTH_PX, 0);
  const monitorState: { variant: 'success' | 'default' | 'destructive'; state: 'online' | 'loading' | 'offline'; label: string } = snapshot && !monitorError
    ? { variant: 'success', state: 'online', label: t('common.online') }
    : loadingMonitor
      ? { variant: 'default', state: 'loading', label: t('common.loading') }
      : { variant: 'destructive', state: 'offline', label: t('shell.connectionOffline') };
  const manualRefresh = () => {
    void refetchMonitor();
    void refetchLiveLogs();
    void refetchPeriodLogs();
    void refetchSites();
  };
  const handleStatsRangeChange = (value: number) => {
    setStatsRange(value);
    setChartWindowRatio(1);
    if (value === customStatsRangeValue && !validCustomRange(customRange)) {
      setCustomRange(defaultCustomRange());
    }
  };
  const handleCustomRangePart = (index: 0 | 1, localValue: string) => {
    const date = fromDateTimeLocalValue(localValue);
    if (!date) {
      return;
    }
    const next: [string, string] = [...customRange] as [string, string];
    next[index] = date.toISOString();
    if (Date.parse(next[1]) > Date.parse(next[0])) {
      setCustomRange(next);
      setChartWindowRatio(1);
    } else if (index === 0) {
      // Keep start; bump end if invalid order is temporary while typing.
      const end = new Date(date.getTime() + 60 * 60 * 1000);
      setCustomRange([next[0], end.toISOString()]);
      setChartWindowRatio(1);
    }
  };

  return (
    <section className="page-surface dashboard-page">
      <header className="page-header">
        <div>
          <h1>{t('dashboard.title')}</h1>
          <p>{t('dashboard.subtitle')}</p>
        </div>
        <Badge variant={monitorState.variant} className="dashboard-monitor-status" data-state={monitorState.state} role="status" aria-live="polite">
          <ShieldCheck size={14} aria-hidden="true" />
          <span>{monitorState.label}</span>
        </Badge>
      </header>

      <div className="metric-grid">
        {[
          { label: t('dashboard.totalRequests'), value: formatNumber(periodRequests), delta: rangeLabel(statsRange, customRange, t), icon: Zap },
          { label: t('dashboard.totalBlocked'), value: formatNumber(periodBlockedCount), delta: `${blockRate(periodBlockedCount, periodRequests)}%`, icon: ShieldCheck },
          { label: t('dashboard.responseSpeed'), value: formatLatency(averageLatency), delta: t('dashboard.responseSpeedHint'), icon: Activity },
          { label: t('dashboard.sites'), value: formatNumber(siteCount), delta: siteDelta, icon: HardDrive },
        ].map((item) => {
          const Icon = item.icon;
          return (
            <article className="metric-card" key={item.label}>
              <Icon size={20} />
              <span>{item.label}</span>
              <strong>{item.value}</strong>
              <em>{item.delta}</em>
            </article>
          );
        })}
      </div>

      <div className="dashboard-grid">
        <div className="dashboard-main-stack">
          <section className="panel panel-wide dashboard-traffic-panel">
            <div className="panel-heading dashboard-chart-heading">
              <div className="dashboard-chart-copy">
                <h2>{t('dashboard.totals')}</h2>
                <p>{t('dashboard.totalsHint')}</p>
              </div>
              <div
                className={statsRange === customStatsRangeValue ? 'dashboard-chart-toolbar dashboard-chart-toolbar-custom' : 'dashboard-chart-toolbar'}
                aria-label={t('dashboard.totals')}
              >
                <div className="dashboard-chart-control">
                  <span className="dashboard-chart-control-label">{t('dashboard.statsWindow')}</span>
                  <Select value={String(statsRange)} onValueChange={(value) => handleStatsRangeChange(Number(value))}>
                    <SelectTrigger className="dashboard-footer-select w-[140px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {statsRangeOptions.map((option) => (
                        <SelectItem key={option.value} value={String(option.value)}>{t(option.labelKey)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                {statsRange === customStatsRangeValue && (
                  <div className="dashboard-chart-control dashboard-chart-custom-range">
                    <span className="dashboard-chart-control-label">{t('dashboard.customTimeRange')}</span>
                    <div className="dashboard-date-range flex flex-wrap items-center gap-2">
                      <Input
                        type="datetime-local"
                        className="w-auto min-w-[11rem]"
                        value={customRangeLocal[0]}
                        onChange={(event) => handleCustomRangePart(0, event.target.value)}
                        aria-label={`${t('dashboard.customTimeRange')} start`}
                      />
                      <span aria-hidden="true">–</span>
                      <Input
                        type="datetime-local"
                        className="w-auto min-w-[11rem]"
                        value={customRangeLocal[1]}
                        onChange={(event) => handleCustomRangePart(1, event.target.value)}
                        aria-label={`${t('dashboard.customTimeRange')} end`}
                      />
                    </div>
                  </div>
                )}
                <div className="dashboard-chart-control dashboard-chart-refresh-control">
                  <span className="dashboard-chart-control-label">{t('dashboard.autoRefresh')}</span>
                  <Select value={String(refreshMs)} onValueChange={(value) => setRefreshMs(Number(value))}>
                    <SelectTrigger className="dashboard-footer-select dashboard-refresh-select w-[90px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {refreshOptions.map((value) => (
                        <SelectItem key={value} value={String(value)}>{value / 1000}s</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="dashboard-chart-actions">
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        size="icon"
                        variant={livePaused ? 'secondary' : 'outline'}
                        className="icon-button"
                        aria-label={livePaused ? t('dashboard.resumeAutoRefresh') : t('dashboard.pauseAutoRefresh')}
                        aria-pressed={livePaused}
                        onClick={() => setLivePaused((value) => !value)}
                      >
                        {livePaused ? <Play size={15} /> : <Pause size={15} />}
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>
                      {livePaused ? t('dashboard.autoRefreshPaused') : t('dashboard.pauseAutoRefresh')}
                    </TooltipContent>
                  </Tooltip>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        size="icon"
                        variant="outline"
                        className={refreshingLiveResources ? 'icon-button refresh-button refresh-button-active' : 'icon-button refresh-button'}
                        aria-label={t('dashboard.manualRefresh')}
                        onClick={manualRefresh}
                      >
                        <RotateCcw size={15} />
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>{t('dashboard.manualRefresh')}</TooltipContent>
                  </Tooltip>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        size="icon"
                        variant="outline"
                        className="icon-button"
                        aria-label={t('dashboard.resetChartView')}
                        onClick={() => setChartWindowRatio(1)}
                      >
                        <Maximize2 size={15} />
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>{t('dashboard.resetChartView')}</TooltipContent>
                  </Tooltip>
                </div>
              </div>
            </div>
            {periodLogsError ? (
              <QueryErrorState onRetry={() => void refetchPeriodLogs()} retrying={fetchingPeriod} />
            ) : (
              <div className="relative">
                {loading && (
                  <div className="absolute inset-0 z-10 flex items-center justify-center bg-background/50">
                    <Spinner />
                  </div>
                )}
                <div ref={totalsChartRef} className="traffic-chart">
                  <div className="chart-y-axis" aria-hidden="true">
                    <span>{yMax}</span>
                    <span>{yMid}</span>
                    <span>0</span>
                  </div>
                  <div className="chart-scroll" tabIndex={0} aria-label={t('dashboard.chartScrollAria')}>
                    <div
                      className="chart-scroll-body"
                      style={{
                        '--bar-count': Math.max(visibleTraffic.length, 1),
                        minWidth: chartMinWidthPx > 0 ? `${chartMinWidthPx}px` : undefined,
                      } as CSSProperties}
                    >
                      <TrafficTrendChart
                        points={visibleTraffic}
                        max={yMax}
                        label={t('dashboard.totals')}
                        description={t('dashboard.chartAccessibleDescription', {
                          bucketCount: visibleTraffic.length,
                          total: formatNumber(visibleTraffic.reduce((sum, point) => sum + point.count, 0)),
                          peak: formatNumber(Math.max(0, ...visibleTraffic.map((point) => point.count))),
                        })}
                      />
                      <div className="chart-x-axis chart-x-axis-scroll" aria-hidden="true">
                        {visibleTraffic.map((point, index) => {
                          const show = shouldShowChartTick(index, visibleTraffic.length);
                          return (
                            <span key={`tick-${point.label}-${index}`} className={show ? 'chart-x-tick' : 'chart-x-tick chart-x-tick-hidden'}>
                              {show ? point.label : ''}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
            <div className="dashboard-chart-footer">
              <div className="chart-legend" aria-label={t('dashboard.trafficRequests')}>
                <span><i /> {t('dashboard.trafficRequests')}</span>
              </div>
            </div>
          </section>

          <section className="panel panel-wide dashboard-events-panel">
            <div className="panel-heading dashboard-events-heading">
              <h2>{t('dashboard.events')}</h2>
              <Link
                className="dashboard-events-more"
                to="/logs"
                aria-label={t('dashboard.eventsOpenLogs')}
                title={t('dashboard.eventsOpenLogs')}
              >
                <ChevronRight size={16} strokeWidth={2.25} aria-hidden="true" />
              </Link>
            </div>
            <div className="event-list-scroll" tabIndex={0} aria-label={t('dashboard.eventScrollAria')}>
              {periodLogsError ? (
                <QueryErrorState onRetry={() => void refetchPeriodLogs()} retrying={fetchingPeriod} />
              ) : visibleSecurityEntries.length === 0 ? (
                <div className="empty-state">{t('dashboard.noSecurityEvents')}</div>
              ) : (
                <div className="event-list event-list-table" role="table" aria-label={t('dashboard.events')}>
                  <div className="event-row event-row-head" role="row">
                    <span className="event-col-time" role="columnheader">{t('dashboard.eventTime')}</span>
                    <span className="event-col-id" role="columnheader">{t('dashboard.eventId')}</span>
                    <span className="event-col-ip" role="columnheader">{t('dashboard.sourceIp')}</span>
                    <span className="event-col-geo" role="columnheader">{t('dashboard.ipLocation')}</span>
                    <span className="event-col-type" role="columnheader">{t('dashboard.attackType')}</span>
                    <span className="event-col-action" role="columnheader">{t('dashboard.action')}</span>
                  </div>
                  {visibleSecurityEntries.map((event) => {
                    const eventKey = event.id || event.trace_id || `${event.client_ip}-${event.timestamp}`;
                    return (
                      <div className="event-row" key={eventKey} role="row">
                        <span className="event-time event-col-time" role="cell" data-label={t('dashboard.eventTime')} title={event.timestamp}>{formatEventTime(event.timestamp)}</span>
                        <Link
                          className="event-trace-link event-col-id"
                          role="cell"
                          data-label={t('dashboard.eventId')}
                          to={`/logs/${encodeURIComponent(event.trace_id || event.id || '-')}`}
                          title={event.trace_id || event.id || '-'}
                        >
                          <code className="event-trace">{event.trace_id || event.id || '-'}</code>
                        </Link>
                        <span className="event-source event-col-ip" role="cell" data-label={t('dashboard.sourceIp')} title={event.client_ip || '-'}>
                          {event.client_ip || '-'}
                        </span>
                        <span className="event-country event-col-geo" role="cell" data-label={t('dashboard.ipLocation')} title={eventLocationLabel(event, t)}>
                          {eventLocationLabel(event, t)}
                        </span>
                        <span className="event-status-group event-col-type" role="cell" data-label={t('dashboard.attackType')}>
                          <Badge variant={event.category ? 'warning' : event.action === 'pass' || !event.action ? 'success' : 'default'}>
                            {eventCategoryLabel(event, t)}
                          </Badge>
                        </span>
                        <span className="event-status-group event-col-action" role="cell" data-label={t('dashboard.action')}>
                          <Badge variant={event.action === 'block' ? 'destructive' : 'default'}>
                            {displayAction(event.action, t)}
                          </Badge>
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>
        </div>

        <div className="dashboard-side-stack">
          <section className="panel realtime-panel">
            <div className="panel-heading">
              <h2>{t('dashboard.realtime')}</h2>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    size="icon"
                    variant="outline"
                    className={fetchingLive ? 'icon-button refresh-button refresh-button-active' : 'icon-button refresh-button'}
                    aria-label={t('dashboard.manualRefresh')}
                    onClick={() => void refetchLiveLogs()}
                  >
                    <RotateCcw size={14} />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{t('dashboard.manualRefresh')}</TooltipContent>
              </Tooltip>
            </div>
            {liveLogsError ? (
              <QueryErrorState onRetry={() => void refetchLiveLogs()} retrying={fetchingLive} />
            ) : (
              <div className="relative">
                {loadingLive && !liveLogs && (
                  <div className="absolute inset-0 z-10 flex items-center justify-center bg-background/50">
                    <Spinner />
                  </div>
                )}
                <div className="realtime-summary">
                  <div>
                    <span>{t('dashboard.liveRequests')}</span>
                    <strong>{formatNumber(liveRequests)}</strong>
                  </div>
                  <div>
                    <span>{t('dashboard.liveBlocked')}</span>
                    <strong>{formatNumber(liveBlockedCount)}</strong>
                  </div>
                  <div>
                    <span>{t('dashboard.liveRate')}</span>
                    <strong>{formatRate(liveRequests / realtimeWindowSeconds)}</strong>
                  </div>
                </div>
                <RealtimeLineChart points={liveSeries} />
                <span className="realtime-window">{t('dashboard.last60s')}</span>
              </div>
            )}
          </section>

          <section className="panel dashboard-resources-panel">
            <div className="panel-heading">
              <h2>{t('dashboard.resources')}</h2>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    size="icon"
                    variant="outline"
                    className={fetchingMonitor ? 'icon-button refresh-button refresh-button-active' : 'icon-button refresh-button'}
                    aria-label={t('dashboard.manualRefresh')}
                    onClick={() => void refetchMonitor()}
                  >
                    <RotateCcw size={14} />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{t('dashboard.manualRefresh')}</TooltipContent>
              </Tooltip>
            </div>
            {monitorError ? (
              <QueryErrorState onRetry={() => void refetchMonitor()} retrying={fetchingMonitor} />
            ) : (
              <>
                <div className="resource-stack">
                  <div className="resource-row">
                    <Cpu size={18} />
                    <span>{t('dashboard.cpu')}</span>
                    <Progress value={cpuPercent} />
                    <strong>{formatPercent(host?.cpu_percent ?? 0)}</strong>
                    <small>{cpuCount > 0 ? t('dashboard.cpuHint', { cores: cpuCount }) : t('common.unknown')}</small>
                  </div>
                  <div className="resource-row">
                    <Activity size={18} />
                    <span>{t('dashboard.systemLoad')}</span>
                    <Progress value={loadPercent} />
                    <strong>{formatLoad(load1)}</strong>
                    <small>{cpuCount > 0 ? t('dashboard.loadHint', { cores: cpuCount }) : t('dashboard.loadHintNoCores')}</small>
                  </div>
                  <div className="resource-row">
                    <MemoryStick size={18} />
                    <span>{t('dashboard.memory')}</span>
                    <Progress value={memoryHostPercent} />
                    <strong>{formatPercent(host?.memory_percent ?? 0)}</strong>
                    <small>{formatCapacity(host?.memory_used ?? 0, host?.memory_total ?? 0, t)}</small>
                  </div>
                  {swapEnabled && (
                    <div className="resource-row">
                      {windowsHost ? <HardDrive size={18} /> : <Recycle size={18} />}
                      <span>{t(windowsHost ? 'dashboard.pageFile' : 'dashboard.swap')}</span>
                      <Progress value={swapPercent} />
                      <strong>{formatPercent(host?.swap_percent ?? 0)}</strong>
                      <small>{formatCapacity(host?.swap_used ?? 0, host?.swap_total ?? 0, t, 'dashboard.swapNotEnabled')}</small>
                    </div>
                  )}
                  <div className="resource-row">
                    <HardDrive size={18} />
                    <span>{t('dashboard.disk')}</span>
                    <Progress value={diskPercent} />
                    <strong>{formatPercent(host?.disk_percent ?? 0)}</strong>
                    <small>{formatCapacity(host?.disk_used ?? 0, host?.disk_total ?? 0, t)}</small>
                  </div>
                  <div className="resource-row resource-row-runtime-start" aria-label={t('dashboard.processRuntime')}>
                    <Server size={18} />
                    <span>{t('dashboard.runtimeServiceProcesses')}</span>
                    <span className="resource-row-track" aria-hidden="true" />
                    <strong>{formatNumber(snapshot?.process_count ?? (snapshot ? 1 : 0))}</strong>
                  </div>
                  <div className="resource-row">
                    <Zap size={18} />
                    <span>{t('dashboard.runtimeServiceMemory')}</span>
                    <span className="resource-row-track" aria-hidden="true" />
                    <strong>{formatBytes(snapshot?.memory_alloc ?? 0)}</strong>
                  </div>
                </div>
                <div className="resource-actions">
                  <Button
                    variant="outline"
                    loading={reclaimMutation.isPending && reclaimMutation.variables === 'memory'}
                    onClick={() => reclaimMutation.mutate('memory')}
                  >
                    <Recycle size={14} />
                    {t('dashboard.reclaimMemory')}
                  </Button>
                  {canReclaimSwap && (
                    <Button
                      variant="outline"
                      loading={reclaimMutation.isPending && reclaimMutation.variables === 'swap'}
                      onClick={() => reclaimMutation.mutate('swap')}
                    >
                      <Recycle size={14} />
                      {t('dashboard.reclaimSwap')}
                    </Button>
                  )}
                </div>
              </>
            )}
          </section>

          <section className="panel dashboard-threat-panel">
            <div className="panel-heading">
              <h2><ShieldAlert size={16} aria-hidden="true" />{t('dashboard.threatMix')}</h2>
            </div>
            <div className="threat-list">
              {periodLogsError ? (
                <QueryErrorState onRetry={() => void refetchPeriodLogs()} retrying={fetchingPeriod} />
              ) : threats.length === 0 ? (
                <div className="empty-state">{t('common.noData')}</div>
              ) : null}
              {threats.map((threat, index) => {
                const Icon = threatCategoryIcons[threat.category] ?? ShieldAlert;
                return (
                  <div
                    className="threat-row"
                    data-category={threat.category}
                    key={threat.category}
                    style={{ '--threat-color': threatColors[index % threatColors.length] } as CSSProperties}
                  >
                    <div className="threat-category">
                      <Icon className="threat-category-icon" size={15} aria-hidden="true" />
                      <span>{threat.name}</span>
                    </div>
                    <Progress value={threat.value} className="[&>div]:bg-[var(--threat-color)]" />
                    <strong>{threat.value}%</strong>
                  </div>
                );
              })}
            </div>
          </section>
        </div>

      </div>
    </section>
  );
}

function buildWindowQuery(windowSeconds: number, limit: number, action?: string): LogQuery {
  const end = new Date();
  const start = new Date(end.getTime() - windowSeconds * 1000);
  return {
    limit,
    action,
    start: start.toISOString(),
    end: end.toISOString(),
  };
}

function buildStatsQuery(rangeMinutes: number, customRange: [string, string], limit: number): LogQuery {
  if (rangeMinutes === customStatsRangeValue && validCustomRange(customRange)) {
    return {
      limit,
      start: customRange[0],
      end: customRange[1],
    };
  }
  return buildWindowQuery(rangeMinutes * 60, limit);
}

function statsWindowFromState(rangeMinutes: number, customRange: [string, string]) {
  if (rangeMinutes === customStatsRangeValue && validCustomRange(customRange)) {
    return { start: new Date(customRange[0]), end: new Date(customRange[1]) };
  }
  const end = new Date();
  const start = new Date(end.getTime() - rangeMinutes * 60 * 1000);
  return { start, end };
}

function buildTraffic(entries: LogEntry[], start: Date, end: Date) {
  const startTime = start.getTime();
  const endTime = end.getTime();
  const windowMs = Math.max(60_000, endTime - startTime);
  const rangeMinutes = windowMs / 60_000;
  const bucketCount = rangeMinutes <= 60 ? 12 : rangeMinutes <= 1440 ? 24 : Math.min(96, Math.max(28, Math.ceil(rangeMinutes / 360)));
  const buckets = Array.from({ length: bucketCount }, () => 0);
  const bucketMs = windowMs / buckets.length;
  for (const entry of entries) {
    const time = Date.parse(entry.timestamp);
    if (!Number.isFinite(time) || time < startTime || time > endTime + 60_000) {
      continue;
    }
    const index = Math.min(buckets.length - 1, Math.max(0, Math.floor((time - startTime) / bucketMs)));
    buckets[index] += 1;
  }
  return buckets.map((count, index) => {
    const at = new Date(startTime + bucketMs * index);
    return {
      count,
      label: rangeMinutes > 1440
        ? at.toLocaleDateString(undefined, { month: '2-digit', day: '2-digit' })
        : at.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }),
    };
  });
}

function sliceVisibleTraffic(points: Array<{ count: number; label: string }>, ratio: number) {
  if (points.length <= 2 || ratio >= 0.99) {
    return points;
  }
  const size = Math.max(2, Math.ceil(points.length * ratio));
  return points.slice(Math.max(0, points.length - size));
}

function TrafficTrendChart({ points, max, label, description }: { points: Array<{ count: number; label: string }>; max: number; label: string; description: string }) {
  const top = 18;
  const baseline = 274;
  const coordinates = points.map((point, index) => ({
    ...point,
    x: (1000 * (index + 0.5)) / Math.max(points.length, 1),
    y: baseline - (Math.max(0, point.count) / Math.max(max, 1)) * (baseline - top),
  }));
  const linePath = coordinates.map((point, index) =>
    `${index === 0 ? 'M' : 'L'} ${point.x.toFixed(2)} ${point.y.toFixed(2)}`,
  ).join(' ');
  const first = coordinates[0];
  const last = coordinates.at(-1);
  const areaPath = first && last
    ? `${linePath} L ${last.x.toFixed(2)} ${baseline} L ${first.x.toFixed(2)} ${baseline} Z`
    : '';

  return (
    <svg
      className="chart-plot chart-plot-line"
      viewBox="0 0 1000 300"
      preserveAspectRatio="none"
      role="img"
      aria-label={label}
      aria-describedby="dashboard-traffic-chart-description"
    >
      <title>{label}</title>
      <desc id="dashboard-traffic-chart-description">{description}</desc>
      {areaPath && <path className="chart-line-area" d={areaPath} />}
      {linePath && <path className="chart-line-path" d={linePath} />}
      {coordinates.map((point, index) => (
        <circle key={`${point.label}-${index}`} className="chart-line-point" cx={point.x} cy={point.y} r="3">
          <title>{`${formatNumber(point.count)} · ${point.label}`}</title>
        </circle>
      ))}
    </svg>
  );
}

function shouldShowChartTick(index: number, total: number) {
  if (total <= 8) {
    return true;
  }
  if (index === 0 || index === total - 1) {
    return true;
  }
  const step = Math.max(1, Math.ceil(total / 8));
  return index % step === 0;
}

function niceAxisMax(value: number) {
  const target = Math.max(1, Math.ceil(value));
  if (target <= 4) {
    return target;
  }
  const magnitude = 10 ** Math.floor(Math.log10(target));
  const normalized = target / magnitude;
  const nice = normalized <= 2 ? 2 : normalized <= 5 ? 5 : 10;
  return nice * magnitude;
}

function buildRealtimeSeries(entries: LogEntry[], windowSeconds: number) {
  const bucketCount = 30;
  const buckets = Array.from({ length: bucketCount }, () => 0);
  const now = Date.now();
  const windowMs = windowSeconds * 1000;
  const bucketMs = windowMs / bucketCount;
  for (const entry of entries) {
    const time = Date.parse(entry.timestamp);
    if (!Number.isFinite(time) || time < now - windowMs || time > now + 1000) {
      continue;
    }
    const index = Math.min(bucketCount - 1, Math.max(0, Math.floor((time - (now - windowMs)) / bucketMs)));
    buckets[index] += 1;
  }
  return buckets.map((count, index) => ({
    count,
    label: `${Math.round(windowSeconds - (index * windowSeconds) / bucketCount)}s`,
  }));
}

function RealtimeLineChart({ points }: { points: Array<{ count: number; label: string }> }) {
  const max = Math.max(...points.map((point) => point.count), 1);
  const path = points.map((point, index) => {
    const x = points.length <= 1 ? 0 : (index / (points.length - 1)) * 100;
    const y = 54 - (point.count / max) * 46;
    return `${index === 0 ? 'M' : 'L'} ${x.toFixed(2)} ${y.toFixed(2)}`;
  }).join(' ');
  return (
    <svg className="realtime-line" viewBox="0 0 100 60" preserveAspectRatio="none" aria-hidden="true">
      <path className="realtime-line-area" d={`${path} L 100 58 L 0 58 Z`} />
      <path className="realtime-line-path" d={path} />
    </svg>
  );
}

function buildThreatMix(entries: LogEntry[], t: Translator) {
  const counts = new Map<string, number>();
  for (const entry of entries) {
    const category = normalizeThreatCategory(entry.category);
    if (!category || nonThreatCategoryKeys.has(category)) {
      continue;
    }
    counts.set(category, (counts.get(category) ?? 0) + 1);
  }
  const total = Array.from(counts.values()).reduce((sum, value) => sum + value, 0);
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)
    .map(([category, count]) => {
      const localizedName = displayCategory(category, t);
      return {
        category,
        name: localizedName === t('securityCategories.unknown') ? category.replaceAll('_', ' ') : localizedName,
        value: total > 0 ? Math.round((count / total) * 100) : 0,
      };
    });
}

function normalizeThreatCategory(value: string | undefined) {
  const category = String(value ?? '').trim().toLowerCase().replace(/[-\s]+/g, '_');
  return category === 'apisec' ? 'api_security' : category;
}

function averageRequestLatency(entries: LogEntry[]) {
  const values = entries.map((entry) => Number(entry.latency)).filter((value) => Number.isFinite(value) && value > 0);
  if (values.length === 0) {
    return 0;
  }
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function formatLatency(nanoseconds: number) {
  if (nanoseconds <= 0) {
    return '0ms';
  }
  return `${(nanoseconds / 1_000_000).toFixed(1)}ms`;
}

function formatBytes(value: number) {
  if (value < 1024) {
    return `${value}B`;
  }
  if (value < 1024 * 1024) {
    return `${(value / 1024).toFixed(1)}KB`;
  }
  return `${(value / 1024 / 1024).toFixed(1)}MB`;
}

function formatCapacity(used: number, total: number, t: (key: string) => string, zeroKey = 'common.unknown') {
  if (total <= 0) {
    return t(zeroKey);
  }
  return `${formatBytes(used)} / ${formatBytes(total)}`;
}

function formatPercent(value: number) {
  if (!Number.isFinite(value)) {
    return '0%';
  }
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)}%`;
}

function formatLoad(value: number) {
  if (!Number.isFinite(value)) {
    return '0.00';
  }
  return value.toFixed(2);
}

function clampPercent(value: number) {
  if (!Number.isFinite(value)) {
    return 0;
  }
  return Math.max(0, Math.min(100, Math.round(value)));
}

function formatNumber(value: number) {
  return new Intl.NumberFormat(undefined, { notation: value >= 10000 ? 'compact' : 'standard' }).format(value);
}

function formatRate(value: number) {
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)}/s`;
}

function formatEventTime(value: string) {
  const time = Date.parse(value);
  if (!Number.isFinite(time)) {
    return '-';
  }
  return new Intl.DateTimeFormat(undefined, {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(new Date(time));
}

function rangeLabel(value: number, customRange: [string, string], t: Translator) {
  if (value === customStatsRangeValue) {
    return validCustomRange(customRange)
      ? t('dashboard.customRangeSummary', { range: compactRangeLabel(customRange) })
      : t('dashboard.customRange');
  }
  if (value === 30) return t('dashboard.last30m');
  if (value === 360) return t('dashboard.last6h');
  if (value === 1440) return t('dashboard.last24h');
  if (value === 10080) return t('dashboard.last7d');
  return t('dashboard.last60m');
}

function validCustomRange(range: [string, string]) {
  const start = Date.parse(range[0]);
  const end = Date.parse(range[1]);
  return Number.isFinite(start) && Number.isFinite(end) && end > start;
}

function toDateTimeLocalValue(value: string) {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) {
    return '';
  }
  const pad = (part: number) => String(part).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function fromDateTimeLocalValue(value: string) {
  if (!value) {
    return null;
  }
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date : null;
}

function compactRangeLabel(range: [string, string]) {
  const start = new Date(range[0]);
  const end = new Date(range[1]);
  const format = new Intl.DateTimeFormat(undefined, { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  return `${format.format(start)} - ${format.format(end)}`;
}

function blockRate(blocked: number, requests: number) {
  if (requests <= 0) {
    return 0;
  }
  return Math.min(100, Math.max(0, Math.round((blocked / requests) * 100)));
}

function eventCategoryLabel(entry: LogEntry, t: Translator) {
  if (entry.category) {
    return displayCategory(entry.category, t);
  }
  if (entry.action && entry.action !== 'allow' && entry.action !== 'pass') {
    return displayAction(entry.action, t);
  }
  return displayCategory('pass', t);
}

function eventLocationLabel(entry: LogEntry, t: Translator) {
  return formatLogLocation(entry, t);
}

function isSecurityEvent(entry: LogEntry) {
  return Boolean(entry.category || ['block', 'challenge', 'log'].includes(entry.action));
}
