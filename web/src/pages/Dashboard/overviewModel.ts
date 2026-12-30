import type { LogEntry, LogQuery, LogResponse } from '../../types/api';
import { readTimeWindow, timeParams, type TimeWindow } from '../../utils/timeWindow';
import { isOriginCapacityRejection, isThreatCategory, normalizeThreatCategory } from '../../utils/threats';

export const ranges = [
  [30, 'dashboard.last30m'],
  [60, 'dashboard.last60m'],
  [360, 'dashboard.last6h'],
  [1440, 'dashboard.last24h'],
  [10080, 'dashboard.last7d'],
] as const;
export type { TimeWindow };
export type Period = typeof ranges[number][0] | TimeWindow;
export type TrafficPoint = { time: number; count: number; blocked: number };
export type LogWindow = TimeWindow & { response: LogResponse };

export function windowFor(period: Period | 1, now = Date.now()): TimeWindow {
  return typeof period === 'number' ? { start: now - period * 60_000, end: now } : period;
}

export function readPeriod(params: URLSearchParams): Period {
  const preset = ranges.find(([value]) => String(value) === params.get('period'));
  return readTimeWindow(params) ?? preset?.[0] ?? 60;
}

export function withPeriod(params: URLSearchParams, period: Period) {
  const next = new URLSearchParams(params);
  for (const key of ['period', 'start', 'end']) next.delete(key);
  if (typeof period === 'number') {
    if (period !== 60) next.set('period', String(period));
  } else {
    const { start, end } = timeParams(period);
    next.set('start', start);
    next.set('end', end);
  }
  return next;
}

export function logQuery(window: TimeWindow, siteId: string, limit: number): LogQuery {
  return { ...timeParams(window), kind: 'all', site_id: siteId || undefined, limit };
}

export function logsLink(window: TimeWindow, siteId: string, filters: Record<string, string> = {}, eventId?: string) {
  const params = new URLSearchParams({ ...timeParams(window), ...filters });
  if (siteId) params.set('site_id', siteId);
  return '/logs' + (eventId ? '/' + encodeURIComponent(eventId) : '') + '?' + params.toString();
}

export function formatStamp(timestamp: number, mode: 'clock' | 'date' | 'full' | 'seconds' | 'ms' = 'clock') {
  const d = new Date(timestamp);
  const pad = (n: number) => String(n).padStart(2, '0');
  const date = pad(d.getMonth() + 1) + '/' + pad(d.getDate());
  const clock = pad(d.getHours()) + ':' + pad(d.getMinutes());
  if (mode === 'seconds') return clock + ':' + pad(d.getSeconds());
  if (mode === 'ms') return pad(d.getSeconds()) + '.' + String(d.getMilliseconds()).padStart(3, '0');
  return mode === 'clock' ? clock : mode === 'date' ? date : date + ' ' + clock;
}

export function toLocalField(value: number) {
  const d = new Date(value);
  return new Date(value - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

export function number(value: number) {
  return value.toLocaleString();
}

function isEvent(entry: LogEntry) {
  return isThreatCategory(entry.category) || entry.action === 'block' || entry.action === 'challenge'
    || (!entry.category && (entry.action === 'log' || entry.action === 'monitor'));
}

// A capped log page is the newest part of the selected period. Fit the graph
// to that known interval; never invent a long flat line for the missing rows.
function bucketCount(span: number) {
  const steps = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 2000, 5000, 10_000, 30_000, 60_000,
    120_000, 300_000, 360_000, 600_000, 1_800_000, 3_600_000, 10_800_000, 21_600_000, 43_200_000];
  const step = steps.find((interval) => interval * 60 >= span);
  return step ? Math.max(1, Math.ceil(span / step)) : 60;
}

export function summarize({ start, end, response }: LogWindow, live = false) {
  const rows = Array.isArray(response.items) ? response.items : [];
  const entries: { time: number; row: LogEntry }[] = [];
  let earliest = end;
  for (const row of rows) {
    const time = Date.parse(row?.timestamp);
    if (!Number.isFinite(time) || time < start || time > end) continue;
    earliest = Math.min(earliest, time);
    entries.push({ time, row });
  }
  const requests = entries.length;
  const total = Math.max(requests, Number.isFinite(response.total) ? response.total : 0);
  const sampled = total > requests;
  const from = sampled && requests ? Math.min(earliest, end - 1) : start;
  const span = Math.max(1, end - from);
  const size = live && !sampled ? 30 : bucketCount(span);
  const duration = span / size;
  const points: TrafficPoint[] = Array.from({ length: size }, (_, i) => ({ time: from + i * duration, count: 0, blocked: 0 }));
  const categories = new Map<string, number>();
  const events: LogEntry[] = [];
  let blocked = 0;
  let totalLatency = 0;
  let latencyCount = 0;
  let threats = 0;
  for (const { row, time } of entries) {
    const bucket = points[Math.min(size - 1, Math.floor((time - from) / duration))];
    bucket.count++;
    if (row.action === 'block') {
      bucket.blocked++;
      blocked++;
    }
    if (live) continue;
    if (row.latency > 0 && Number.isFinite(row.latency)) {
      totalLatency += row.latency;
      latencyCount++;
    }
    if (isOriginCapacityRejection(row)) continue;
    if (isEvent(row)) events.push(row);
    if (!isThreatCategory(row.category)) continue;
    const category = normalizeThreatCategory(row.category);
    categories.set(category, (categories.get(category) ?? 0) + 1);
    threats++;
  }
  const ranked = Array.from(categories, ([category, count]) => ({ category, count })).sort((a, b) => b.count - a.count);
  const mix = ranked.slice(0, 5);
  if (ranked.length > 5) {
    mix.splice(4, 1, { category: '', count: ranked.slice(4).reduce((sum, item) => sum + item.count, 0) });
  }
  return {
    requests, blocked, total, sampled, points, threats, mix, duration,
    events: events.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp)).slice(0, 6),
    latency: latencyCount ? (totalLatency / latencyCount / 1_000_000).toFixed(1) : null,
  };
}

export type OverviewSummary = ReturnType<typeof summarize>;
