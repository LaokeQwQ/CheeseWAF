import { describe, expect, it } from 'vitest';
import type { LogEntry } from '../../types/api';
import { formatBytes, percent } from '../../utils/uiFormat';
import { readTimeWindow } from '../../utils/timeWindow';
import { formatStamp, logsLink, readPeriod, summarize, toLocalField, windowFor, withPeriod } from './overviewModel';

const end = Date.parse('2026-12-26T10:00:00Z');
const bounds = windowFor(60, end);

function request(time: number, values: Partial<LogEntry> = {}): LogEntry {
  return {
    id: String(time), timestamp: new Date(time).toISOString(), action: 'pass', latency: 0, category: '',
    trace_id: '', site_id: '', client_ip: '', method: 'GET', uri: '/', status_code: 200, detector_id: '',
    severity: '', message: '', payload: '', user_agent: '', country: '', ...values,
  };
}

function aggregate(items: LogEntry[], total = items.length) {
  return summarize({ ...bounds, response: { items, total } });
}

describe('Overview window and log navigation', () => {
  it('round trips presets, an exact custom interval and the default without losing the site', () => {
    const original = new URLSearchParams('site_id=edge&period=30');
    expect(readPeriod(original)).toBe(30);
    const custom = withPeriod(original, bounds);
    expect(readPeriod(custom)).toEqual(bounds);
    expect(custom.has('period')).toBe(false);
    const next = withPeriod(custom, 1440);
    expect(readPeriod(next)).toBe(1440);
    expect(next.has('start')).toBe(false);
    expect(withPeriod(next, 60).toString()).toBe('site_id=edge');
    expect(original.toString()).toBe('site_id=edge&period=30');
  });

  it('only accepts complete, ordered, zoned timestamps or a supported preset', () => {
    for (const param of ['period=-1', 'period=9999999', 'start=0&end=12',
      'start=2026-01-01T00:00:00Z', 'start=2026-01-02T12:00:00Z&end=2026-01-02T11:00:00Z',
      'start=2026-01-01T11:00:00&end=2026-01-01T12:00:00']) {
      expect(readPeriod(new URLSearchParams(param))).toBe(60);
    }
    expect(Date.parse(toLocalField(end))).toBe(end);
  });

  it('keeps an event ID in its path segment and preserves exact bounds and filters', () => {
    const url = new URL(logsLink(bounds, 'store & app', { category: 'sqli' }, 'id/a?b'), 'https://example.test');
    expect(url.pathname).toBe('/logs/id%2Fa%3Fb');
    expect(readTimeWindow(url.searchParams)).toEqual(bounds);
    expect(url.searchParams.get('site_id')).toBe('store & app');
    expect(url.searchParams.get('category')).toBe('sqli');
  });
});

describe('Overview aggregation', () => {
  it('counts both boundaries, ignores invalid dates, and excludes missing timings from the mean', () => {
    const result = aggregate([
      request(bounds.start - 1), request(end + 1), request(end, { timestamp: 'bad' }),
      request(bounds.start, { latency: 1_500_000 }), request(end, { latency: 3_500_000, action: 'block' }),
      request(end, { latency: Infinity }), request(end - 1),
    ], 4);
    expect(result.requests).toBe(4);
    expect(result.latency).toBe('2.5');
    expect(result.points).toHaveLength(60);
    expect(result.points[0].count).toBe(1);
    expect(result.points.at(-1)).toMatchObject({ count: 3, blocked: 1 });
    expect(result.points.reduce((n, v) => n + v.count, 0)).toBe(result.requests);
    expect(result.events).toHaveLength(1);
    expect(result.threats).toBe(0);
  });

  it('does not extrapolate an incomplete page or fill unavailable hours with zeroes', () => {
    const result = aggregate([
      request(end, { action: 'block', category: 'xss' }), request(end - 250), request(end - 3800),
    ], 10_000);
    expect(result).toMatchObject({ sampled: true, total: 10_000, requests: 3, blocked: 1, threats: 1 });
    expect(result.points[0].time).toBe(end - 3800);
    expect(result.points.at(-1)!.time + result.duration).toBeCloseTo(end);
    expect(result.points.length).toBeLessThanOrEqual(60);
    expect(result.latency).toBeNull();
    const burst = aggregate([request(end), request(end)], 300);
    expect(burst.points).toHaveLength(1);
    expect(burst.points[0].count).toBe(2);
    expect(burst.duration).toBeGreaterThan(0);
    expect(formatStamp(end + 125, 'ms')).toBe('00.125');
  });

  it('merges equivalent names, groups the tail, and orders the six most recent events', () => {
    const items = ['api-security', 'api_security', 'apisec', 'sqli', 'xss', 'bot', 'lfi', 'ssrf', 'rce',
      'proxy_error', 'adapter_telemetry', 'ui_error', 'normal'].map((category, i) => request(end - 100 + i, { category }));
    const result = aggregate(items);
    expect(result.threats).toBe(9);
    expect(result.mix[0]).toEqual({ category: 'api_security', count: 3 });
    expect(result.mix.at(-1)).toEqual({ category: '', count: 3 });
    expect(result.mix).toHaveLength(5);
    expect(result.mix.reduce((n, item) => n + item.count, 0)).toBe(9);
    expect(result.events.map((item) => item.category)).toEqual(['rce', 'ssrf', 'lfi', 'bot', 'xss', 'sqli']);
  });

  it('retains capacity errors in traffic, but only counts rule hits in the threat mix', () => {
    const category = 'origin_capacity';
    const result = aggregate([
      request(end, { category, action: 'error', status_code: 503, latency: 2_000_000 }),
      request(end - 1, { category, action: 'block', status_code: 403 }),
      request(end - 2, { category, action: 'challenge' }),
    ]);
    expect(result).toMatchObject({ requests: 3, blocked: 1, threats: 2, latency: '2.0', mix: [{ category, count: 2 }] });
    expect(result.points.reduce((total, point) => total + point.count, 0)).toBe(3);
    expect(result.events.map(({ action }) => action)).toEqual(['block', 'challenge']);
  });

  it('keeps a genuine quiet interval distinct from a capped interval', () => {
    const quiet = aggregate([]);
    expect(quiet).toMatchObject({ total: 0, sampled: false, blocked: 0, requests: 0, mix: [] });
    expect(aggregate([], 7).sampled).toBe(true);
    expect(summarize({ ...windowFor(1, end), response: { items: [], total: 0 } }, true).points).toHaveLength(30);
  });
});

describe('Metric labels', () => {
  it('does not round an unavailable or partial percentage to a false zero or 100%', () => {
    expect(percent(0, 0)).toBe('—');
    expect(percent(0, 50)).toBe('0%');
    expect(percent(1, 10000)).toBe('<0.1%');
    expect(percent(9999, 10000)).toBe('>99.9%');
    expect(percent(20, 20)).toBe('100%');
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024 ** 3 * 1.5)).toBe('1.5 GB');
    expect(formatBytes(-1)).toBe('—');
  });
});
