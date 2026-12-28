import { useId, useState, type PointerEvent } from 'react';
import { Maximize, Minus, Plus } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatStamp, number, type OverviewSummary, type TrafficPoint } from './overviewModel';

function axisFor(peak: number) {
  const rough = Math.max(1, peak / 4);
  const order = 10 ** Math.floor(Math.log10(rough));
  const step = ([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map((n) => n * order)
    .find((n) => Number.isInteger(n) && n >= rough) ?? order * 10);
  return [4, 3, 2, 1, 0].map((n) => n * step);
}

const x = (index: number, length: number) => length > 1 ? 100 * index / (length - 1) : 100;

function line(points: TrafficPoint[], max: number, field: 'count' | 'blocked') {
  return points.map((point, index) => (
    (index ? 'L' : 'M') + x(index, points.length) + ' ' + (100 - point[field] / max * 100)
  )).join(' ');
}

export function PulseChart({ pulse }: { pulse: OverviewSummary }) {
  const { points } = pulse;
  const max = Math.max(...points.map((point) => point.count), 1);
  return (
    <svg className="overview-sparkline" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
      <path d={line(points, max, 'count')} fill="none" stroke="currentColor" strokeWidth="1.7" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export function ChartZoom({ zoom, setZoom }: { zoom: number; setZoom: (zoom: number) => void }) {
  const { t } = useTranslation();
  return (
    <div className="overview-zoom">
      {[
        { label: t('common.zoomOut'), value: zoom / 2, Icon: Minus, disabled: zoom <= 1 },
        { label: t('common.zoomIn'), value: zoom * 2, Icon: Plus, disabled: zoom >= 4 },
        { label: t('dashboard.resetChartView'), value: 1, Icon: Maximize, disabled: zoom <= 1 },
      ].map(({ label, value, Icon, disabled }) => (
        <button key={label} type="button" title={label} aria-label={label} disabled={disabled} onClick={() => setZoom(value)}>
          <Icon size={15} aria-hidden="true" />
        </button>
      ))}
    </div>
  );
}

export function TrafficChart({ summary, zoom }: { summary: OverviewSummary; zoom: number }) {
  const { t } = useTranslation();
  const id = useId();
  const [cursor, setCursor] = useState<number | null>(null);
  const offset = Math.max(0, summary.points.length - Math.max(2, Math.ceil(summary.points.length / zoom)));
  const points = summary.points.slice(offset);
  const peak = Math.max(...points.map((b) => b.count));
  const ticks = axisFor(peak);
  const max = ticks[0];
  const n = points.length;
  const index = Math.min(n - 1, Math.max(0, cursor ?? n - 1));
  const point = points[index];
  const span = summary.duration * n;
  const axisMode = span >= 2 * 86_400_000 ? 'date' : span > 86_400_000 ? 'full'
    : span < 6000 ? 'ms' : span < 360_000 ? 'seconds' : 'clock';
  const selected = cursor !== null;
  const px = x(index, n);
  const traffic = line(points, max, 'count');
  const blocked = line(points, max, 'blocked');
  const precision = summary.duration < 1000 ? 'ms' : summary.duration < 60_000 ? 'seconds' : 'clock';
  const pointEnd = point.time + summary.duration;
  const startLabel = precision === 'clock' ? formatStamp(point.time, 'full') : formatStamp(point.time, precision);
  const endLabel = formatStamp(pointEnd, summary.duration >= 86_400_000 ? 'full' : precision);
  const timeRange = startLabel + ' – ' + endLabel;
  const inspect = (event: PointerEvent<HTMLDivElement>) => {
    const bounds = event.currentTarget.getBoundingClientRect();
    const position = (event.clientX - bounds.left) / Math.max(1, bounds.width);
    setCursor(Math.max(0, Math.min(n - 1, Math.round(position * (n - 1)))));
  };
  const period = (i: number) => formatStamp(points[i].time, axisMode);
  const count = Math.min(n, span > 86_400_000 || span < 360_000 ? 5 : 7);

  return (
    <div className="overview-chart">
      <div className="overview-y" aria-hidden="true">
        {ticks.map((value) => <span key={value}>{number(value)}</span>)}
      </div>
      <div className="overview-plot">
        <svg role="img" aria-label={t('dashboard.totals')} aria-describedby="dashboard-traffic-chart-description"
          viewBox="0 0 100 100" preserveAspectRatio="none">
          <desc id="dashboard-traffic-chart-description">{t('dashboard.chartAccessibleDescription', {
            bucketCount: n, total: number(points.reduce((sum, item) => sum + item.count, 0)), peak: number(peak),
          })}</desc>
          <defs>
            <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor="var(--accent)" stopOpacity=".18" />
              <stop offset="100%" stopColor="var(--accent)" stopOpacity=".015" />
            </linearGradient>
          </defs>
          {ticks.map((v, i) => (
            <line key={v} x1="0" x2="100" y1={i * 25} y2={i * 25} stroke="var(--border-subtle)"
              strokeDasharray={v ? '3 4' : undefined} vectorEffect="non-scaling-stroke" />
          ))}
          {n > 1 && <path d={traffic + ' L 100 100 L 0 100 Z'} fill={'url(#' + id + ')'} />}
          <path className="overview-line" d={traffic} stroke="var(--accent)" vectorEffect="non-scaling-stroke" />
          {summary.blocked > 0 && <path className="overview-line" d={blocked} stroke="var(--ov-block)" vectorEffect="non-scaling-stroke" />}
        </svg>
        <div
          className="overview-chart-control"
          tabIndex={0}
          role="slider"
          aria-label={t('dashboard.chartInspect')}
          aria-valuemin={0}
          aria-valuemax={n - 1}
          aria-valuenow={index}
          aria-valuetext={timeRange + ' · ' + t('dashboard.trafficRequests') + ' ' + number(point.count) + ' · ' + t('dashboard.blocked') + ' ' + number(point.blocked)}
          onPointerDown={inspect}
          onPointerMove={inspect}
          onPointerLeave={() => setCursor(null)}
          onPointerCancel={() => setCursor(null)}
          onFocus={() => setCursor((previous) => previous ?? n - 1)}
          onBlur={() => setCursor(null)}
          onKeyDown={(event) => {
            const actions: Record<string, number | null> = {
              ArrowRight: Math.min(n - 1, index + 1), ArrowLeft: Math.max(0, index - 1),
              ArrowUp: Math.min(n - 1, index + 1), ArrowDown: Math.max(0, index - 1),
              End: n - 1, Home: 0, Escape: null,
            };
            if (Object.hasOwn(actions, event.key)) {
              event.preventDefault();
              setCursor(actions[event.key]);
            }
          }}
        />
        {selected && <div className="overview-crosshair" style={{ left: px + '%' }} />}
        <i className="overview-point" style={{ left: px + '%', bottom: 100 * point.count / max + '%' }} />
        {summary.blocked > 0 && <i className="overview-point overview-block" style={{ left: px + '%', bottom: 100 * point.blocked / max + '%' }} />}
        {selected && (
          <div className="overview-inspect" aria-hidden="true" style={{ left: 'clamp(0px, calc(' + px + '% - 84px), 100% - 168px)' }}>
            <time>{timeRange}</time>
            <span><i />{t('dashboard.trafficRequests')}<b>{number(point.count)}</b></span>
            <span><i className="overview-block" />{t('dashboard.blocked')}<b>{number(point.blocked)}</b></span>
          </div>
        )}
      </div>
      <div className="overview-x" aria-hidden="true">
        {Array.from({ length: count }, (_, i) => {
          const at = count > 1 ? Math.round(i * (n - 1) / (count - 1)) : 0;
          return <span key={at} style={{ left: x(at, n) + '%' }}>{period(at)}</span>;
        })}
      </div>
    </div>
  );
}
