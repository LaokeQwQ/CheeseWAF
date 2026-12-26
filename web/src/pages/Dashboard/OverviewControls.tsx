import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { CalendarDays, Check, ChevronDown, Globe2, Pause, Play, RefreshCw } from 'lucide-react';
import {
  Button, Popover, PopoverContent, PopoverTrigger, Select, SelectContent, SelectItem, SelectTrigger,
} from '@/components/ui';
import { formatStamp, ranges, toLocalField, windowFor, type Period } from './overviewModel';
import type { Overview } from './useOverview';

function PeriodPicker({ period, setPeriod }: { period: Period; setPeriod: (period: Period) => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [custom, setCustom] = useState(false);
  const [start, setStart] = useState('');
  const [end, setEnd] = useState('');
  const valid = Date.parse(start) < Date.parse(end);
  const range = typeof period === 'number'
    ? t(ranges.find(([value]) => value === period)![1])
    : t('dashboard.customRangeSummary', { range: formatStamp(period.start, 'full') + ' – ' + formatStamp(period.end, 'full') });
  return (
    <Popover open={open} onOpenChange={(next) => {
      if (next) {
        const window = windowFor(period);
        setStart(toLocalField(window.start));
        setEnd(toLocalField(window.end));
        setCustom(typeof period !== 'number');
      }
      setOpen(next);
    }}>
      <PopoverTrigger asChild>
        <button type="button" className="overview-select overview-period" aria-label={t('dashboard.statsWindow') + ': ' + range} title={range}>
          <CalendarDays size={16} aria-hidden="true" />
          <span>{typeof period === 'number' ? range : t('dashboard.customRange')}</span>
          <ChevronDown size={14} aria-hidden="true" />
        </button>
      </PopoverTrigger>
      <PopoverContent className="overview-picker" align="end" collisionPadding={10} aria-label={t('dashboard.statsWindow')}>
        {ranges.map(([value, label]) => (
          <button key={value} type="button" aria-pressed={period === value}
            onClick={() => { setPeriod(value); setOpen(false); }}>
            {t(label)}{period === value && <Check size={15} />}
          </button>
        ))}
        <button type="button" aria-expanded={custom} onClick={() => setCustom(!custom)}>
          {t('dashboard.customRange')}<ChevronDown size={15} />
        </button>
        {custom && (
          <form aria-label={t('dashboard.customTimeRange')} onSubmit={(event) => {
            event.preventDefault();
            if (!valid) return;
            setPeriod({ start: Date.parse(start), end: Date.parse(end) });
            setOpen(false);
          }}>
            <label>{t('dashboard.rangeStart')}<input required type="datetime-local" value={start} onChange={(event) => setStart(event.target.value)} /></label>
            <label>{t('dashboard.rangeEnd')}<input required type="datetime-local" value={end} onChange={(event) => setEnd(event.target.value)} /></label>
            {!valid && <span role="alert">{t('dashboard.invalidRange')}</span>}
            <Button size="sm" type="submit" disabled={!valid}>{t('dashboard.applyRange')}</Button>
          </form>
        )}
      </PopoverContent>
    </Popover>
  );
}

type ControlsProps = {
  data: Overview;
  interval: number;
  setInterval: (value: number) => void;
  paused: boolean;
  setPaused: (value: boolean) => void;
};

export function OverviewControls({ data, interval, setInterval, paused, setPaused }: ControlsProps) {
  const { t } = useTranslation();
  const [refreshing, setRefreshing] = useState(false);
  const sites = Array.isArray(data.sites.data) ? data.sites.data : [];
  const current = sites.find((site) => site.id === data.siteId);
  const scope = current?.name || current?.domains?.[0] || data.siteId || t('sites.allSites');
  const toggle = paused ? t('dashboard.resumeAutoRefresh') : t('dashboard.pauseAutoRefresh');
  return (
    <div className="overview-controls">
      {data.canReadLogs && data.canReadSites && Boolean(sites.length || data.siteId) && (
        <Select value={data.siteId ? 'site:' + data.siteId : 'all'} onValueChange={(value) => data.selectSite(value === 'all' ? '' : value.slice(5))}>
          <SelectTrigger className="overview-select overview-scope" aria-label={t('dashboard.siteScope') + ': ' + scope} title={scope}>
            <Globe2 size={16} aria-hidden="true" />
            <span>{scope}</span>
          </SelectTrigger>
          <SelectContent className="overview-site-options" align="end" collisionPadding={10}>
            <SelectItem value="all">{t('sites.allSites')}</SelectItem>
            {sites.map((site) => (
              <SelectItem key={site.id} value={'site:' + site.id}>{site.name || site.domains?.[0] || site.id}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
      {data.canReadLogs && <PeriodPicker period={data.period} setPeriod={data.selectPeriod} />}
      <div className="overview-poll" data-paused={paused}>
        <button type="button" aria-label={toggle} aria-pressed={paused} title={toggle} onClick={() => setPaused(!paused)}>
          {paused ? <Play size={15} /> : <Pause size={15} />}
        </button>
        <Select value={String(interval)} onValueChange={(value) => { setInterval(Number(value)); setPaused(false); }}>
          <SelectTrigger className="overview-interval" aria-label={t('dashboard.autoRefresh')} title={t('dashboard.autoRefresh')}>
            <span>{interval / 1000}s</span>
          </SelectTrigger>
          <SelectContent align="end">
            {[1000, 3000, 5000, 10000].map((value) => (
              <SelectItem key={value} value={String(value)}>{value / 1000}s</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <button type="button" className="overview-refresh" aria-label={t('dashboard.manualRefresh')}
        title={t('dashboard.manualRefresh')} aria-busy={refreshing} disabled={refreshing}
        onClick={async () => {
          setRefreshing(true);
          try { await data.refresh(); } finally { setRefreshing(false); }
        }}>
        <RefreshCw size={16} className={refreshing ? 'console-spin' : undefined} />
      </button>
    </div>
  );
}
