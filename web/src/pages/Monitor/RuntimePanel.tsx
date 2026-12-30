import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Clock3, Database, FileText, Server } from 'lucide-react';
import { currentAccount, hasScope } from '../../authProfile';
import { HostMeters } from '../../components/HostMeters';
import type { MonitorSnapshot } from '../../types/api';
import { formatBytes, percent } from '../../utils/uiFormat';

function uptime(seconds: number, locale: string) {
  const duration = Math.floor(seconds);
  const units = [
    ['day', Math.floor(duration / 86400)],
    ['hour', Math.floor(duration / 3600) % 24],
    ['minute', Math.floor(duration / 60) % 60],
    ['second', duration % 60],
  ] as const;
  return units.filter(([unit, value]) => value > 0 || (duration === 0 && unit === 'second')).slice(0, 2)
    .map(([unit, value]) => new Intl.NumberFormat(locale, { style: 'unit', unit, unitDisplay: 'short' }).format(value))
    .join(' ');
}

function count(value?: number) {
  if (value == null || !Number.isFinite(value)) return '—';
  return value >= 10000 ? value.toLocaleString() : String(value);
}

export function RuntimePanel({ snapshot, loading }: { snapshot?: MonitorSnapshot; loading: boolean }) {
  const { t, i18n } = useTranslation();
  const host = snapshot?.host;
  const rejections = snapshot?.origin_capacity_rejections_recent;
  const showLogs = rejections != null && rejections > 0 && hasScope(currentAccount(), 'read:logs');
  const total = host?.disk_total ?? 0;
  const directories = [
    { Icon: Database, label: t('monitor.dataPath'), bytes: snapshot?.disk_usage?.data },
    { Icon: FileText, label: t('monitor.logsPath'), bytes: snapshot?.disk_usage?.logs },
  ];
  return (
    <section className="monitoring-surface monitoring-runtime" aria-labelledby="runtime-title" aria-busy={loading}>
      <header className="monitoring-heading">
        <h2 id="runtime-title">{t('dashboard.processRuntime')}</h2>
        {host?.os && <span className="monitoring-os"><Server size={14} />{host.os}</span>}
      </header>
      <dl className="monitoring-stats">
        <div><dt>{t('monitor.requests')}</dt><dd>{count(snapshot?.requests)}</dd></div>
        <div><dt>{t('monitor.blocked')}</dt><dd>{count(snapshot?.blocked)}</dd></div>
        <div><dt>{t('monitor.processes')}</dt><dd>{count(snapshot?.process_count)}</dd></div>
        <div><dt>{t('dashboard.runtimeServiceMemory')}</dt><dd>{snapshot ? formatBytes(snapshot.memory_alloc) : '—'}</dd></div>
        <div className="monitoring-capacity">
          <dt>
            {t('monitor.originCapacityRejections')}
            <small>{t('monitor.originCapacitySample')}</small>
          </dt>
          <dd>
            {snapshot && rejections == null ? <small>{t('monitor.noSample')}</small> : count(rejections)}
            {showLogs && <Link to="/logs?kind=all&action=error&category=origin_capacity">{t('monitor.relatedLogs')}</Link>}
          </dd>
        </div>
      </dl>
      {snapshot && Number.isFinite(snapshot.uptime_seconds) && snapshot.uptime_seconds >= 0 && (
        <div className="monitoring-uptime">
          <Clock3 size={14} />{t('monitor.uptime')} {uptime(snapshot.uptime_seconds, i18n?.language)}
        </div>
      )}
      <div className="monitoring-host">
        {host && (
          <>
            <h2>{t('dashboard.resources')}</h2>
            <HostMeters host={host} />
          </>
        )}
        <dl className="monitoring-directories">
          {directories.map(({ Icon, label, bytes }) => (
            <div key={label}>
              <dt><Icon size={15} />{label}</dt>
              <dd>
                {bytes != null ? formatBytes(bytes) : '—'}
                {bytes != null && total > 0 && <small>{percent(bytes, total)}</small>}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}
