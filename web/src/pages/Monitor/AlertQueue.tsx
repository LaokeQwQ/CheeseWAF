import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { CheckCircle2 } from 'lucide-react';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Spinner } from '@/components/ui';
import type { Alert } from '../../types/api';
import { displaySeverity } from '../../utils/display';

const allSeverities = '__all__';

function severityOf(alert: Alert) {
  const level = alert.severity?.trim().toLowerCase();
  return level === 'warn' ? 'warning' : level || 'unknown';
}

export function AlertQueue({ alerts, loading }: { alerts: Alert[]; loading: boolean }) {
  const { t, i18n } = useTranslation();
  const [filter, setFilter] = useState('');
  const levels = [...new Set(alerts.map(severityOf))];
  if (filter && !levels.includes(filter)) levels.push(filter);
  const shown = filter ? alerts.filter((alert) => severityOf(alert) === filter) : alerts;
  const severity = (level: string) => level === 'warning' ? t('monitor.warning') : displaySeverity(level, t);

  return (
    <section className="monitoring-surface monitoring-alerts" aria-labelledby="monitor-alerts-title" aria-busy={loading}>
      <header className="monitoring-heading">
        <h2 id="monitor-alerts-title">{t('monitor.alerts')}</h2>
        {!loading && <span className="monitoring-count">{filter ? shown.length + ' / ' + alerts.length : alerts.length}</span>}
        {(levels.length > 1 || filter) && (
          <Select value={filter || allSeverities} onValueChange={(value) => setFilter(value === allSeverities ? '' : value)}>
            <SelectTrigger className="monitoring-filter" aria-label={t('monitor.severity')} data-filtered={Boolean(filter)}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent align="end">
              <SelectItem value={allSeverities}>{t('monitor.allSeverities')}</SelectItem>
              {levels.map((level) => <SelectItem key={level} value={level}>{severity(level)}</SelectItem>)}
            </SelectContent>
          </Select>
        )}
      </header>
      {loading ? (
        <div className="monitoring-empty"><Spinner /></div>
      ) : alerts.length === 0 ? (
        <div className="monitoring-empty"><CheckCircle2 size={20} />{t('monitor.noAlerts')}</div>
      ) : shown.length === 0 ? (
        <div className="monitoring-empty">{t('common.noData')}</div>
      ) : (
        <table className="monitoring-table" aria-labelledby="monitor-alerts-title">
          <thead>
            <tr>
              <th scope="col">{t('monitor.severity')}</th>
              <th scope="col">{t('monitor.rule')} / {t('monitor.message')}</th>
              <th scope="col">{t('monitor.value')}</th>
              <th scope="col">{t('monitor.started')}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((alert) => {
              const level = severityOf(alert);
              const start = new Date(alert.starts_at);
              return (
                <tr key={alert.rule_id}>
                  <td><span className="monitoring-level" data-level={level}>{severity(level)}</span></td>
                  <th scope="row">
                    {alert.name || alert.rule_id}
                    <small>{alert.message}</small>
                  </th>
                  <td data-label={t('monitor.value')}>{alert.value} / {alert.threshold}</td>
                  <td>
                    {Number.isFinite(start.getTime()) ? (
                      <time dateTime={alert.starts_at} title={start.toLocaleString(i18n?.language)}>
                        {start.toLocaleTimeString(i18n?.language, { hourCycle: 'h23' })}
                      </time>
                    ) : '—'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
