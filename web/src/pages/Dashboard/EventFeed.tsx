import { ArrowRight, ChevronRight, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { LogEntry, Site } from '../../types/api';
import { displayAction, formatLogLocation } from '../../utils/display';
import { threatIcon, threatLabel } from '../../utils/threats';
import { formatStamp, logsLink, type TimeWindow } from './overviewModel';

export function EventFeed({ events, window, siteId, sites }: {
  events: LogEntry[];
  window: TimeWindow;
  siteId: string;
  sites: Site[];
}) {
  const { t } = useTranslation();
  const all = logsLink(window, siteId);
  return (
    <section className="overview-panel overview-events">
      <header className="overview-heading">
        <h2>{t('dashboard.events')}</h2>
        <Link to={all} className="overview-more">{t('dashboard.allEvents')}<ArrowRight size={15} /></Link>
      </header>
      {events.length === 0 ? (
        <div className="overview-blank"><ShieldCheck size={32} />{t('dashboard.noSecurityEvents')}</div>
      ) : (
        <>
          <div className="overview-row overview-columns" aria-hidden="true">
            <span>{t('dashboard.attackType')}</span>
            <span>{t('dashboard.sourceIp')}</span>
            <span>{t('logs.site')} / {t('logs.path')}</span>
            <span>{t('dashboard.action')}</span>
            <span>{t('dashboard.eventTime')}</span>
          </div>
          <ul>
            {events.map((event, i) => {
              const id = event.trace_id || event.id;
              const Icon = threatIcon(event.category);
              const name = threatLabel(event.category || event.action, t);
              const site = sites.find((s) => s.id === event.site_id);
              const source = event.client_ip || '—';
              const target = site?.name || site?.domains?.[0] || event.site_id || event.method || '—';
              const at = Date.parse(event.timestamp);
              const time = formatStamp(at, 'seconds');
              const action = displayAction(event.action, t);
              const location = formatLogLocation(event, t);
              const path = (event.uri || '/').split('?')[0];
              return (
                <li key={(id || event.timestamp) + '-' + i}>
                  <Link className="overview-row" to={logsLink(window, siteId, {}, id)}>
                    <span className="overview-kind" title={name}>
                      <Icon size={16} aria-hidden="true" /><b>{name}</b>
                    </span>
                    <span className="overview-source" title={source + ' · ' + location}>
                      <b>{source}</b><small>{location}</small>
                    </span>
                    <span className="overview-target" title={target + ' · ' + path}>
                      <b>{target}</b><small>{path}</small>
                    </span>
                    <span className="overview-decision" data-action={event.action}>{action}</span>
                    <time dateTime={event.timestamp} title={formatStamp(at, 'full')}>{time}</time>
                    <ChevronRight size={15} aria-hidden="true" />
                    {id && <span className="sr-only">{t('dashboard.eventId')}: {id}</span>}
                  </Link>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}
