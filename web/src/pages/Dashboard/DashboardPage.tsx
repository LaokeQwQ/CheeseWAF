import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ChevronRight, Globe2, ShieldCheck, WifiOff } from 'lucide-react';
import { EventFeed } from './EventFeed';
import { OverviewControls } from './OverviewControls';
import { ResourcePanel } from './ResourcePanel';
import { ThreatMix } from './ThreatMix';
import { TrafficPanel } from './TrafficPanel';
import { useOverview } from './useOverview';
import './overview.css';

export default function DashboardPage() {
  const { t } = useTranslation();
  const [interval, setIntervalMs] = useState(3000);
  const [paused, setPaused] = useState(false);
  const data = useOverview(interval, paused);
  const { canMonitor, canReadLogs, period, canReadSites, monitor, periodLogs, summary, siteId } = data;
  const status = monitor.isLoading ? 'loading' : monitor.isError || !monitor.data?.snapshot ? 'offline' : 'online';
  const sites = Array.isArray(data.sites.data) ? data.sites.data : [];
  const enabled = sites.filter((site) => site.enabled !== false).length;
  const periodReady = canReadLogs && !periodLogs.isError && summary && (!summary.sampled || summary.requests > 0) && periodLogs.data;

  return (
    <section className="overview" aria-labelledby="overview-title">
      <header className="overview-header">
        <div className="overview-identity">
          <h1 id="overview-title">{t('dashboard.title')}</h1>
          {canMonitor && (
            <span className="overview-status" data-state={status} role="status">
              {status === 'offline' ? <WifiOff size={15} /> : <ShieldCheck size={15} />}
              {status === 'loading' ? t('common.loading') : status === 'offline' ? t('shell.connectionOffline') : t('common.online')}
            </span>
          )}
          {canReadSites && data.sites.data && !data.sites.isError && (
            <Link className="overview-sites" to="/sites" title={t('dashboard.sitesEnabled', { enabled, total: sites.length })}>
              <Globe2 size={15} /><span>{t('dashboard.sites')}</span><b>{enabled} / {sites.length}</b><ChevronRight size={14} />
            </Link>
          )}
        </div>
        <OverviewControls data={data} interval={interval} setInterval={setIntervalMs} paused={paused} setPaused={setPaused} />
      </header>
      <div className="overview-grid" data-monitor={canMonitor}>
        {canReadLogs ? (
          <TrafficPanel key={JSON.stringify([period, siteId])} data={data} paused={paused} />
        ) : (
          <section className="overview-panel overview-blank">{t('dashboard.noLogAccess')}</section>
        )}
        {periodReady && (
          <>
            <ThreatMix summary={summary} window={periodLogs.data} siteId={siteId} />
            <EventFeed events={summary.events} window={periodLogs.data} siteId={siteId} sites={sites} />
          </>
        )}
        {canMonitor && <ResourcePanel data={data} />}
      </div>
    </section>
  );
}
