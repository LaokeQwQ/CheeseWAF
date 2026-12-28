import { useState, type CSSProperties } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { percent } from '../../utils/uiFormat';
import { ArrowUpRight, Layers, ShieldCheck } from 'lucide-react';
import { threatIcon, threatLabel } from '../../utils/threats';
import { logsLink, number, type OverviewSummary, type TimeWindow } from './overviewModel';

export function ThreatMix({ summary, window, siteId }: { summary: OverviewSummary; window: TimeWindow; siteId: string }) {
  const { t } = useTranslation();
  const [highlight, setHighlight] = useState<string | null>(null);
  const { mix, threats } = summary;
  const label = (key: string) => key ? threatLabel(key, t) : t('dashboard.otherThreats');
  const active = mix.find((item) => item.category === highlight);
  const segments = mix.map((item, i) => {
    const length = item.count * 100 / threats;
    const gap = mix.length === 1 ? 0 : Math.min(0.65, length * 0.15);
    return {
      ...item,
      length: length - gap,
      start: mix.slice(0, i).reduce((sum, row) => sum + row.count, 0) * 100 / threats + gap / 2,
      color: 'var(--ov-segment-' + i + ')',
    };
  });

  return (
    <section className="overview-panel overview-threats">
      <header className="overview-heading">
        <h2>{t('dashboard.threatMix')}</h2>
        <Link className="overview-go" to={logsLink(window, siteId)} aria-label={t('dashboard.eventsOpenLogs')} title={t('dashboard.eventsOpenLogs')}>
          <ArrowUpRight size={17} />
        </Link>
      </header>
      {!threats ? (
        <div className="overview-blank"><ShieldCheck size={36} />{t('dashboard.noThreats')}</div>
      ) : (
        <div className="overview-mix">
          <div className="overview-donut" aria-hidden="true">
            <svg viewBox="0 0 120 120">
              {segments.map(({ category, length, start, color }) => (
                <circle
                  key={category} cx="60" cy="60" r="51" pathLength="100" fill="none"
                  transform="rotate(-90 60 60)" stroke={color} strokeWidth={active?.category === category ? 14 : 11}
                  strokeDasharray={length + ' 100'} strokeDashoffset={-start}
                  opacity={!active || active.category === category ? 1 : 0.35}
                  onPointerEnter={() => setHighlight(category)}
                  onPointerLeave={() => setHighlight(null)}
                />
              ))}
            </svg>
            <div>
              <strong>{number(active?.count ?? threats)}</strong>
              <span>{active ? label(active.category) : t('dashboard.eventCount')}</span>
            </div>
          </div>
          <ul className="overview-ranks">
            {segments.map(({ category, count, color }) => {
              const Icon = category ? threatIcon(category) : Layers;
              const content = (
                <>
                  <Icon size={17} aria-hidden="true" />
                  <span>{label(category)}</span>
                  <b>{number(count)}</b>
                  <small>{percent(count, threats)}</small>
                </>
              );
              return (
                <li key={category} data-category={category} style={{ '--category': color } as CSSProperties}
                  onPointerEnter={() => setHighlight(category)} onPointerLeave={() => setHighlight(null)}>
                  {category && /^[a-z][a-z0-9_]{0,63}$/.test(category)
                    ? <Link to={logsLink(window, siteId, { category })} onFocus={() => setHighlight(category)} onBlur={() => setHighlight(null)}>{content}</Link>
                    : <div>{content}</div>}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </section>
  );
}
