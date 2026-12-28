import { useDeferredValue, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { CalendarClock, Globe, Layers3, RotateCcw, Search, Shield, X } from 'lucide-react';
import { Button, Input, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui';
import { threatLabel } from '../../utils/threats';
import { logActions, logActionLabel, logCategories, logParams, readLogFilters, type LogFilters } from './logFilters';
import LogResults from './LogResults';
import './logs.css';

const ALL = '__all__';
const scopes = [
  { kind: 'security', label: 'logs.viewSecurity', Icon: Shield },
  { kind: 'access', label: 'logs.viewAccess', Icon: Globe },
  { kind: 'all', label: 'logs.viewAll', Icon: Layers3 },
] as const;

export default function LogsPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const filters = readLogFilters(params);
  const update = (patch: Partial<LogFilters>) => setParams(logParams({ ...filters, ...patch }), { replace: true });
  const clear = () => setParams(logParams({ kind: filters.kind }), { replace: true });
  const filtered = Boolean(filters.category || filters.action || filters.search || filters.site_id || filters.start);
  const deferredSearch = useDeferredValue(filters.search);
  const results = { ...filters, search: deferredSearch };
  const query = logParams(results).toString();

  return (
    <section className="page-surface logs-page">
      <header className="log-heading">
        <h1>{t('navGroup.investigation')}</h1>
        <div className="log-scopes" role="group" aria-label={t('logs.viewMode')}>
          {scopes.map(({ kind, label, Icon }) => (
            <button
              key={kind}
              type="button"
              aria-pressed={filters.kind === kind}
              onClick={() => {
                if (filters.kind !== kind) update({ kind, action: undefined, category: undefined });
              }}
            >
              <Icon size={15} aria-hidden="true" />
              {t(label)}
            </button>
          ))}
        </div>
      </header>

      <section className="log-sheet" aria-label={t(scopes.find((scope) => scope.kind === filters.kind)!.label)}>
        <LogFilterBar filters={filters} update={update} filtered={filtered} clear={clear} />
        {/* A cursor is only valid for its original query; never send it with a new filter. */}
        <LogResults key={query} filters={results} query={query} filtered={filtered} clear={clear} />
      </section>
    </section>
  );
}

type FilterBarProps = {
  filters: LogFilters;
  update: (patch: Partial<LogFilters>) => void;
  filtered: boolean;
  clear: () => void;
};

function LogFilterBar({ filters, update, filtered, clear }: FilterBarProps) {
  const { t, i18n } = useTranslation();
  const [draft, setDraft] = useState(filters.search ?? '');
  useEffect(() => setDraft(filters.search ?? ''), [filters.search]);
  const categories = filters.category && !logCategories.includes(filters.category)
    ? [filters.category, ...logCategories]
    : logCategories;
  const dateFormat = new Intl.DateTimeFormat(i18n?.resolvedLanguage, { dateStyle: 'short', timeStyle: 'short' });

  return (
    <div className="log-controls">
      <div className="log-filters" data-kind={filters.kind}>
        <div className="log-search">
          <Search size={16} aria-hidden="true" />
          <Input
            type="search"
            placeholder={t('common.search')}
            aria-label={t('common.search')}
            aria-description={t('logs.subtitle')}
            value={draft}
            onChange={(event) => {
              setDraft(event.target.value);
              update({ search: event.target.value });
            }}
          />
        </div>
        {filters.kind !== 'access' && (
          <Select value={filters.category ?? ALL} onValueChange={(key) => update({ category: key === ALL ? undefined : key })}>
            <SelectTrigger className="log-select" aria-label={t('logs.category')} data-filtered={Boolean(filters.category)}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>{t('logs.allCategories')}</SelectItem>
              {categories.map((key) => <SelectItem key={key} value={key}>{threatLabel(key, t)}</SelectItem>)}
            </SelectContent>
          </Select>
        )}
        <Select value={filters.action ?? ALL} onValueChange={(key) => update({ action: key === ALL ? undefined : key })}>
          <SelectTrigger className="log-select" aria-label={t('logs.action')} data-filtered={Boolean(filters.action)}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>{t('logs.allActions')}</SelectItem>
            {logActions[filters.kind].map((key) => <SelectItem key={key} value={key}>{logActionLabel(key, t)}</SelectItem>)}
          </SelectContent>
        </Select>
        <Button className="log-reset" variant="ghost" onClick={clear} disabled={!filtered}
          aria-label={t('logs.clearFilters')} title={t('logs.clearFilters')}>
          <RotateCcw size={15} aria-hidden="true" /><span>{t('common.reset')}</span>
        </Button>
      </div>
      {(filters.site_id || filters.start) && (
        <div className="log-constraints">
          {filters.site_id && (
            <button type="button" onClick={() => update({ site_id: undefined })}
              aria-label={t('logs.clearFilters') + ': ' + t('logs.site') + ' ' + filters.site_id}>
              <Globe size={14} aria-hidden="true" />
              <span>{t('logs.site')} · {filters.site_id}</span>
              <X size={14} aria-hidden="true" />
            </button>
          )}
          {filters.start && filters.end && (
            <button type="button" onClick={() => update({ start: undefined, end: undefined })}
              aria-label={t('logs.clearFilters') + ': ' + t('logs.timeRange')}>
              <CalendarClock size={14} aria-hidden="true" />
              <span>{dateFormat.formatRange(new Date(filters.start), new Date(filters.end))}</span>
              <X size={14} aria-hidden="true" />
            </button>
          )}
        </div>
      )}
      {filters.kind === 'access' && <p className="log-hint">{t('logs.accessSubtitle')}</p>}
    </div>
  );
}
