import { memo, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ArrowRight, ChevronDown, ChevronLeft, ChevronRight, Eye, Globe, LockKeyhole, Search, ShieldCheck, ShieldOff } from 'lucide-react';
import {
  Button, Empty, Input, Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui';
import type { Site } from '../../types/api';
import './SiteDirectory.css';

const pageSize = 25;
const filters = {
  all: 'sites.allSites',
  block: 'sites.modeBlock',
  monitor: 'sites.modeMonitor',
  off: 'sites.wafOff',
  disabled: 'sites.disabled',
} as const;
type Filter = keyof typeof filters;
const filterKeys = Object.keys(filters) as Filter[];

function configuredMode(site: Site) {
  return site.waf_enabled === false ? 'off' : site.waf_mode;
}

function matches(value: string, query: string) {
  return value.toLowerCase().includes(query);
}

function matchesSite(site: Site, query: string) {
  return !query || matches(site.name, query)
    || site.domains?.some(domain => matches(domain, query))
    || site.upstreams?.some(upstream => matches(upstream, query));
}

function SiteDirectory({ sites }: { sites: Site[] }) {
  const { t } = useTranslation();
  const directory = useRef<HTMLElement>(null);
  const [page, setPage] = useState(0);
  const [text, setText] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const query = text.trim().toLowerCase();
  const { counts, rows } = useMemo(() => {
    const counts = { all: 0, block: 0, monitor: 0, off: 0, disabled: 0 };
    const rows: Site[] = [];
    for (const site of sites) {
      if (!matchesSite(site, query)) continue;
      counts.all++;
      // A stopped site retains its configured mode but is never counted as actively blocking.
      const group = site.enabled ? configuredMode(site) : 'disabled';
      if (group === 'block' || group === 'monitor' || group === 'off' || group === 'disabled') counts[group]++;
      if (filter === 'all' || filter === group) rows.push(site);
    }
    return { counts, rows };
  }, [sites, query, filter]);

  const pageCount = Math.ceil(rows.length / pageSize);
  const currentPage = Math.min(page, Math.max(0, pageCount - 1));
  const offset = currentPage * pageSize;
  const visible = rows.slice(offset, offset + pageSize);
  const goToPage = (target: number) => {
    setPage(target);
    directory.current?.focus({ preventScroll: true });
    directory.current?.scrollIntoView?.({ block: 'start' });
  };

  if (!sites.length) {
    return (
      <Empty className="site-directory" description={<Globe size={28} aria-hidden="true" />}>
        <strong>{t('common.noData')}</strong>
        <span>{t('sites.subtitle')}</span>
      </Empty>
    );
  }

  return (
    <section className="site-directory" ref={directory} tabIndex={-1} aria-label={t('sites.title')}>
      <div className="site-directory-tools">
        <div className="site-filters" role="group" aria-label={t('sites.mode')}>
          {filterKeys.map(key => (
            <button type="button" key={key} aria-pressed={filter === key} onClick={() => { setFilter(key); setPage(0); }}>
              {t(filters[key])}{' '}
              <span>{counts[key]}</span>
            </button>
          ))}
        </div>
        <div className="site-directory-search">
          <Search size={16} aria-hidden="true" />
          <Input
            type="search"
            aria-label={t('sites.searchSites')}
            placeholder={t('sites.searchSites')}
            value={text}
            onChange={event => { setText(event.target.value); setPage(0); }}
          />
        </div>
      </div>
      {rows.length === 0 ? (
        <Empty description={t('sites.noMatches')}>
          <Button size="sm" variant="link" onClick={() => { setFilter('all'); setText(''); setPage(0); }}>
            {t('sites.clearFilters')}
          </Button>
        </Empty>
      ) : (
        <Table className="sites-table" aria-label={t('sites.title')}>
          <TableHeader>
            <TableRow>
              <TableHead scope="col">{t('sites.name')} / {t('sites.domain')}</TableHead>
              <TableHead scope="col">{t('sites.flowOrigin')}</TableHead>
              <TableHead scope="col" title={t('sites.listenHint')}>{t('sites.listen')}</TableHead>
              <TableHead scope="col">{t('sites.wafMode')}</TableHead>
              <TableHead scope="col">{t('sites.status')}</TableHead>
              <TableHead scope="col">{t('common.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.map(site => <SiteRow key={site.id} site={site} query={query} />)}
          </TableBody>
        </Table>
      )}
      {pageCount > 1 && (
        <footer className="site-directory-pages">
          <span aria-live="polite" aria-atomic="true">{offset + 1}–{offset + visible.length} / {rows.length}</span>
          <Button
            size="icon"
            variant="outline"
            aria-label={t('common.prev')}
            disabled={currentPage === 0}
            onClick={() => goToPage(currentPage - 1)}
          >
            <ChevronLeft size={15} aria-hidden="true" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            aria-label={t('common.nextPage')}
            disabled={currentPage + 1 >= pageCount}
            onClick={() => goToPage(currentPage + 1)}
          >
            <ChevronRight size={15} aria-hidden="true" />
          </Button>
        </footer>
      )}
    </section>
  );
}

// Keep the directory idle while an import or site wizard draft is being edited.
export default memo(SiteDirectory);

function AddressPreview({ values, query }: { values: string[]; query: string }) {
  // Reveal the matched alias, not just the first configured address.
  const primary = query ? values?.find(value => matches(value, query)) : undefined;
  return (
    <span className="site-address" title={values?.join(', ')}>
      <span>{primary || values?.[0] || '—'}</span>
      {values?.length > 1 && <small>+{values.length - 1}</small>}
    </span>
  );
}

function SiteRow({ site, query }: { site: Site; query: string }) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState(false);
  const detailsId = useId();
  const mode = configuredMode(site);
  const ModeIcon = mode === 'block' ? ShieldCheck : mode === 'monitor' ? Eye : ShieldOff;
  const modeLabel = mode === 'block' || mode === 'monitor' || mode === 'off'
    ? t(filters[mode])
    : mode || t('common.unknown');
  const managePath = `/sites/${encodeURIComponent(site.id)}`;
  return (
    <>
      <TableRow className="site-row" data-disabled={!site.enabled} data-expanded={expanded}>
        <TableCell className="site-identity">
          <div>
            <button
              type="button"
              aria-label={`${t('sites.connectionDetails')} · ${site.name}`}
              aria-expanded={expanded}
              aria-controls={expanded ? detailsId : undefined}
              onClick={() => setExpanded(value => !value)}
            >
              <ChevronDown size={16} aria-hidden="true" />
            </button>
            <div>
              <Link to={managePath} title={site.name}>{site.name}</Link>
              <AddressPreview values={site.domains} query={query} />
            </div>
          </div>
        </TableCell>
        <TableCell className="site-origin">
          <AddressPreview values={site.upstreams} query={query} />
        </TableCell>
        <TableCell className="site-port" title={t('sites.listenHint')}>
          <span>
            {site.enable_ssl && <LockKeyhole size={13} role="img" aria-label="HTTPS" />}
            {site.listen_port ? `:${site.listen_port}` : '—'}
          </span>
        </TableCell>
        <TableCell className="site-mode">
          <span data-mode={mode}>
            <ModeIcon size={15} aria-hidden="true" />
            {modeLabel}
          </span>
        </TableCell>
        <TableCell className="site-state">
          <span>{site.enabled ? t('common.enabled') : t('sites.disabled')}</span>
        </TableCell>
        <TableCell className="site-manage">
          <Link to={managePath} aria-label={`${t('sites.manage')} · ${site.name}`}>
            {t('sites.manage')} <ArrowRight size={15} aria-hidden="true" />
          </Link>
        </TableCell>
      </TableRow>
      {expanded && (
        <TableRow className="site-connections" id={detailsId}>
          <TableCell colSpan={6}>
            <dl>
              <div>
                <dt>{t('sites.name')}</dt>
                <dd>{site.name}</dd>
              </div>
              <div>
                <dt>{t('sites.domain')}</dt>
                {site.domains?.length ? site.domains.map((domain, index) => <dd key={index}>{domain}</dd>) : <dd>—</dd>}
              </div>
              <div>
                <dt>{t('sites.flowOrigin')}</dt>
                {site.upstreams?.length ? site.upstreams.map((origin, index) => <dd key={index}>{origin}</dd>) : <dd>—</dd>}
              </div>
            </dl>
            <p>{t('sites.listenHint')}</p>
          </TableCell>
        </TableRow>
      )}
    </>
  );
}
