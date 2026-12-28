import { useLayoutEffect, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router';
import { useTranslation } from 'react-i18next';
import {
  Bot, BrainCircuit, ChevronDown, ClipboardList, CloudDownload, FileCode2, Gauge, Globe2,
  LayoutDashboard, LineChart, ListChecks, ListFilter, LockKeyhole, Map, Network, Radar,
  ServerCog, Settings, Shield, ShieldAlert, UserCog, type LucideIcon,
} from 'lucide-react';
import { filterNavigation, type AccountProfile } from '../authProfile';
import { preloadRoute } from '../routes/preload';

export type NavItem = { key: string; labelKey: string; icon: LucideIcon; requiredScopes: string[] };
type NavGroup = { labelKey: string; items: NavItem[] };

const navGroups: NavGroup[] = [
  {
    labelKey: 'navGroup.posture',
    items: [
      { key: '/', labelKey: 'nav.dashboard', icon: LayoutDashboard, requiredScopes: ['read:monitor'] },
      { key: '/sites', labelKey: 'nav.sites', icon: Globe2, requiredScopes: ['read:sites'] },
      { key: '/monitor', labelKey: 'nav.monitor', icon: LineChart, requiredScopes: ['read:monitor'] },
    ],
  },
  {
    labelKey: 'navGroup.investigation',
    items: [
      { key: '/logs', labelKey: 'nav.logs', icon: ListFilter, requiredScopes: ['read:logs'] },
      { key: '/review', labelKey: 'nav.review', icon: ClipboardList, requiredScopes: ['read:logs'] },
      { key: '/attack-map', labelKey: 'nav.attackMap', icon: Map, requiredScopes: ['read:logs'] },
      { key: '/ai', labelKey: 'nav.ai', icon: BrainCircuit, requiredScopes: ['read:ai', 'use:ai', 'write:ai', 'approve:ai'] },
    ],
  },
  {
    labelKey: 'navGroup.protection',
    items: [
      { key: '/protection', labelKey: 'nav.protection', icon: ShieldAlert, requiredScopes: ['read:protection'] },
      { key: '/rules', labelKey: 'nav.rules', icon: ListChecks, requiredScopes: ['read:rules'] },
      { key: '/ip', labelKey: 'nav.ip', icon: Shield, requiredScopes: ['read:protection'] },
      { key: '/ssl', labelKey: 'nav.ssl', icon: LockKeyhole, requiredScopes: ['read:system'] },
      { key: '/bot-challenge', labelKey: 'nav.botChallenge', icon: Bot, requiredScopes: ['read:protection'] },
      { key: '/apisec', labelKey: 'nav.apisec', icon: Radar, requiredScopes: ['read:apisec'] },
    ],
  },
  {
    labelKey: 'navGroup.platform',
    items: [
      { key: '/edge', labelKey: 'nav.edge', icon: Gauge, requiredScopes: ['read:edge'] },
      { key: '/block-pages', labelKey: 'nav.blockPages', icon: FileCode2, requiredScopes: ['read:system'] },
      { key: '/users', labelKey: 'nav.users', icon: UserCog, requiredScopes: ['read:users'] },
      { key: '/ops', labelKey: 'nav.ops', icon: ServerCog, requiredScopes: ['read:ops'] },
      { key: '/updates', labelKey: 'nav.updates', icon: CloudDownload, requiredScopes: ['read:system'] },
      { key: '/cluster', labelKey: 'nav.cluster', icon: Network, requiredScopes: ['read:cluster'] },
      { key: '/system', labelKey: 'nav.system', icon: Settings, requiredScopes: ['read:system'] },
    ],
  },
];

export const allNavItems = navGroups.flatMap((group) => group.items);

export function navigationForAccount(account: AccountProfile) {
  return filterNavigation(navGroups, account);
}

// Scroll only the navigation, never the workspace or page. Allow room for the focus ring.
function revealInRail(rail: HTMLElement, first: Element, last = first) {
  const viewport = rail.getBoundingClientRect();
  if (!viewport.height) return;
  const start = Math.floor(first.getBoundingClientRect().top - viewport.top - 4);
  const end = Math.ceil(last.getBoundingClientRect().bottom - viewport.bottom + 4);
  if (start < 0) rail.scrollTop += start;
  else if (end > 0) rail.scrollTop += Math.min(start, end);
}

export function ConsoleNavigation({ groups, current, compact, onSelect }: {
  groups: NavGroup[];
  current: string;
  compact: boolean;
  onSelect: () => void;
}) {
  const { t } = useTranslation();
  const { pathname } = useLocation();
  const navigation = useRef<HTMLElement>(null);
  const manualToggle = useRef<HTMLButtonElement | null>(null);
  const activeGroup = groups.find((group) => group.items.some((item) => item.key === current))?.labelKey;
  const [folded, setFolded] = useState<Record<string, boolean>>({ 'navGroup.platform': activeGroup !== 'navGroup.platform' });
  useLayoutEffect(() => {
    if (activeGroup) setFolded((prev) => prev[activeGroup] ? { ...prev, [activeGroup]: false } : prev);
  }, [activeGroup, current, pathname]);

  useLayoutEffect(() => {
    const nav = navigation.current;
    if (!nav) return;
    const toggle = manualToggle.current;
    if (toggle) {
      // Browsing another group must not snap back to the current page.
      manualToggle.current = null;
      const first = toggle.nextElementSibling?.querySelector('a');
      if (first && toggle.getAttribute('aria-expanded') === 'true') revealInRail(nav, toggle, first);
      return;
    }
    const selected = nav.querySelector('a[aria-current="page"]');
    if (selected && !selected.closest('[hidden]')) revealInRail(nav, selected);
  }, [current, pathname, folded, compact]);

  return (
    <nav ref={navigation} className="console-navigation" aria-label={t('common.primaryNav')}>
      {groups.map(({ labelKey, items }) => {
        const id = 'nav-' + labelKey.split('.').at(-1);
        const primary = labelKey === 'navGroup.posture';
        const closed = !compact && !primary && Boolean(folded[labelKey]);
        return (
          <section key={labelKey} aria-label={t(labelKey)}>
            {!primary && !compact && (
              <button
                type="button"
                className="console-group-toggle"
                aria-controls={id}
                aria-expanded={!closed}
                onClick={(event) => {
                  manualToggle.current = event.currentTarget;
                  setFolded((prev) => ({ ...prev, [labelKey]: !closed }));
                }}
              >
                {t(labelKey)}
                <ChevronDown size={15} aria-hidden="true" />
              </button>
            )}
            <div id={id} hidden={closed}>
              {items.map(({ key, icon: Icon, labelKey: name }) => (
                <Link
                  key={key}
                  to={key}
                  className="console-destination"
                  aria-current={key === current ? 'page' : undefined}
                  aria-label={t(name)}
                  title={compact ? t(name) : undefined}
                  onClick={onSelect}
                  onMouseEnter={() => preloadRoute(key)}
                  onFocus={() => preloadRoute(key)}
                >
                  <Icon size={18} strokeWidth={1.8} aria-hidden="true" />
                  {!compact && <span>{t(name)}</span>}
                </Link>
              ))}
            </div>
          </section>
        );
      })}
    </nav>
  );
}
