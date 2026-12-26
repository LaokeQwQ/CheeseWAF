import { useEffect, useMemo, useRef, useState } from 'react';
import { Search, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import type { Translator } from '@/i18n';
import type { AuditEntry, LogEntry, User } from '../types/api';
import { displayAction } from '../utils/display';
import { allNavItems, type NavItem } from './ConsoleNavigation';

export function ConsoleSearch({ logs, audits, users, navigation }: {
  logs: LogEntry[];
  audits: AuditEntry[];
  users: User[];
  navigation: NavItem[];
}) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const input = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const [focused, setFocused] = useState(false);
  const results = useMemo(() => buildSearchResults(query, logs, audits, users, t, navigation), [query, logs, audits, users, t, navigation]);
  const active = index < results.length ? index : 0;
  const open = focused && Boolean(query.trim());

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k' &&
          !document.querySelector('[aria-modal="true"]')) {
        event.preventDefault();
        input.current?.focus();
        input.current?.select();
      }
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  function clear() {
    setQuery('');
    setIndex(0);
  }

  function choose(target: SearchResult) {
    input.current?.blur();
    clear();
    navigate(target.to);
  }

  return (
    <div
      className="console-search"
      data-focused={focused}
      onFocus={() => setFocused(true)}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false);
      }}
    >
      <Search size={17} aria-hidden="true" />
      <input
        ref={input}
        placeholder={t('shell.searchConsole')}
        aria-label={t('common.search')}
        role="combobox"
        autoComplete="off"
        aria-keyshortcuts="Control+k Meta+k"
        aria-autocomplete="list"
        aria-controls={open ? 'cheesewaf-search-results' : undefined}
        aria-expanded={open}
        aria-activedescendant={open && results[active] ? 'cheesewaf-search-option-' + active : undefined}
        value={query}
        onChange={(event) => { setQuery(event.target.value); setIndex(0); }}
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing) return;
          if (event.key === 'Escape') {
            clear();
            input.current?.blur();
          } else if (open && results.length) {
            if (event.key === 'Enter') {
              event.preventDefault();
              choose(results[active]);
            } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
              event.preventDefault();
              const next = (active + (event.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length;
              setIndex(next);
              document.getElementById('cheesewaf-search-option-' + next)?.scrollIntoView?.({ block: 'nearest' });
            }
          }
        }}
      />
      {query || focused ? (
        <button
          type="button"
          aria-label={query ? t('common.reset') : t('common.close')}
          onMouseDown={(event) => event.preventDefault()}
          tabIndex={query ? 0 : -1}
          onClick={(event) => {
            if (query) {
              clear();
              input.current?.focus();
            } else {
              input.current?.blur();
              event.currentTarget.blur();
            }
          }}
        >
          <X size={16} />
        </button>
      ) : (
        <kbd aria-hidden="true">{/Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ K' : 'Ctrl K'}</kbd>
      )}
      {open && (
        <div className="topbar-search-panel" role="listbox" id="cheesewaf-search-results">
          {!results.length && <div className="topbar-search-empty">{t('shell.searchEmpty')}</div>}
          {results.map((item, ix) => (
            <button
              key={item.key}
              type="button"
              role="option"
              tabIndex={-1}
              id={'cheesewaf-search-option-' + ix}
              aria-selected={ix === active}
              className={ix === active ? 'topbar-search-result topbar-search-result-active' : 'topbar-search-result'}
              onMouseDown={(event) => event.preventDefault()}
              onMouseEnter={() => setIndex(ix)}
              onClick={() => choose(item)}
            >
              <span>{item.type}</span>
              <strong>{item.title}</strong>
              <em>{item.subtitle}</em>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

type SearchResult = {
  key: string;
  type: string;
  title: string;
  subtitle: string;
  to: string;
};

export function buildSearchResults(query: string, logs: LogEntry[], audits: AuditEntry[], users: User[], t: Translator, navigation: readonly NavItem[] = allNavItems): SearchResult[] {
  const needle = query.trim().toLowerCase();
  if (!needle) {
    return [];
  }
  const results: SearchResult[] = [];
  for (const item of navigation) {
    const label = t(item.labelKey);
    if (matchesSearch(needle, label, item.key)) {
      results.push({ key: `nav:${item.key}`, type: t('shell.searchSection'), title: label, subtitle: item.key, to: item.key });
    }
  }
  for (const log of logs) {
    const ref = log.trace_id || log.id;
    if (ref && matchesSearch(needle, ref, log.client_ip, log.uri, log.category, log.action)) {
      results.push({
        key: `log:${log.id || ref}`,
        type: t('shell.searchEvent'),
        title: ref,
        subtitle: `${log.client_ip || '-'} · ${displayAction(log.action, t)} · ${log.uri || '/'}`,
        to: `/logs/${encodeURIComponent(ref)}`,
      });
    }
  }
  for (const user of users) {
    if (matchesSearch(needle, user.username, user.role)) {
      results.push({
        key: `user:${user.id || user.username}`,
        type: t('shell.searchUser'),
        title: user.username,
        subtitle: user.role,
        to: '/users',
      });
    }
  }
  for (const audit of audits.slice(-40).reverse()) {
    if (matchesSearch(needle, audit.user, audit.path, audit.method, String(audit.status))) {
      results.push({
        key: `audit:${audit.timestamp}:${audit.user}:${audit.method}:${audit.path}:${audit.status}:${audit.remote_ip}:${audit.latency_ms}`,
        type: t('shell.searchAudit'),
        title: audit.user || audit.path,
        subtitle: `${audit.method} ${audit.path} · ${audit.status}`,
        to: '/users',
      });
    }
  }
  const occurrences = new globalThis.Map<string, number>();
  return results.slice(0, 8).map((result) => {
    const occurrence = occurrences.get(result.key) ?? 0;
    occurrences.set(result.key, occurrence + 1);
    return occurrence === 0 ? result : { ...result, key: `${result.key}:duplicate:${occurrence}` };
  });
}

function matchesSearch(needle: string, ...values: Array<string | undefined>) {
  return values.some((value) => String(value ?? '').toLowerCase().includes(needle));
}
