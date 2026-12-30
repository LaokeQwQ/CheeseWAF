import { Gauge, Globe, Shield } from 'lucide-react';
import type { Translator } from '@/i18n';
import type { LogEntry, LogQuery } from '../../types/api';
import { readTimeWindow, timeParams } from '../../utils/timeWindow';
import { displayAction } from '../../utils/display';
import { isOriginCapacityRejection, normalizeThreatCategory, threatIcon, threatLabel } from '../../utils/threats';
import { isAccessLog, type LogViewMode } from './logsLogic';

export type LogFilters = Pick<LogQuery, 'category' | 'action' | 'site_id' | 'search' | 'start' | 'end'> & {
  kind: LogViewMode;
};

export const logCategories = [
  'sqli', 'xss', 'rce', 'lfi', 'ssrf', 'nosqli', 'ssti', 'xxe', 'bot', 'threat_intel',
  'api_security', 'acl', 'custom_rule', 'fingerprint', 'geoip', 'ip_access', 'log4shell',
  'origin_capacity', 'protocol_enforcement', 'ratelimit', 'request_too_large', 'response', 'semantic',
  'shellshock', 'tamper', 'waiting_room', 'webshell',
];

const securityActions = ['block', 'challenge', 'log', 'monitor'];
const accessActions = ['pass', 'cache_hit', 'redirect', 'error'];
export const logActions = {
  security: securityActions,
  access: accessActions,
  all: [...securityActions, ...accessActions],
};

export function logActionLabel(action: string, t: Translator) {
  if (action === 'cache_hit') return t('logs.cacheHit');
  if (action === 'redirect') return t('logs.redirect');
  if (action === 'error') return t('logs.error');
  if (!logActions.all.includes(action) && action !== 'allow') return action || '—';
  return displayAction(action, t);
}

export function logIdentity(entry: LogEntry, t: Translator) {
  if (isOriginCapacityRejection(entry)) return { Icon: Gauge, category: t('securityCategories.originCapacity') };
  if (entry.category) return { Icon: threatIcon(entry.category), category: threatLabel(entry.category, t) };
  return isAccessLog(entry)
    ? { Icon: Globe, category: t('logs.viewAccess') }
    : { Icon: Shield, category: t('logs.viewSecurity') };
}

// Only accept shareable filters. The server's pagination cursors and view size
// belong to the current result set, not the incoming URL.
export function readLogFilters(params: URLSearchParams): LogFilters {
  const range = readTimeWindow(params);
  const scope = params.get('kind');
  const kind = scope === 'access' || scope === 'all' ? scope : 'security';
  const action = params.get('action')?.trim().toLowerCase();
  const category = normalizeThreatCategory(params.get('category') ?? undefined);
  return {
    kind,
    category: kind !== 'access' && /^[a-z][a-z0-9_]{0,63}$/.test(category) ? category : undefined,
    action: action && logActions[kind].includes(action) ? action : undefined,
    search: params.get('search') || undefined,
    site_id: params.get('site_id')?.trim() || undefined,
    ...(range && timeParams(range)),
  };
}

export function logParams(filters: LogFilters) {
  const params = new URLSearchParams();
  if (filters.kind !== 'security') params.set('kind', filters.kind);
  for (const key of ['category', 'action', 'search', 'site_id', 'start', 'end'] as const) {
    const value = filters[key];
    if (value) params.set(key, value);
  }
  return params;
}

export function logRequestFilters(filters: LogFilters): LogFilters {
  return {
    ...filters,
    // The proxy emits "apisec" and log sinks compare the raw category exactly.
    category: filters.category === 'api_security' ? 'apisec' : filters.category,
    search: filters.search?.trim() || undefined,
  };
}
