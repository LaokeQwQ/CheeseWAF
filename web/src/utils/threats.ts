import { Activity, Bot, Code2, Database, DoorOpen, FileWarning, Fingerprint, Gauge, Globe, Network, Shield, ShieldAlert, ShieldCheck, Terminal, type LucideIcon } from 'lucide-react';
import type { Translator } from '@/i18n';
import type { LogEntry } from '../types/api';
import { displayCategory } from './display';

const threatCategoryIcons: Record<string, LucideIcon> = {
  acl: Network,
  api_security: Network,
  bot: Bot,
  challenge: Shield,
  custom_rule: Code2,
  detection_budget: Gauge,
  detection_incomplete: Gauge,
  exposure: FileWarning,
  fingerprint: Fingerprint,
  geoip: Globe,
  ip_access: Network,
  lfi: FileWarning,
  log4shell: Code2,
  nosqli: Database,
  protocol_enforcement: ShieldCheck,
  ratelimit: Gauge,
  rce: Terminal,
  request_too_large: FileWarning,
  response: Activity,
  semantic: Activity,
  sqli: Database,
  shellshock: Terminal,
  ssrf: Globe,
  ssti: Code2,
  threat_intel: ShieldAlert,
  tamper: ShieldAlert,
  webshell: Code2,
  xss: Code2,
  xxe: FileWarning,
  waiting_room: DoorOpen,
};
const nonThreatCategoryKeys = new Set([
  'access',
  'allow',
  'adapter_telemetry',
  'cache',
  'cache_hit',
  'detection_budget',
  'detection_incomplete',
  'health',
  'normal',
  'other',
  'pass',
  'proxy_error',
  'redirect',
  'ui_error',
  'unknown',
]);

export function normalizeThreatCategory(value?: string) {
  const category = String(value ?? '').trim().toLowerCase().replace(/[-\s]+/g, '_');
  return category === 'apisec' ? 'api_security' : category;
}

export function threatIcon(value?: string): LucideIcon {
  const key = normalizeThreatCategory(value);
  return Object.hasOwn(threatCategoryIcons, key) ? threatCategoryIcons[key] : ShieldAlert;
}

export function threatLabel(value: string, t: Translator) {
  const category = normalizeThreatCategory(value);
  const localized = Object.hasOwn(Object.prototype, category) ? t('securityCategories.unknown') : displayCategory(category, t);
  return category && localized === t('securityCategories.unknown') ? category.replaceAll('_', ' ') : localized;
}

// Match storage.LogEntry.IsOriginCapacityRejection: rules may use the same category.
export function isOriginCapacityRejection(entry: LogEntry) {
  return entry.action === 'error' && entry.category === 'origin_capacity';
}

export function isThreatCategory(value?: string) {
  const category = normalizeThreatCategory(value);
  return Boolean(category) && !nonThreatCategoryKeys.has(category);
}
