import { useTranslation } from 'react-i18next';
import { Activity, Cpu, HardDrive, MemoryStick, Recycle } from 'lucide-react';
import type { HostStats } from '../types/api';
import { formatBytes } from '../utils/uiFormat';
import './HostMeters.css';

export function HostMeters({ host }: { host: HostStats }) {
  const { t } = useTranslation();
  const cores = host.cpu_count;
  const load = Number.isFinite(host.load1) && host.load1 >= 0 ? host.load1 : null;
  function capacity(used: number, total: number) {
    return total > 0 ? formatBytes(used) + ' / ' + formatBytes(total) : t('common.unknown');
  }
  const meters = [
    { Icon: Cpu, name: t('dashboard.cpu'), value: host.cpu_percent, hint: cores ? t('dashboard.cpuHint', { cores }) : t('common.unknown') },
    { Icon: MemoryStick, name: t('dashboard.memory'), value: host.memory_percent, hint: capacity(host.memory_used, host.memory_total) },
    { Icon: HardDrive, name: t('dashboard.disk'), value: host.disk_percent, hint: capacity(host.disk_used, host.disk_total) },
  ];
  if (host.swap_total > 0) {
    const windows = host.os?.toLowerCase() === 'windows';
    meters.push({
      Icon: windows ? HardDrive : Recycle, name: t(windows ? 'dashboard.pageFile' : 'dashboard.swap'),
      value: host.swap_percent, hint: capacity(host.swap_used, host.swap_total),
    });
  }

  return (
    <div className="host-meters">
      {meters.map(({ name, Icon, value, hint }) => {
        const amount = Number.isFinite(value) ? Math.max(0, Math.min(value, 100)) : null;
        return (
          <div className="host-meter" key={name}>
            <span><Icon size={16} />{name}</span>
            <small>{hint}</small>
            <strong>{amount === null ? '—' : Number(amount.toFixed(1)) + '%'}</strong>
            <div aria-hidden="true" data-warn={amount !== null && amount >= 85}>
              {amount !== null && <i style={{ width: amount + '%' }} />}
            </div>
          </div>
        );
      })}
      <div className="host-meter">
        <span><Activity size={16} />{t('dashboard.systemLoad')}</span>
        <small>{cores ? t('dashboard.loadHint', { cores }) : t('dashboard.loadHintNoCores')}</small>
        <strong>{load === null ? '—' : load.toFixed(2)}</strong>
      </div>
    </div>
  );
}
