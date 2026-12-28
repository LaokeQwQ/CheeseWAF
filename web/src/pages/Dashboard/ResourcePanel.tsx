import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ArrowUpRight, Recycle, Server } from 'lucide-react';
import { Button, toast } from '@/components/ui';
import { HostMeters } from '../../components/HostMeters';
import QueryErrorState from '../../components/QueryErrorState';
import { reclaimSystemResources } from '../../api/client';
import type { MonitorSnapshot } from '../../types/api';
import { formatBytes } from '../../utils/uiFormat';
import { number } from './overviewModel';
import type { Overview } from './useOverview';

function ProcessFooter({ snapshot, canReclaim }: { snapshot: MonitorSnapshot; canReclaim: boolean }) {
  const queryClient = useQueryClient();
  const { t } = useTranslation();
  const reclaim = useMutation({
    mutationFn: reclaimSystemResources,
    onSuccess: (result) => {
      const actions = Array.isArray(result.actions) ? result.actions : [];
      const message = t('dashboard.reclaimResult') + ': ' + actions.filter((item) => item.ok).length + '/' + actions.length;
      if (result.ok) toast.success(message);
      else toast.warning(message);
      void queryClient.invalidateQueries({ queryKey: ['monitor-summary'] });
    },
    onError: (error) => toast.error(error.message),
  });
  const host = snapshot.host;
  const linuxSwap = host?.swap_total > 0 && host.os?.toLowerCase() === 'linux';
  return (
    <footer className="overview-runtime" aria-label={t('dashboard.processRuntime')}>
      <dl>
        <div><dt>{t('dashboard.runtimeServiceProcesses')}</dt><dd>{snapshot.process_count == null ? '—' : number(snapshot.process_count)}</dd></div>
        <div><dt>{t('dashboard.runtimeServiceMemory')}</dt><dd>{formatBytes(snapshot.memory_alloc)}</dd></div>
      </dl>
      {canReclaim && (
        <div className="overview-maintenance">
          {(['memory', 'swap'] as const).map((kind) => {
            if (kind === 'swap' && !linuxSwap) return null;
            const pending = reclaim.isPending && reclaim.variables === kind;
            return (
              <Button key={kind} size="sm" variant="ghost" disabled={reclaim.isPending} loading={pending}
                onClick={() => reclaim.mutate(kind)}>
                {!pending && <Recycle size={14} />}{t(kind === 'memory' ? 'dashboard.reclaimMemory' : 'dashboard.reclaimSwap')}
              </Button>
            );
          })}
        </div>
      )}
    </footer>
  );
}

export function ResourcePanel({ data }: { data: Overview }) {
  const { t } = useTranslation();
  const { monitor, canReclaim } = data;
  const snapshot = monitor.data?.snapshot;
  return (
    <section className="overview-panel overview-system">
      <header className="overview-heading">
        <h2>{t('dashboard.resources')}</h2>
        {snapshot?.host?.os && <span className="overview-os"><Server size={13} />{snapshot.host.os}</span>}
        <Link className="overview-go" to="/monitor" aria-label={t('nav.monitor')} title={t('nav.monitor')}>
          <ArrowUpRight size={17} />
        </Link>
      </header>
      {monitor.isError ? (
        <QueryErrorState onRetry={() => void monitor.refetch()} retrying={monitor.isFetching} />
      ) : !snapshot ? (
        <div className="overview-blank">{monitor.isLoading ? t('common.loading') : t('common.noData')}</div>
      ) : (
        <>
          {snapshot.host && <HostMeters host={snapshot.host} />}
          <ProcessFooter snapshot={snapshot} canReclaim={canReclaim} />
        </>
      )}
    </section>
  );
}
