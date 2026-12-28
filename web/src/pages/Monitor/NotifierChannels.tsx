import { useMutation, useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Bell, Info, Mail, MessageSquare, Send, Webhook } from 'lucide-react';
import { Button, Spinner, toast } from '@/components/ui';
import { fetchNotifierProviders, testNotifierProvider } from '../../api/notifiers';
import { currentAccount, hasScope } from '../../authProfile';
import QueryErrorState from '../../components/QueryErrorState';

function channelIcon(type: string) {
  switch (type) {
    case 'email':
    case 'smtp':
      return Mail;
    case 'webhook':
      return Webhook;
    case 'slack':
    case 'dingtalk':
    case 'telegram':
    case 'wecom':
    case 'feishu':
      return MessageSquare;
    default:
      return Bell;
  }
}

export function NotifierChannels() {
  const { t } = useTranslation();
  const canTest = hasScope(currentAccount(), 'write:monitor');
  const channels = useQuery({
    queryKey: ['monitor-notifiers'],
    queryFn: fetchNotifierProviders,
    retry: false,
  });
  const test = useMutation({
    mutationFn: testNotifierProvider,
    onSuccess: (result) => {
      if (result.delivered) toast.success(t('monitor.notifierTestOk'));
      else toast.error(t('monitor.notifierTestFailed'));
    },
    onError: (error) => toast.error(error.message || t('monitor.notifierTestFailed')),
  });
  const providers = channels.data?.providers ?? [];

  return (
    <section className="monitoring-surface monitoring-channels" aria-labelledby="notifier-panel-title" aria-busy={channels.isLoading}>
      <header className="monitoring-heading">
        <h2 id="notifier-panel-title">{t('monitor.notifierTitle')}</h2>
        {channels.data && <span className="monitoring-count">{t('monitor.notifierCount', { count: channels.data.count })}</span>}
      </header>
      {channels.isError ? (
        <QueryErrorState message={channels.error.message} onRetry={() => void channels.refetch()} retrying={channels.isFetching} />
      ) : channels.isLoading ? (
        <div className="monitoring-empty"><Spinner /></div>
      ) : providers.length === 0 ? (
        <div className="monitoring-empty"><Bell size={20} />{t('monitor.notifierEmpty')}</div>
      ) : (
        <table className="monitoring-table" aria-labelledby="notifier-panel-title">
          <thead>
            <tr>
              <th scope="col">{t('monitor.notifierID')}</th>
              <th scope="col">{t('monitor.notifierType')}</th>
              <th scope="col">{t('common.status')}</th>
              <th scope="col">{t('common.actions')}</th>
            </tr>
          </thead>
          <tbody>
            {providers.map((provider) => {
              const Icon = channelIcon(provider.type);
              const ready = provider.enabled && provider.configured;
              const pending = test.isPending && test.variables === provider.id;
              const name = provider.name || provider.id;
              return (
                <tr key={provider.id}>
                  <th scope="row">
                    <div className="monitoring-channel">
                      <Icon size={16} />
                      <span>{name}{name !== provider.id && <small>{provider.id}</small>}</span>
                    </div>
                  </th>
                  <td><code>{provider.type}</code></td>
                  <td><span className="monitoring-state" data-ready={ready}>
                    {t(ready ? 'monitor.notifierEnabled' : 'monitor.notifierDisabled')}
                  </span></td>
                  <td>
                    <Button type="button" size="sm" variant="outline"
                      aria-label={t('monitor.notifierTest') + ' · ' + name}
                      disabled={!canTest || !ready || test.isPending}
                      loading={pending} onClick={() => test.mutate(provider.id)}>
                      {!pending && <Send size={14} />}{t('monitor.notifierTest')}
                    </Button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <footer>
        <Info size={14} />
        <span>{t('monitor.notifierConfigHint')}{!canTest && <> {t('monitor.testReadOnly')}</>}</span>
      </footer>
    </section>
  );
}
