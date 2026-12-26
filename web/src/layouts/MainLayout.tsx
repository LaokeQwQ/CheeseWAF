import type { Translator } from '@/i18n';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, Outlet, useLocation, useNavigate } from 'react-router';
import { useTranslation } from 'react-i18next';
import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
  toast,
} from '@/components/ui';
import '../styles/console-layout-hardening.css';
import './console.css';
import {
  Bell, ChevronDown, ChevronLeft, ChevronRight, Clock3, Fingerprint, Languages, LoaderCircle, LogOut,
  Menu as MenuIcon, Pin, PinOff, RotateCw, SunMoon, UserCog, X,
} from 'lucide-react';
import { ConsoleNavigation, navigationForAccount } from './ConsoleNavigation';
import { ConsoleSearch } from './ConsoleSearch';
import i18n, { ensureLanguage } from '../i18n';
import { clearNotifications, fetchAuditEntries, fetchLogs, fetchNotifications, fetchUsers, fetchVersion, isSessionInvalidAuthFailure, logout, markAllNotificationsRead as markAllNotificationsReadAPI, sanitizeInternalReturnPath, updateNotification } from '../api/client';
import AIAssistantEntry from '../components/AIAssistant/AIAssistantEntry';
import BrandLogo from '../components/BrandLogo';
import PasskeyManager from '../components/PasskeyManager';
import { useAppStore, type Language } from '../stores';
import { themeOptions, type ThemeName } from '../themes/tokens';
import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { usePollingVisibility } from '../hooks/usePollingVisibility';
import { HEALTH_RETRIES, useConsoleHealth } from './useConsoleHealth';
import type { AuditEntry, LogEntry, Notification, NotificationFilter, User } from '../types/api';
import { currentAccount, hasScope, type AccountProfile } from '../authProfile';
import { subscribeRealtimeEvents } from '../api/realtime';

export { navigationForAccount } from './ConsoleNavigation';
export { buildSearchResults } from './ConsoleSearch';

const drawerQuery = '(max-width: 1024px)';

export function shellCapabilities(account: AccountProfile) {
  return {
    version: hasScope(account, 'read:system'),
    recentLogs: hasScope(account, 'read:logs'),
    audit: hasScope(account, 'read:audit'),
    users: hasScope(account, 'read:users'),
    notifications: hasScope(account, 'read:monitor'),
    realtime: hasScope(account, 'read:realtime'),
  };
}

export function realtimeQueryKeys(messageType: string): ReadonlyArray<readonly unknown[]> {
  switch (messageType) {
    case 'stats':
      return [['monitor-summary'], ['attack-screen-monitor']];
    case 'alert':
      return [['notifications']];
    case 'approval':
      return [['assistant-approvals']];
    case 'ai_stream':
      return [['ai-events'], ['assistant-approvals']];
    case 'log':
      return [
        ['recent-security-logs'],
        ['dashboard-period-logs'],
        ['dashboard-live-logs'],
        ['logs'],
        ['attack-map-logs'],
        ['attack-screen-logs'],
      ];
    default:
      return [];
  }
}

export function invalidateRealtimeQuery(client: QueryClient, queryKey: readonly unknown[]) {
	// Realtime frames mark dashboard windows stale without starting a fetch storm.
	if (queryKey[0] === 'dashboard-period-logs' || queryKey[0] === 'dashboard-live-logs' || queryKey[0] === 'monitor-summary') {
		return client.invalidateQueries({ queryKey, type: 'inactive', refetchType: 'none' });
	}
	return client.invalidateQueries({ queryKey });
}

export function createRealtimeInvalidationScheduler(
  invalidate: (queryKey: readonly unknown[]) => void,
  schedule: (callback: () => void, delay: number) => number = (callback, delay) => window.setTimeout(callback, delay),
  cancel: (handle: number) => void = (handle) => window.clearTimeout(handle),
) {
  const pending = new globalThis.Map<string, readonly unknown[]>();
  let timer: number | null = null;
  const flush = () => {
    timer = null;
    const keys = Array.from(pending.values());
    pending.clear();
    for (const queryKey of keys) {
      invalidate(queryKey);
    }
  };
  return {
    enqueue(queryKeys: ReadonlyArray<readonly unknown[]>) {
      for (const queryKey of queryKeys) {
        pending.set(JSON.stringify(queryKey), queryKey);
      }
      if (timer == null && pending.size > 0) {
        timer = schedule(flush, 1_000);
      }
    },
    close() {
      if (timer != null) {
        cancel(timer);
        timer = null;
      }
      pending.clear();
    },
  };
}

export default function MainLayout() {
  const { t } = useTranslation();
  const location = useLocation();
  const navigate = useNavigate();
  const theme = useAppStore((state) => state.theme);
  const language = useAppStore((state) => state.language);
  const sidebarCollapsed = useAppStore((state) => state.sidebarCollapsed);
  const setTheme = useAppStore((state) => state.setTheme);
  const setLanguage = useAppStore((state) => state.setLanguage);
  const setSidebarCollapsed = useAppStore((state) => state.setSidebarCollapsed);
  const queryClient = useQueryClient();
  const account = useMemo(() => currentAccount(), []);
  const shellAccess = useMemo(() => shellCapabilities(account), [account]);
  const [realtimeConnected, setRealtimeConnected] = useState(false);
  const recentLogsRefetchInterval = usePollingVisibility(realtimeConnected ? 2 * 60_000 : 30_000);
  const auditEntriesRefetchInterval = usePollingVisibility(60_000);
  const { data: version } = useQuery({ queryKey: ['version'], queryFn: fetchVersion, staleTime: 5 * 60_000, retry: false, enabled: shellAccess.version });
  const { data: recentLogs } = useQuery({ queryKey: ['recent-security-logs', 12], queryFn: () => fetchLogs({ limit: 12 }), refetchInterval: recentLogsRefetchInterval, staleTime: 20_000, retry: false, enabled: shellAccess.recentLogs });
  const { data: auditEntries } = useQuery({ queryKey: ['shell-audit'], queryFn: fetchAuditEntries, staleTime: 30_000, refetchInterval: auditEntriesRefetchInterval, retry: false, enabled: shellAccess.audit });
  const { data: users } = useQuery({ queryKey: ['shell-users'], queryFn: fetchUsers, staleTime: 60_000, retry: false, enabled: shellAccess.users });
  const connection = useConsoleHealth();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [notificationFilter, setNotificationFilter] = useState<NotificationFilter>('all');
  const [notificationPage, setNotificationPage] = useState(1);
  const [clearConfirmOpen, setClearConfirmOpen] = useState(false);
  const [passkeyManagerOpen, setPasskeyManagerOpen] = useState(false);
  const notificationShellRef = useRef<HTMLDivElement | null>(null);
  const notificationTriggerRef = useRef<HTMLSpanElement | null>(null);
  const workspaceRef = useRef<HTMLElement | null>(null);
  const mobileNavRef = useRef<HTMLElement | null>(null);
  const mobileNavTriggerRef = useRef<HTMLButtonElement | null>(null);
  const [mobile, setMobile] = useState(() => window.matchMedia(drawerQuery).matches);
  useEffect(() => {
    const media = window.matchMedia(drawerQuery);
    const update = () => {
      setMobile(media.matches);
      if (!media.matches) setMobileNavOpen(false);
    };
    media.addEventListener('change', update);
    return () => media.removeEventListener('change', update);
  }, []);
  const allowedNavGroups = useMemo(() => navigationForAccount(account), [account]);
  const allowedNavItems = useMemo(() => allowedNavGroups.flatMap((group) => group.items), [allowedNavGroups]);

  useEffect(() => {
    if (!shellAccess.realtime) {
      setRealtimeConnected(false);
      return undefined;
    }
    const scheduler = createRealtimeInvalidationScheduler((queryKey) => {
      void queryClient.invalidateQueries({ queryKey });
    });
    const subscription = subscribeRealtimeEvents({
      onConnectionChange: setRealtimeConnected,
      onEvent: (message) => {
        scheduler.enqueue(realtimeQueryKeys(message.type));
      },
    });
    return () => {
      subscription.close();
      scheduler.close();
    };
  }, [queryClient, shellAccess.realtime]);

  useLayoutEffect(() => {
    // Reset only on a new page, not when the user changes an in-page filter.
    if (workspaceRef.current) workspaceRef.current.scrollTop = 0;
  }, [location.pathname]);

  useEffect(() => {
    setNotificationsOpen(false);
    setMobileNavOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!notificationsOpen) {
      return undefined;
    }
    const panel = notificationShellRef.current?.querySelector<HTMLElement>('#cheesewaf-notification-panel');
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focusable = panel?.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    );
    focusable?.[0]?.focus();
    const closeFromOutside = (event: PointerEvent) => {
      const target = event.target;
      if (target instanceof Node && notificationShellRef.current?.contains(target)) {
        return;
      }
      setNotificationsOpen(false);
    };
    const closeFromEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setNotificationsOpen(false);
      }
    };
    const trapFocus = (event: KeyboardEvent) => {
      if (event.key !== 'Tab' || !panel || !focusable || focusable.length === 0) {
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('pointerdown', closeFromOutside, { capture: true });
    window.addEventListener('keydown', closeFromEscape);
    window.addEventListener('keydown', trapFocus);
    return () => {
      window.removeEventListener('pointerdown', closeFromOutside, { capture: true });
      window.removeEventListener('keydown', closeFromEscape);
      window.removeEventListener('keydown', trapFocus);
      if (previousFocus && document.contains(previousFocus)) {
        previousFocus.focus();
      } else {
        notificationTriggerRef.current?.querySelector<HTMLElement>('button')?.focus();
      }
    };
  }, [notificationsOpen]);

  useEffect(() => {
    if (!mobileNavOpen) {
      return undefined;
    }
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const nav = mobileNavRef.current;
    const focusTargets = () => Array.from(nav?.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ) ?? []).filter((element) => !element.closest('[hidden]'));
    focusTargets()[0]?.focus();
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileNavOpen(false);
      }
    };
    const trapFocus = (event: KeyboardEvent) => {
      if (event.key !== 'Tab') return;
      const focusable = focusTargets();
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!nav?.contains(document.activeElement)) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      } else if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', closeOnEscape);
    window.addEventListener('keydown', trapFocus);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', closeOnEscape);
      window.removeEventListener('keydown', trapFocus);
      if (previousFocus && document.contains(previousFocus)) previousFocus.focus();
      else mobileNavTriggerRef.current?.focus();
    };
  }, [mobileNavOpen]);

  const currentKey = allowedNavItems.find((item) => (
    item.key === '/'
      ? location.pathname === '/'
      : location.pathname === item.key || location.pathname.startsWith(`${item.key}/`)
  ))?.key ?? '/';
  const currentNavItem = allowedNavItems.find((item) => item.key === currentKey);
  const currentNavGroup = allowedNavGroups.find((group) => group.items.some((item) => item.key === currentKey));
  const connectionLabel = connection.state === 'online' ? t('shell.connectionOnline')
    : connection.state === 'offline' ? t('shell.connectionOffline')
    : connection.attempt ? t('shell.connectionRetrying', { count: connection.attempt, total: HEALTH_RETRIES })
    : t('shell.connectionReconnecting');
  const connectionTitle = connection.state === 'online' ? t('shell.connectionReady')
    : connection.state === 'offline' ? t('shell.connectionFailed') : connectionLabel;
  const showGlobalAssistant = !location.pathname.startsWith('/ai') && allowedNavItems.some((item) => item.key === '/ai');
  const recentLogItems = useMemo(() => safeArray<LogEntry>(recentLogs?.items), [recentLogs?.items]);
  const auditItems = useMemo(() => safeArray<AuditEntry>(auditEntries), [auditEntries]);
  const userItems = useMemo(() => safeArray<User>(users), [users]);
  const notificationLimit = 8;
  const notificationsRefreshInterval = usePollingVisibility(realtimeConnected ? 60_000 : 15_000);
  const notificationQuery = useQuery({
    queryKey: ['notifications', notificationFilter, notificationPage],
    queryFn: () => fetchNotifications({ page: notificationPage, limit: notificationLimit, filter: notificationFilter }),
    refetchInterval: notificationsRefreshInterval,
    staleTime: 10_000,
    retry: false,
    placeholderData: (previous) => previous,
    enabled: shellAccess.notifications,
  });
  const notificationItems = safeArray<Notification>(notificationQuery.data?.items);
  const unreadNotifications = notificationQuery.data?.unread ?? 0;
  const refreshNotifications = () => queryClient.invalidateQueries({ queryKey: ['notifications'] });
  const notificationMutation = useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: { read?: boolean; pinned?: boolean } }) => updateNotification(id, patch),
    onSuccess: () => {
      setNotificationPage(1);
      void refreshNotifications();
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : t('shell.notificationUpdateFailed')),
  });
  const markAllReadMutation = useMutation({
    mutationFn: markAllNotificationsReadAPI,
    onSuccess: () => {
      setNotificationPage(1);
      void refreshNotifications();
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : t('shell.notificationUpdateFailed')),
  });
  const clearNotificationsMutation = useMutation({
    mutationFn: clearNotifications,
    onSuccess: () => {
      setNotificationPage(1);
      void refreshNotifications();
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : t('shell.notificationUpdateFailed')),
  });

  function markNotificationRead(id: string) {
    notificationMutation.mutate({ id, patch: { read: true } });
  }

  function toggleNotificationRead(item: Notification) {
    notificationMutation.mutate({ id: item.id, patch: { read: !item.read } });
  }

  function markAllNotificationsRead() {
    markAllReadMutation.mutate();
  }

  function clearAllNotifications() {
    setClearConfirmOpen(true);
  }

  async function confirmClearNotifications() {
    try {
      await clearNotificationsMutation.mutateAsync();
      setClearConfirmOpen(false);
    } catch {
      // Error already toasted via mutation onError.
    }
  }

  function toggleNotificationPin(item: Notification) {
    notificationMutation.mutate({ id: item.id, patch: { pinned: !item.pinned } });
  }

  async function handleLogout() {
    try {
      await logout();
      queryClient.clear();
      navigate('/login', { replace: true });
    } catch (err) {
      if (isSessionInvalidAuthFailure(err)) {
        queryClient.clear();
        navigate('/login', { replace: true });
      } else {
        toast.error(err instanceof Error ? err.message : t('common.requestFailed'));
      }
    }
  }

  const compact = sidebarCollapsed && !mobile;
  const sidebarToggleLabel = mobile
    ? mobileNavOpen ? t('shell.closeSidebar') : t('shell.openSidebar')
    : compact ? t('shell.expandSidebar') : t('shell.collapseSidebar');
  const identity = account.username || account.subject || t('shell.admin');
  return (
    <div className="console-shell" data-compact={compact} data-drawer={mobileNavOpen}>
      <a className="skip-link" href="#main-content" inert={mobileNavOpen}>{t('common.skipToContent')}</a>
      <header className="console-bar" inert={mobileNavOpen}>
        <div className="console-brand">
          <button
            ref={mobileNavTriggerRef}
            type="button"
            className="console-tool"
            aria-expanded={mobile ? mobileNavOpen : !compact}
            aria-controls="cheesewaf-mobile-nav"
            aria-label={sidebarToggleLabel}
            title={sidebarToggleLabel}
            onClick={() => mobile ? setMobileNavOpen(!mobileNavOpen) : setSidebarCollapsed(!sidebarCollapsed)}
          >
            <MenuIcon size={20} />
          </button>
          <Link to="/" aria-label={t('common.home')}><BrandLogo alt="" /><span>Cheese<strong>WAF</strong></span></Link>
        </div>
        <div className="console-context">
          <span>{t(currentNavGroup?.labelKey ?? 'navGroup.posture')}</span>
          <ChevronRight size={14} aria-hidden="true" />
          <strong>{t(currentNavItem?.labelKey ?? 'nav.dashboard')}</strong>
        </div>
        <ConsoleSearch logs={recentLogItems} audits={auditItems} users={userItems} navigation={allowedNavItems} />
        <div className="console-actions">
          {showGlobalAssistant && <AIAssistantEntry />}
          <Select value={theme} onValueChange={(value) => setTheme(value as ThemeName)}>
            <SelectTrigger data-preference="theme" className="console-tool" hideIndicator aria-label={t('system.theme')} title={t('system.theme')}>
              <SunMoon size={19} />
            </SelectTrigger>
            <SelectContent>
              {themeOptions.map((option) => (
                <SelectItem key={option.value} value={option.value}>{t(option.labelKey)}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select
            value={language}
            onValueChange={(value) => setLanguage(value as Language)}
            onOpenChange={(open) => {
              if (open) void ensureLanguage(language === 'zh-CN' ? 'en-US' : 'zh-CN');
            }}
          >
            <SelectTrigger className="console-tool" hideIndicator aria-label={t('system.language')} title={t('system.language')}>
              <Languages size={18} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="zh-CN">中文</SelectItem>
              <SelectItem value="en-US">English</SelectItem>
            </SelectContent>
          </Select>
          {shellAccess.notifications && (
            <div className="notification-shell" ref={notificationShellRef}>
              <span className="notification-trigger" ref={notificationTriggerRef}>
                <Button
                  className={notificationsOpen ? 'console-tool notification-button notification-button-active' : 'console-tool notification-button'}
                  size="icon"
                  variant="ghost"
                  aria-label={t('shell.notifications')}
                  aria-expanded={notificationsOpen}
                  aria-haspopup="dialog"
                  aria-controls="cheesewaf-notification-panel"
                  onClick={() => {
                    setNotificationsOpen((open) => !open);
                  }}
                >
                  <Bell size={18} />
                </Button>
                {unreadNotifications > 0 && <span className="notification-dot">{unreadNotifications > 9 ? '9+' : unreadNotifications}</span>}
              </span>
              {notificationsOpen && (
                <NotificationPanel
                  items={notificationItems}
                  total={notificationQuery.data?.total ?? 0}
                  filteredTotal={notificationQuery.data?.filtered_total ?? 0}
                  unread={unreadNotifications}
                  page={notificationPage}
                  pageSize={notificationLimit}
                  filter={notificationFilter}
                  loading={notificationQuery.isLoading}
                  error={notificationQuery.isError}
                  busy={notificationMutation.isPending}
                  markAllBusy={markAllReadMutation.isPending}
                  clearBusy={clearNotificationsMutation.isPending}
                  onRetry={() => void notificationQuery.refetch()}
                  onPageChange={setNotificationPage}
                  onFilterChange={(filter) => {
                    setNotificationFilter(filter);
                    setNotificationPage(1);
                  }}
                  onMarkAllRead={markAllNotificationsRead}
                  onClearAll={clearAllNotifications}
                  onClose={() => setNotificationsOpen(false)}
                  onToggleRead={toggleNotificationRead}
                  onTogglePin={toggleNotificationPin}
                  onOpen={(item) => {
                    if (!item.read) {
                      markNotificationRead(item.id);
                    }
                    navigate(sanitizeInternalReturnPath(item.target || '/'));
                    setNotificationsOpen(false);
                  }}
                />
              )}
            </div>
          )}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button className="console-account" type="button" aria-label={identity}>
                <span aria-hidden="true">{Array.from(identity)[0]?.toLocaleUpperCase()}</span>
                <strong>{identity}</strong>
                <ChevronDown size={14} aria-hidden="true" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuLabel>{identity}</DropdownMenuLabel>
              <DropdownMenuSeparator />
              {shellAccess.users && (
                <DropdownMenuItem onClick={() => navigate('/users')}>
                  <UserCog size={14} />{t('nav.users')}
                </DropdownMenuItem>
              )}
              <DropdownMenuItem onClick={() => setPasskeyManagerOpen(true)}>
                <Fingerprint size={14} />{t('passkeys.menu')}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => void handleLogout()}>
                <LogOut size={14} />{t('common.logout')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </header>

      <aside
        ref={mobileNavRef}
        id="cheesewaf-mobile-nav"
        className="console-rail"
        role={mobileNavOpen ? 'dialog' : undefined}
        aria-modal={mobileNavOpen || undefined}
        aria-label={t('common.primaryNav')}
        inert={mobile && !mobileNavOpen}
      >
        {mobile && (
          <div className="console-drawer-title">
            <span>CheeseWAF</span>
            <button type="button" className="console-tool" aria-label={t('shell.closeSidebar')} onClick={() => setMobileNavOpen(false)}>
              <X size={20} />
            </button>
          </div>
        )}
        <ConsoleNavigation
          groups={allowedNavGroups}
          current={currentKey}
          compact={compact}
          onSelect={() => setMobileNavOpen(false)}
        />
        <footer className="console-foot">
          <button
            className="console-connection"
            data-state={connection.state}
            type="button"
            aria-label={connectionLabel}
            title={connectionTitle}
            aria-busy={connection.state === 'reconnecting'}
            aria-disabled={connection.state === 'reconnecting'}
            onClick={connection.reconnect}
          >
            {connection.state === 'reconnecting' ? <LoaderCircle size={15} className="console-spin" /> : <i aria-hidden="true" />}
            {!compact && <span>{connectionLabel}</span>}
            {connection.state === 'offline' && !compact && <RotateCw size={14} />}
          </button>
          {shellAccess.version && !compact && (
            <Tooltip>
              <TooltipTrigger asChild>
                <Link className="console-version" to="/updates">{versionLabel(version, t)}</Link>
              </TooltipTrigger>
              <TooltipContent>{versionTooltip(version, t)}</TooltipContent>
            </Tooltip>
          )}
        </footer>
      </aside>
      {mobileNavOpen && (
        <button className="console-backdrop" type="button" aria-label={t('common.close')} tabIndex={-1} onClick={() => setMobileNavOpen(false)} />
      )}
      <main ref={workspaceRef} id="main-content" className="console-body themed-scroll" tabIndex={-1} inert={mobileNavOpen}>
        <Outlet />
      </main>

      <Dialog open={clearConfirmOpen} onOpenChange={setClearConfirmOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('shell.clearNotificationsConfirmTitle')}</DialogTitle>
            <DialogDescription>{t('shell.clearNotificationsConfirmContent')}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setClearConfirmOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="destructive"
              loading={clearNotificationsMutation.isPending}
              onClick={() => void confirmClearNotifications()}
            >
              {t('common.confirm')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <PasskeyManager open={passkeyManagerOpen} onOpenChange={setPasskeyManagerOpen} />
    </div>
  );
}

export function NotificationPanel({
  items,
  total,
  filteredTotal,
  unread,
  page,
  pageSize,
  filter,
  loading,
  error,
  busy,
  markAllBusy = false,
  clearBusy = false,
  onRetry,
  onPageChange,
  onFilterChange,
  onOpen,
  onMarkAllRead,
  onClearAll,
  onClose,
  onToggleRead,
  onTogglePin,
}: {
  items: Notification[];
  total: number;
  filteredTotal: number;
  unread: number;
  page: number;
  pageSize: number;
  filter: NotificationFilter;
  loading: boolean;
  error: boolean;
  busy: boolean;
  markAllBusy?: boolean;
  clearBusy?: boolean;
  onRetry: () => void;
  onPageChange: (page: number) => void;
  onFilterChange: (filter: NotificationFilter) => void;
  onOpen: (item: Notification) => void;
  onMarkAllRead: () => void;
  onClearAll: () => void;
  onClose?: () => void;
  onToggleRead: (item: Notification) => void;
  onTogglePin: (item: Notification) => void;
}) {
  const { t } = useTranslation();
  const filterOptions: Array<{ key: NotificationFilter; label: string }> = [
    { key: 'all', label: t('shell.notificationFilterAll') },
    { key: 'unread', label: t('shell.notificationFilterUnread') },
    { key: 'read', label: t('shell.notificationFilterRead') },
    { key: 'pinned', label: t('shell.notificationFilterPinned') },
  ];
  const keyedItems = withStableNotificationKeys(items);
  const anyBusy = busy || markAllBusy || clearBusy;
  const pageCount = Math.max(1, Math.ceil(filteredTotal / pageSize));
  return (
    <section
      id="cheesewaf-notification-panel"
      className="notification-panel"
      role="dialog"
      aria-modal="true"
      aria-label={t('shell.notifications')}
    >
      <header>
        <strong>{t('shell.notifications')}</strong>
        <Button type="button" variant="ghost" size="icon" className="notification-close" aria-label={t('common.close')} onClick={onClose}>
          <X size={16} />
        </Button>
        <Badge variant={unread > 0 ? 'warning' : 'success'}>
          {total ? t('shell.notificationPanelSummary', { unread, total }) : t('common.healthy')}
        </Badge>
      </header>
      {total > 0 && (
        <div className="notification-filter-tabs" role="tablist" aria-label={t('shell.notifications')}>
          {filterOptions.map((option) => (
            <button
              key={option.key}
              type="button"
              role="tab"
              id={`notification-tab-${option.key}`}
              aria-controls="notification-tabpanel"
              className={filter === option.key ? 'notification-filter-active' : ''}
              aria-selected={filter === option.key}
              tabIndex={filter === option.key ? 0 : -1}
              onKeyDown={(event) => {
                if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
                event.preventDefault();
                const currentIndex = filterOptions.findIndex((item) => item.key === option.key);
                const nextIndex = event.key === 'Home'
                  ? 0
                  : event.key === 'End'
                    ? filterOptions.length - 1
                    : (currentIndex + (event.key === 'ArrowLeft' ? -1 : 1) + filterOptions.length) % filterOptions.length;
                const next = filterOptions[nextIndex];
                onFilterChange(next.key);
                requestAnimationFrame(() => document.getElementById(`notification-tab-${next.key}`)?.focus());
              }}
              onClick={() => onFilterChange(option.key)}
            >
              {option.label}
            </button>
          ))}
        </div>
      )}
      {total > 0 && (
        <div className="notification-actions">
          <Button size="sm" loading={markAllBusy} disabled={unread === 0 || anyBusy} onClick={onMarkAllRead}>
            {t('shell.markAllRead')}
          </Button>
          <Button size="sm" variant="outline" loading={clearBusy} disabled={total === 0 || anyBusy} onClick={onClearAll}>
            {t('shell.clearAllNotifications')}
          </Button>
        </div>
      )}
      <div id="notification-tabpanel" className="notification-list" role={total > 0 ? 'tabpanel' : undefined} aria-labelledby={total > 0 ? `notification-tab-${filter}` : undefined} tabIndex={total > 0 ? 0 : undefined}>
        {error ? (
          <div className="notification-empty">
            <span>{t('shell.notificationLoadFailed')}</span>
            <Button size="sm" onClick={onRetry}>{t('common.retry')}</Button>
          </div>
        ) : loading && items.length === 0 ? (
          <div className="notification-empty">{t('common.loading')}</div>
        ) : items.length === 0 ? (
          <div className="notification-empty">{total ? t('shell.noFilteredNotifications') : t('shell.noNotifications')}</div>
        ) : keyedItems.map(({ item, notificationKey }) => (
          <article
            key={notificationKey}
            className={`notification-item notification-item-${item.type}${item.read ? ' notification-item-read' : ''}${item.pinned ? ' notification-item-pinned' : ''}`}
          >
            <button type="button" className="notification-open" onClick={() => onOpen(item)}>
              <span className="notification-item-title">
                {!item.read && <i aria-hidden="true" />}
                {item.title}
                {item.pinned && <Badge variant="default" className="ml-1">{t('shell.pinnedNotification')}</Badge>}
              </span>
              <strong>{item.message}</strong>
              <em><Clock3 size={12} /> {formatRelativeTime(item.created_at, i18n.resolvedLanguage || undefined)}</em>
            </button>
            <div className="notification-item-actions">
              <button
                type="button"
                className="notification-read-toggle"
                aria-label={item.read ? t('shell.markUnread') : t('shell.markRead')}
                title={item.read ? t('shell.markUnread') : t('shell.markRead')}
                disabled={busy}
                onClick={() => onToggleRead(item)}
              >
                {item.read ? t('shell.readState') : t('shell.unreadState')}
              </button>
              <button
                type="button"
                className="notification-pin"
                aria-label={item.pinned ? t('shell.unpinNotification') : t('shell.pinNotification')}
                title={item.pinned ? t('shell.unpinNotification') : t('shell.pinNotification')}
                disabled={busy}
                onClick={() => onTogglePin(item)}
              >
                {item.pinned ? <PinOff size={13} /> : <Pin size={13} />}
              </button>
            </div>
          </article>
        ))}
      </div>
      {filteredTotal > pageSize && (
        <div className="flex items-center justify-end gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={page <= 1}
            aria-label={t('common.back')}
            onClick={() => onPageChange(page - 1)}
          >
            <ChevronLeft size={14} />
          </Button>
          <span className="text-xs text-muted-foreground">
            {page} / {pageCount}
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={page >= pageCount}
            aria-label={t('common.next')}
            onClick={() => onPageChange(page + 1)}
          >
            <ChevronRight size={14} />
          </Button>
        </div>
      )}
    </section>
  );
}

type KeyedNotification = { item: Notification; notificationKey: string };

export function withStableNotificationKeys(items: readonly Notification[]): KeyedNotification[] {
  const occurrences = new globalThis.Map<string, number>();
  return items.map((item) => {
    const base = String(item.id || `${item.created_at}:${item.title}:${item.message}`).trim() || 'notification';
    const occurrence = (occurrences.get(base) ?? 0) + 1;
    occurrences.set(base, occurrence);
    return { item, notificationKey: occurrence === 1 ? base : `${base}#${occurrence}` };
  });
}

function safeArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? value as T[] : [];
}

function formatRelativeTime(value: string, locale?: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value || '-';
  }
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) {
    return `${Math.max(1, seconds)}s`;
  }
  if (seconds < 3600) {
    return `${Math.round(seconds / 60)}m`;
  }
  if (seconds < 86400) {
    return `${Math.round(seconds / 3600)}h`;
  }
  return date.toLocaleString(locale);
}

function channelLabel(channel: string | undefined, t: Translator) {
  switch (channel) {
    case 'stable':
      return t('updates.channelStable');
    case 'canary':
      return t('updates.channelCanary');
    case 'dev':
    case 'dev-local':
      return t('updates.channelDev');
    default:
      return channel || t('common.unknown');
  }
}

function versionTooltip(version: { version: string; channel: string; commit: string; build_time: string; platform: string } | undefined, t: Translator) {
  if (!version?.version) {
    return fallbackText(t, 'shell.versionUnavailable', 'Version unavailable');
  }
  return [
    version.version,
    channelLabel(version.channel, t),
    version.commit,
    version.platform,
    version.build_time,
  ].filter(Boolean).join(' · ');
}

function versionLabel(version: { version: string; channel: string } | undefined, t: Translator) {
  if (!version?.version) {
    return fallbackText(t, 'shell.versionUnavailable', 'Version unavailable');
  }
  return `${version.version} · ${channelLabel(version.channel, t)}`;
}

function fallbackText(t: Translator, key: string, fallback: string) {
  const value = t(key);
  return value === key ? fallback : value;
}
