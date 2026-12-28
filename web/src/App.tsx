import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { PanelLeftClose, PanelLeftOpen, Code2, Terminal as TerminalIcon, Search, ChevronRight, Star } from 'lucide-react';
import { api, ApiError } from './lib/api';
import { useI18n } from './lib/i18n';
import { navigation, usePageHistory } from './lib/navigation';
import type {
  AuthStatus,
  HostDto,
  HostKeyMismatchDetails,
  SnippetRecord,
  SplitLayout,
  TerminalTab,
  WorkspaceMode,
} from './types';
const MemberIdentity=lazy(()=>import('./iam/MemberIdentity'));
const ControlOverview = lazy(() => import('./components/ControlOverview'));
const Workspaces = lazy(() => import('./workspaces/Workspaces'));
const Duty = lazy(() => import('./components/Operations').then((m) => ({ default: m.Duty })));
const Operations = lazy(() => import('./components/Operations').then((m) => ({ default: m.Operations })));
import { AuthGate } from './components/AuthGate';
import { Sidebar } from './components/Sidebar';
const HostLibrary = lazy(() => import('./components/HostLibrary').then((m) => ({ default: m.HostLibrary })));
const HostModal = lazy(() => import('./components/HostModal').then((m) => ({ default: m.HostModal })));
const HostKeyAlertModal = lazy(() =>
  import('./components/HostKeyAlertModal').then((m) => ({ default: m.HostKeyAlertModal })),
);
import type { IamLink } from './iam/Organizations';
import type { Source } from './components/projectModel';
const GitHubCenter = lazy(() => import('./github/GitHubCenter'));
const Projects = lazy(() => import('./components/Projects'));
const TerminalWorkspace = lazy(() =>
  import('./components/TerminalWorkspace').then((m) => ({ default: m.TerminalWorkspace })),
);
const SnippetsDrawer = lazy(() =>
  import('./components/SnippetsDrawer').then((m) => ({ default: m.SnippetsDrawer })),
);
const SftpWorkspace = lazy(() =>
  import('./components/SftpWorkspace').then((m) => ({ default: m.SftpWorkspace })),
);
const AgentDeployment = lazy(() => import('./components/AgentDeployment'));
const MonitorWorkspace = lazy(() =>
  import('./components/MonitorWorkspace').then((m) => ({ default: m.MonitorWorkspace })),
);
const AiWorkspace = lazy(() => import('./components/AiWorkspace').then((m) => ({ default: m.AiWorkspace })));
const AiAdminCenter = lazy(() =>
  import('./components/AiAdminCenter').then((m) => ({ default: m.AiAdminCenter })),
);
const AccessCenter = lazy(() => import('./components/AccessCenter'));
const ApprovalCenter = lazy(() => import('./components/ApprovalCenter'));
const OAuthConsent = lazy(() =>
  import('./components/OAuthConsent').then((m) => ({ default: m.OAuthConsent })),
);
import { QuickSwitch } from './components/QuickSwitch';
import type { FleetSession } from './components/useFleetData';
import { ThemeLangSwitcher } from './components/ThemeLangSwitcher';
import { ConfirmModal, useToast, type ToastTone } from './ui';

interface PendingMismatch {
  details: HostKeyMismatchDetails;
  retryTabId?: string;
  retryTestHost?: HostDto;
}

export function App() {
  const { t, locale } = useI18n();
  const zh = locale === 'zh';
  const [finder, setFinder] = useState<'switch' | 0 | 1 | null>(null);
  const [oauthConsentActive, setOAuthConsentActive] = useState(
    () => window.location.pathname === '/oauth/authorize',
  );
  const [readOnly, setReadOnly] = useState(
    () => new URLSearchParams(location.search).get('sso') === 'readonly',
  );
  useEffect(() => {
    const url = new URL(location.href);
    if (url.searchParams.get('sso') === 'readonly') {
      url.searchParams.delete('sso');
      history.replaceState(history.state, '', url.pathname + url.search + url.hash);
    }
  }, []);
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [inventoryReady, setInventoryReady] = useState(false);
  const [inventoryError, setInventoryError] = useState<string | null>(null);
  const [hosts, setHosts] = useState<HostDto[]>([]);
  const [snippets, setSnippets] = useState<SnippetRecord[]>([]);

  const [publishSource, setPublishSource] = useState<Source>();
  const [quickPublish, setQuickPublish] = useState(false);
  const [iamScope, scopeIAM] = useState<IamLink>();
  const [identityTab, showIdentityTab] = useState<'users'|'organizations'>();
  const [mode, setMode] = useState<WorkspaceMode>('monitor');
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);
  const [isDesktop, setIsDesktop] = useState(() => window.innerWidth >= 900);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    () =>
      localStorage.getItem('opslink.sidebar.collapsed') === '1' ||
      localStorage.getItem('opslink.sidebar') === 'hidden',
  );
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  const toggleSidebar = useCallback(() => {
    if (window.innerWidth >= 900) {
      setSidebarCollapsed((prev) => {
        const next = !prev;
        localStorage.setItem('opslink.sidebar.collapsed', next ? '1' : '0');
        localStorage.setItem('opslink.sidebar', next ? 'hidden' : 'shown');
        return next;
      });
    } else {
      setMobileSidebarOpen((prev) => !prev);
    }
  }, []);

  useEffect(() => {
    function shortcut(e: KeyboardEvent) {
      if (e.key === 'Escape' && !document.querySelector('dialog[open]')) {
        setMobileSidebarOpen(false);
        setSnippetsOpen(false);
      }
      if (
        (e.metaKey || e.ctrlKey) &&
        (e.code === 'KeyJ' ||
          (e.code === 'KeyK' && !e.defaultPrevented &&
            !(e.target instanceof Element && e.target.closest('input,textarea,select,[contenteditable],.xterm')))) &&
        !document.querySelector('dialog[open], [role="dialog"][aria-modal="true"]') &&
        !e.repeat &&
        !e.isComposing &&
        document.querySelector('.app-shell')
      ) {
        e.preventDefault();
        setMobileSidebarOpen(false);
        setFinder('switch');
      }
      if (
        e.altKey &&
        e.code === 'KeyB' &&
        !e.repeat &&
        !e.isComposing &&
        !document.querySelector('dialog[open]')
      ) {
        e.preventDefault();
        toggleSidebar();
      }
    }
    window.addEventListener('keydown', shortcut);
    return () => window.removeEventListener('keydown', shortcut);
  }, [toggleSidebar]);
  const [aiRequest, setAiRequest] = useState<{ hostId: string; prompt: string }>();
  const [aiAdminTab, setAiAdminTab] = useState<string>('overview');
  const [accessWorkspaceFilter, setAccessWorkspaceFilter] = useState<string>('');
  const [projectsTab, setProjectsTab] = useState<'projects' | 'compose' | 'history' | 'secrets'>('projects');
  const [pendingApprovals, setPendingApprovals] = useState<number>(0);
  const openAiAdmin = useCallback((tab?: string) => {
    if (tab) setAiAdminTab(tab);
    setMode('ai_admin');
  }, []);
  const openAccessCenter = useCallback((wsId = '') => {
    if (window.innerWidth < 900) setMobileSidebarOpen(false);
    setSnippetsOpen(false);
    setShowAgents(false);
    setQuickPublish(false);
    setAccessWorkspaceFilter(wsId);
    setMode('access');
  }, []);
  const [visited, setVisited] = useState<Partial<Record<WorkspaceMode, boolean>>>({});
  useEffect(() => setVisited((old) => (old[mode] ? old : { ...old, [mode]: true })), [mode]);
  const [monitorHost, setMonitorHost] = useState<string | null>(null);
  const mobileClose = () => {
    if (window.innerWidth < 900) setMobileSidebarOpen(false);
  };
  const newHost = () => {
    mobileClose();
    setEditingHost(null);
    setHostModalOpen(true);
  };
  useEffect(() => {
    const media = window.matchMedia('(min-width:900px)');
    const change = () => {
      setIsDesktop(media.matches);
      if (media.matches) setMobileSidebarOpen(false);
    };
    media.addEventListener('change', change);
    return () => media.removeEventListener('change', change);
  }, []);

  const [hostModalOpen, setHostModalOpen] = useState(false);
  const [editingHost, setEditingHost] = useState<HostDto | null>(null);
  const [snippetsOpen, setSnippetsOpen] = useState(false);
  const [snippetsVersion, bumpSnippets] = useState(0);
  const [showAgents, setShowAgents] = useState(false);

  const [testingHostId, setTestingHostId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean; text: string }>>({});
  const [pendingMismatch, setPendingMismatch] = useState<PendingMismatch | null>(null);
  const [confirmState, setConfirmState] = useState<{
    title: string;
    description?: string;
    impacts: string[];
    confirmLabel?: string;
    onConfirm: () => Promise<void> | void;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const toastApi = useToast();

  const [tabs, setTabs] = useState<TerminalTab[]>([]);
  const [activeTabByPane, setActiveTabByPane] = useState<[string | null, string | null]>([null, null]);
  const [focusedPane, setFocusedPane] = useState<0 | 1>(0);
  const [splitLayout, setSplitLayout] = useState<SplitLayout>('single');
  const [sftpOpenReq, setSftpOpenReq] = useState<{ hostId: string; seq: number } | null>(null);

  const sendToActiveTerminalRef = useRef<(text: string) => boolean>(() => false);

  const showToast = useCallback(
    (msg: string, tone: ToastTone = 'info') => {
      toastApi.push(msg, tone);
    },
    [toastApi],
  );

  // A delayed status check must not overwrite a completed logout or lock.
  const authEpoch = useRef(0);
  const refreshAuth = useCallback(async () => {
    const epoch = ++authEpoch.current;
    try {
      const status = await api.authStatus();
      if (epoch !== authEpoch.current) return null;
      setAuthStatus(status);
      return status;
    } catch {
      return null;
    }
  }, []);

  const inventoryVersion = useRef(0);
  const refreshData = useCallback(async () => {
    const request = ++inventoryVersion.current;
    try {
      const hostList = await api.listHosts();
      if (request !== inventoryVersion.current) return;
      setInventoryReady(true);
      setInventoryError(null);
      // Unchanged inventories keep their reference and do not retrigger host effects.
      setHosts((prev) => (JSON.stringify(prev) === JSON.stringify(hostList) ? prev : hostList));
      setSelectedHostId((curr) =>
        curr && hostList.some((h) => h.id === curr) ? curr : (hostList[0]?.id ?? null),
      );
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 423)) {
        await refreshAuth();
      } else if (request === inventoryVersion.current) {
        setInventoryReady(true);
        setInventoryError(err instanceof Error ? err.message : String(err));
      }
    }
  }, [refreshAuth]);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  // Snippets are independent of the host inventory. Fetch their contents only
  // while the drawer is in use and after edits, not on every heartbeat.
  useEffect(() => {
    if (!snippetsOpen) {
      setSnippets([]);
      return;
    }
    let live = true;
    void api
      .listSnippets()
      .then((items) => {
        if (live) setSnippets(items);
      })
      .catch((e) => {
        if (live) {
          showToast(String(e));
          if (e instanceof ApiError && (e.status === 401 || e.status === 423)) void refreshAuth();
        }
      });
    return () => {
      live = false;
    };
  }, [snippetsOpen, snippetsVersion, refreshAuth, showToast]);

  const restored = useRef(false);
  const [ssoMessage, setSsoMessage] = useState('');
  const isolated = Boolean(authStatus?.workspace_only);
  const isUnlocked = Boolean(authStatus?.authenticated && authStatus?.vault_unlocked && !isolated);
  const historyPages = usePageHistory(isUnlocked ? authStatus?.username : undefined, mode);
  const toggleRef = useRef<HTMLButtonElement>(null);
  const wasMobileOpen = useRef(false);
  useEffect(() => {
    if (wasMobileOpen.current && !mobileSidebarOpen) toggleRef.current?.focus({ preventScroll: true });
    wasMobileOpen.current = mobileSidebarOpen;
  }, [mobileSidebarOpen]);
  const enterWorkspaces = () => {
    setMobileSidebarOpen(false);
    setMode('workspaces');
  };

  // Lightweight pending approvals count for Sidebar badge
  useEffect(() => {
    if (!isUnlocked || authStatus?.role !== 'admin') {
      setPendingApprovals(0);
      return;
    }
    let alive = true;
    const refreshBadge = async () => {
      try {
        const [ov, wsIdx, propsList, revList] = await Promise.allSettled([
          api.requestJson<{ requests?: Array<{ status: string }> }>('/access-center/overview'),
          api.requestJson<{ spaces?: Array<{ id: string; permissions?: string[] }> }>('/workspaces'),
          api.listProposals(undefined, 50),
          api.requestJson<Array<{ decision?: string }>>('/ops/reviews'),
        ]);
        let count = 0;
        if (ov.status === 'fulfilled') {
          count += (ov.value.requests || []).filter((r) =>
            ['pending', 'pending_approval', 'queued'].includes(r.status),
          ).length;
        }
        if (wsIdx.status === 'fulfilled') {
          const spaces = (wsIdx.value.spaces || []).filter(
            (s) => !s.permissions || s.permissions.includes('plan.read'),
          );
          const planResults = await Promise.allSettled(
            spaces.map((s) =>
              api.requestJson<{ items?: Array<{ status: string }>; plans?: Array<{ status: string }> }>(
                `/workspaces/${encodeURIComponent(s.id)}/plans`,
              ),
            ),
          );
          for (const pr of planResults) {
            if (pr.status === 'fulfilled') {
              const rows = pr.value.items || pr.value.plans || [];
              count += rows.filter((pl) => pl.status === 'pending_approval' || pl.status === 'queued').length;
            }
          }
        }
        if (propsList.status === 'fulfilled') {
          count += (propsList.value || []).filter((p) => p.status === 'pending').length;
        }
        if (revList.status === 'fulfilled') {
          count += (revList.value || []).filter((r) => !r.decision).length;
        }
        if (alive) setPendingApprovals(count);
      } catch {
        // ignore transient badge poll errors
      }
    };
    void refreshBadge();
    const timer = window.setInterval(() => {
      if (!document.hidden) void refreshBadge();
    }, 30000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [isUnlocked, authStatus?.role, mode]);
  // A single in-memory preview survives switching pages, never lock or sign-out.
  const fleetSession = useMemo<FleetSession>(
    () => ({ last: null, serverOffset: 0 }),
    [isUnlocked, authStatus?.username],
  );

  useEffect(() => {
    if (isUnlocked && restored.current) sessionStorage.setItem('opslink.view', mode);
  }, [mode, isUnlocked]);
  useEffect(() => {
    if (isUnlocked && !restored.current) {
      restored.current = true;
      // New visits open the fleet. Keep active workflows on an explicit reload
      // and return GitHub App callbacks to account setup.
      const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming;
      const last = navigation?.type === 'reload' ? sessionStorage.getItem('opslink.view') : null;
      if (location.hash.startsWith('#github=') && authStatus?.role === 'admin') {
        setMode('github');
      } else if ((location.hash === '#compose' || last === 'compose') && authStatus?.role === 'admin') {
        setProjectsTab('compose');
        setMode('projects');
      } else if (location.hash === '#clients') {
        setMode('access');
      } else if ((last === 'overview' || last === 'projects' || last === 'github') && authStatus?.role === 'admin') {
        setMode(last);
      } else if (last === 'ai' || last === 'access' || last === 'workspaces' || last === 'approvals') {
        setMode(last);
      }
    }
    if (!isUnlocked) {
      if (restored.current) restored.current = false;
      if (authStatus && !authStatus.authenticated) {
        setReadOnly(false);
        sessionStorage.removeItem('opslink.view');
        setPublishSource(undefined);
        sessionStorage.removeItem('opslink.chat');
        sessionStorage.removeItem('opslink.host');
        sessionStorage.removeItem('opslink.range');
      }
      setFinder(null);
      scopeIAM(undefined);
      showIdentityTab(undefined);
      setTabs([]);
      setAiRequest(undefined);
      setSftpOpenReq(null);
      setVisited({});
      setHostModalOpen(false);
      setSnippetsOpen(false);
      setEditingHost(null);
      setPendingMismatch(null);
      ++inventoryVersion.current;
      setHosts([]);
      setSnippets([]);
      setInventoryReady(false);
      setMonitorHost(null);
      setSelectedHostId(null);
      setMode('monitor');
      setActiveTabByPane([null, null]);
      return;
    }
    // Activity is separate from read-only inventory and dashboard polling.
    let lastTouch = 0;
    const activity = (event: Event) => {
      if (!event.isTrusted || Date.now() - lastTouch < 15000) return;
      lastTouch = Date.now();
      void api.activity().catch(() => void refreshAuth());
    };
    const activityEvents = ['pointerdown', 'keydown', 'wheel', 'touchstart'];
    for (const name of activityEvents) window.addEventListener(name, activity, { passive: true });
    void refreshData();
    let polling = false;
    let disposed = false;
    const verifyOnReturn = async () => {
      if (document.hidden || polling || !navigator.onLine) return;
      polling = true;
      try {
        const status = await refreshAuth();
        if (!disposed && status?.authenticated && status.vault_unlocked && !status.workspace_only)
          await refreshData();
      } finally {
        polling = false;
      }
    };
    document.addEventListener('visibilitychange', verifyOnReturn);
    window.addEventListener('online', verifyOnReturn);
    const timer = window.setInterval(verifyOnReturn, 10000);
    return () => {
      disposed = true;
      document.removeEventListener('visibilitychange', verifyOnReturn);
      window.removeEventListener('online', verifyOnReturn);
      for (const name of activityEvents) window.removeEventListener(name, activity);
      window.clearInterval(timer);
    };
  }, [isUnlocked, refreshAuth, refreshData]);

  useEffect(() => {
    if (!authStatus?.authenticated) return;
    const url = new URL(location.href);
    const result = url.searchParams.get('sso');
    if (!result || !['failed', 'linked', 'cancelled', 'conflict'].includes(result)) return;
    url.searchParams.delete('sso');
    url.searchParams.delete('provider');
    history.replaceState(history.state, '', url.pathname + url.search + url.hash);
    const feedback =
      result === 'linked'
        ? zh
          ? '登录方式已绑定'
          : 'Sign-in method linked'
        : result === 'cancelled'
          ? zh
            ? '已取消绑定。可重新选择账号。'
            : 'Linking cancelled. You can choose another account.'
          : result === 'conflict'
            ? zh
              ? '此身份或登录方式已经绑定，请选择其他账号。'
              : 'Identity or provider already linked. Choose another account.'
            : zh
              ? '绑定失败，请重新选择账号或检查服务配置。'
              : 'Link failed. Choose another account or check provider settings.';
    if (authStatus.vault_unlocked) {
      setMode('users');
      showToast(feedback);
    } else {
      setSsoMessage(feedback);
      setReadOnly(true);
      window.setTimeout(() => setSsoMessage(''), 6000);
    }
  }, [authStatus, showToast, zh]);

  const openTerminalForHost = useCallback(
    (host: HostDto, targetPane?: 0 | 1) => {
      setSelectedHostId(host.id);
      setMode('terminal');
      const pane: 0 | 1 = splitLayout === 'single' ? 0 : (targetPane ?? focusedPane);
      const id = `${host.id}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      const newTab: TerminalTab = {
        id,
        hostId: host.id,
        title: host.name,
        subtitle: `${host.username}@${host.hostname}:${host.port}`,
        pane,
        reconnectKey: 0,
      };
      setTabs((prev) => [...prev, newTab]);
      setActiveTabByPane((prev) => {
        const next: [string | null, string | null] = [prev[0], prev[1]];
        next[pane] = id;
        return next;
      });
      setFocusedPane(pane);
    },
    [focusedPane, splitLayout],
  );

  const focusOrOpenDefaultTerminal = useCallback(
    (host: HostDto) => {
      setSelectedHostId(host.id);
      setMode('terminal');
      const existing = tabs.find((tb) => tb.hostId === host.id);
      if (existing) {
        const pane: 0 | 1 = splitLayout === 'single' ? 0 : existing.pane;
        setActiveTabByPane((prev) => {
          const next: [string | null, string | null] = [prev[0], prev[1]];
          next[pane] = existing.id;
          return next;
        });
        setFocusedPane(pane);
        return;
      }
      openTerminalForHost(host);
    },
    [openTerminalForHost, splitLayout, tabs],
  );

  const openSftpForHost = useCallback((host: HostDto) => {
    setSelectedHostId(host.id);
    setSftpOpenReq((prev) => ({ hostId: host.id, seq: (prev?.seq ?? 0) + 1 }));
    setMode('sftp');
  }, []);

  const openMonitorForHost = useCallback((host: HostDto) => {
    setSelectedHostId(host.id);
    setMonitorHost(host.id);
    setMode('monitor');
  }, []);

  const openAiForHost = useCallback((host: HostDto) => {
    setSelectedHostId(host.id);
    setAiRequest({ hostId: host.id, prompt: '' });
    setMode('ai');
  }, []);

  const handleOpenHostTab = useCallback(
    (hostId: string, pane: 0 | 1) => {
      const host = hosts.find((h) => h.id === hostId);
      if (host) {
        openTerminalForHost(host, pane);
      }
    },
    [hosts, openTerminalForHost],
  );

  const handleCloseTab = useCallback(
    (tabId: string) => {
      setTabs((prev) => {
        const closing = prev.find((tb) => tb.id === tabId);
        const remaining = prev.filter((tb) => tb.id !== tabId);
        if (closing) {
          setActiveTabByPane((curr) => {
            const next: [string | null, string | null] = [curr[0], curr[1]];
            for (const p of [0, 1] as const) {
              if (next[p] === tabId) {
                const candidate =
                  splitLayout === 'single'
                    ? remaining[remaining.length - 1]
                    : remaining.filter((tb) => tb.pane === p).slice(-1)[0];
                next[p] = candidate?.id ?? null;
              }
            }
            return next;
          });
        }
        return remaining;
      });
    },
    [splitLayout],
  );

  const handleMoveTabPane = useCallback((tabId: string) => {
    setTabs((prev) => {
      const target = prev.find((tb) => tb.id === tabId);
      if (!target) return prev;
      const destPane: 0 | 1 = target.pane === 0 ? 1 : 0;
      const updated = prev.map((tb) => (tb.id === tabId ? { ...tb, pane: destPane } : tb));
      setActiveTabByPane((curr) => {
        const next: [string | null, string | null] = [curr[0], curr[1]];
        if (next[target.pane] === tabId) {
          const fallback = updated.filter((tb) => tb.pane === target.pane).slice(-1)[0];
          next[target.pane] = fallback?.id ?? null;
        }
        next[destPane] = tabId;
        return next;
      });
      setFocusedPane(destPane);
      return updated;
    });
  }, []);

  const handleSplitLayoutChange = useCallback((layout: SplitLayout) => {
    setSplitLayout(layout);
    if (layout === 'single') {
      setTabs((prev) => prev.map((tb) => ({ ...tb, pane: 0 })));
      setFocusedPane(0);
      setActiveTabByPane((prev) => [prev[0] ?? prev[1], null]);
    } else {
      setTabs((prev) => {
        const hasPane1 = prev.some((tb) => tb.pane === 1);
        if (!hasPane1 && prev.length >= 2) {
          const moveId = prev[prev.length - 1].id;
          const nextTabs = prev.map((tb) => (tb.id === moveId ? { ...tb, pane: 1 as const } : tb));
          setActiveTabByPane((curr) => [
            curr[0] === moveId ? (nextTabs[0]?.id ?? null) : (curr[0] ?? nextTabs[0]?.id ?? null),
            moveId,
          ]);
          return nextTabs;
        }
        return prev;
      });
    }
  }, []);

  const handleReconnectTab = useCallback((tabId: string) => {
    setTabs((prev) =>
      prev.map((tb) => (tb.id === tabId ? { ...tb, reconnectKey: tb.reconnectKey + 1 } : tb)),
    );
  }, []);

  const handleTestHost = useCallback(
    async (host: HostDto) => {
      setTestingHostId(host.id);
      try {
        const res = await api.testHost(host.id);
        setTestResults((prev) => ({
          ...prev,
          [host.id]: {
            ok: true,
            text: `OK (${res.latency_ms}ms) · ${res.remote_uname || res.algorithm}`,
          },
        }));
        await refreshData();
        return res;
      } catch (err) {
        if (err instanceof ApiError && err.code === 'HOST_KEY_MISMATCH' && err.details) {
          setPendingMismatch({
            details: err.details as HostKeyMismatchDetails,
            retryTestHost: host,
          });
        }
        const msg = err instanceof ApiError ? err.message : 'Connection failed';
        setTestResults((prev) => ({
          ...prev,
          [host.id]: { ok: false, text: msg },
        }));
      } finally {
        setTestingHostId(null);
      }
    },
    [refreshData],
  );

  const handleDisconnectHost = useCallback(
    async (host: HostDto) => {
      await api.disconnectHost(host.id);
      showToast(t('sidebar.disconnectedToast', { name: host.name }));
      await refreshData();
    },
    [refreshData, showToast, t],
  );

  const handleDeleteHost = useCallback(
    (host: HostDto) => {
      setConfirmState({
        title: zh ? `删除主机「${host.name}」` : `Delete host "${host.name}"`,
        description: t('sidebar.confirmDeleteHost', {
          name: host.name,
          addr: `${host.hostname}:${host.port}`,
        }),
        impacts: [
          zh
            ? `移除主机记录：${host.name} (${host.username}@${host.hostname}:${host.port})`
            : `Remove host record: ${host.name} (${host.username}@${host.hostname}:${host.port})`,
          zh ? '删除关联的加密 SSH 凭据与已绑定终端标签' : 'Delete encrypted SSH credentials and close open terminal tabs',
          zh ? '移除该主机对应的 API 密钥目标绑定（操作不可撤销）' : 'Remove host bindings from client API keys (cannot be undone)',
        ],
        confirmLabel: zh ? '确认删除' : 'Delete host',
        onConfirm: async () => {
          await api.deleteHost(host.id);
          setTabs((prev) => prev.filter((tb) => tb.hostId !== host.id));
          showToast(zh ? `已删除主机 ${host.name}` : `Deleted host ${host.name}`, 'success');
          await refreshData();
        },
      });
    },
    [refreshData, showToast, t, zh],
  );

  const handleBatchDeleteHosts = useCallback(
    (targets: HostDto[]) => {
      if (!targets.length) return;
      setConfirmState({
        title: zh ? `批量删除 ${targets.length} 台主机` : `Delete ${targets.length} hosts`,
        description: zh ? '确认永久移除所选主机？此操作无法撤销。' : 'Permanently delete the selected hosts? This cannot be undone.',
        impacts: [
          ...targets.slice(0, 6).map((h) => `${h.name} (${h.username}@${h.hostname}:${h.port})`),
          ...(targets.length > 6 ? [zh ? `以及其他 ${targets.length - 6} 台主机` : `and ${targets.length - 6} more host(s)`] : []),
          zh ? '将关闭相关终端会话并移除对应加密凭据与密钥绑定' : 'Open terminal tabs, encrypted credentials, and key bindings will be removed',
        ],
        confirmLabel: zh ? `确认删除 (${targets.length})` : `Delete (${targets.length})`,
        onConfirm: async () => {
          const ids = new Set(targets.map((h) => h.id));
          for (const h of targets) {
            await api.deleteHost(h.id);
          }
          setTabs((prev) => prev.filter((tb) => !ids.has(tb.hostId)));
          showToast(
            zh ? `已批量删除 ${targets.length} 台主机` : `Deleted ${targets.length} host(s)`,
            'success',
          );
          await refreshData();
        },
      });
    },
    [refreshData, showToast, zh],
  );

  const handleLockVault = useCallback(async () => {
    const next = await api.lockVault();
    ++authEpoch.current;
    setAuthStatus(next);
  }, []);

  const handleLogout = useCallback(async () => {
    const next = await api.logout();
    ++authEpoch.current;
    setAuthStatus(next);
  }, []);

  const handleSendSnippet = useCallback(
    (command: string, execute: boolean) => {
      setMode('terminal');
      const payload = execute ? `${command}\r` : command;
      const sent = sendToActiveTerminalRef.current(payload);
      if (!sent) {
        showToast(t('snip.needTerminal'));
      }
    },
    [showToast, t],
  );

  const registerSender = useCallback((fn: (text: string) => boolean) => {
    sendToActiveTerminalRef.current = fn;
  }, []);

  const handleSimpleHostKeyMismatch = useCallback((details: HostKeyMismatchDetails) => {
    setPendingMismatch({ details });
  }, []);

  if (!authStatus) {
    return (
      <div className="flex h-full items-center justify-center bg-canvas text-xs text-muted">
        {t('app.loading')}
      </div>
    );
  }

  if(authStatus.authenticated&&mode==='users'&&(isolated||authStatus.role!=='admin')){
    return <Suspense fallback={<span>{t('app.loading')}</span>}>
      <MemberIdentity key={authStatus.username} auth={authStatus} logout={handleLogout}
        leave={scope=>{if(scope)scopeIAM(scope);setMode('workspaces')}}/>
    </Suspense>
  }
  if (authStatus.authenticated && (isolated||(!authStatus.vault_unlocked&&mode==='workspaces'&&(readOnly||authStatus.role!=='admin')))) {
    return (
      <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
        <Workspaces
          key={authStatus.username}
          selection={iamScope}
          onSelection={scopeIAM}
          leave={isolated?undefined:()=>setMode('monitor')}
          openAccount={authStatus.role!=='admin'?()=>setMode('users'):undefined}
          auth={authStatus}
          refresh={refreshAuth}
          logout={handleLogout}
        />
      </Suspense>
    );
  }
  if (authStatus.authenticated && !authStatus.vault_unlocked && (readOnly || authStatus.role !== 'admin'))
    return (
      <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
        {ssoMessage && (
          <div role="status" className="sso-notice surface-modal">
            {ssoMessage}
          </div>
        )}
        <Duty
          workspace={enterWorkspaces}
          auth={authStatus}
          unlock={() => setReadOnly(false)}
          logout={() => {
            void api.logout().finally(() => {
              setReadOnly(false);
              void refreshAuth();
            });
          }}
        />
      </Suspense>
    );
  if (!authStatus.initialized || !authStatus.authenticated || !authStatus.vault_unlocked) {
    return <AuthGate monitor={() => setReadOnly(true)} status={authStatus} onStatusChange={setAuthStatus} />;
  }

  if (oauthConsentActive) {
    return (
      <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
        <OAuthConsent
          username={authStatus.username}
          onExitToConsole={() => {
            history.replaceState(history.state, '', '/');
            setOAuthConsentActive(false);
          }}
        />
      </Suspense>
    );
  }

  const groups = navigation(zh, authStatus.role === 'admin');
  const pages = groups.flatMap(({ entries }) => entries);
  const activePage = pages.find((page) => page.id === mode);
  const favoriteLabel = historyPages.favorite
    ? (zh ? '取消收藏此页' : 'Remove page from favorites')
    : (zh ? '收藏此页' : 'Add page to favorites');
  const select = (next: WorkspaceMode) => {
    mobileClose();
    if (next === 'monitor') setMonitorHost(null);
    if (next === 'users') showIdentityTab(undefined);
    if (next === 'access') setAccessWorkspaceFilter('');
    setShowAgents(false);
    if (next !== 'terminal') setSnippetsOpen(false);
    setQuickPublish(false);
    setPublishSource(undefined);
    if (next === 'compose') {
      setProjectsTab('compose');
      setMode('projects');
      return;
    }
    if (next === 'projects') {
      setProjectsTab('projects');
    }
    setMode(next);
  };
  const openProjects = (hostId: string) => {
    setSelectedHostId(hostId || null);
    setProjectsTab('projects');
    select('projects');
    setQuickPublish(true);
  };
  const sidebarExpanded = isDesktop ? !sidebarCollapsed : mobileSidebarOpen;
  const showSnippets = () => {
    mobileClose();
    setMode('terminal');
    setSnippetsOpen(true);
  };
  return (
    <div className="app-shell flex h-full w-full overflow-hidden bg-canvas text-primary">
      {sidebarExpanded && (
        <>
          {!isDesktop && (
            <button className="rail-mask" onClick={() => setMobileSidebarOpen(false)} aria-label={zh ? '收起导航' : 'Dismiss navigation'} tabIndex={-1} />
          )}
          <Sidebar
            navigation={groups}
            mobile={!isDesktop}
            hosts={hosts}
            mode={mode}
            select={select}
            selectedHostId={selectedHostId}
            tabs={tabs.length}
            pendingApprovals={pendingApprovals}
            authStatus={authStatus}
            close={() => setMobileSidebarOpen(false)}
            onFocusHostTerminal={(h) => {
              mobileClose();
              focusOrOpenDefaultTerminal(h);
            }}
            onLockVault={handleLockVault}
            onLogout={handleLogout}
          />
        </>
      )}
      <div
        className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
        inert={!isDesktop && (sidebarExpanded || snippetsOpen)}
      >
        <header className="workbar">
          <button
            className="workbar-toggle"
            ref={toggleRef}
            aria-expanded={sidebarExpanded}
            aria-controls={sidebarExpanded ? 'app-navigation' : undefined}
            aria-keyshortcuts="Alt+B"
            onClick={toggleSidebar}
            title={(sidebarExpanded ? t('nav.collapseSidebar') : t('nav.expandSidebar')) + ' (Alt+B)'}
          >
            {sidebarExpanded ? <PanelLeftClose size={17} /> : <PanelLeftOpen size={17} />}
          </button>
          <span className="workbar-divider" aria-hidden="true" />
          <span className="workbar-trail">
            {activePage?.group}
            <ChevronRight size={13} aria-hidden="true" />
          </span>
          <strong role="heading" aria-level={1}>{activePage?.name}</strong>
          <button
            type="button"
            className="page-favorite"
            aria-label={favoriteLabel}
            title={favoriteLabel}
            aria-pressed={historyPages.favorite}
            onClick={historyPages.toggleFavorite}
          >
            <Star size={15} fill={historyPages.favorite ? 'currentColor' : 'none'} />
          </button>
          <div className="workbar-actions ml-auto flex items-center">
            {mode === 'terminal' && (
              <button
                className="snippet-launch"
                onClick={() => (snippetsOpen ? setSnippetsOpen(false) : showSnippets())}
                aria-expanded={snippetsOpen}
                title={t('nav.snippets')}
                aria-label={t('nav.snippets')}
              >
                <Code2 size={16} />
                <span>{t('nav.snippets')}</span>
              </button>
            )}
            {!!tabs.length && !sidebarExpanded && mode !== 'terminal' && (
              <button className="quick-tab" onClick={() => select('terminal')}>
                <TerminalIcon size={15} />
                {tabs.length}
              </button>
            )}
            <button
              type="button"
              className="quick-switch"
              onClick={() => setFinder('switch')}
              aria-keyshortcuts="Control+J Meta+J"
              aria-label={zh ? '快速切换' : 'Quick switch'}
              title={zh ? '快速切换' : 'Quick switch'}
            >
              <Search size={15} />
              <span>{zh ? '搜索页面或主机' : 'Search pages or hosts'}</span>
              <kbd>{/Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ J' : 'Ctrl J'}</kbd>
            </button>
            <ThemeLangSwitcher compact />
          </div>
        </header>
        {mode === 'overview' && authStatus.role === 'admin' && (
          <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
            <ControlOverview hosts={hosts} pendingApprovals={pendingApprovals} onNavigate={select} />
          </Suspense>
        )}
        {mode === 'github' && authStatus.role === 'admin' && (
          <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
            <GitHubCenter
              onAccess={() => select('access')}
              username={authStatus.username || ''}
              onDeploy={(key_id, repo, git_ref) => {
                select('projects');
                setPublishSource({ key_id, repo, git_ref, host_id: selectedHostId || '', action: 'compose', manifest: 'compose.yaml' });
              }}
            />
          </Suspense>
        )}
        {mode === 'projects' && authStatus.role === 'admin' && (
          <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
            <Projects
              quick={quickPublish}
              initialSource={publishSource}
              onGitHub={() => select('github')}
              initialTab={projectsTab}
              hosts={hosts}
              selected={selectedHostId}
              onCompose={(id) => {
                setSelectedHostId(id);
                setProjectsTab('compose');
                setMode('projects');
              }}
            />
          </Suspense>
        )}
        {(mode === 'ops' || mode === 'users') && (
          <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
            <Operations
              key={mode}
              identityTab={identityTab}
              selection={iamScope}
              onIAM={(selection,open)=>{scopeIAM(selection);if(open)select('workspaces')}}
              onOpenAccessCenter={() => openAccessCenter('')}
              onOpenApprovals={() => select('approvals')}
              onProjects={openProjects}
              mode={mode}
              hosts={hosts}
              onDiagnose={(hostId, prompt) => {
                setSelectedHostId(hostId);
                setAiRequest({ hostId, prompt });
                select('ai');
              }}
              selected={selectedHostId}
              auth={authStatus}
              refresh={() => void refreshAuth()}
            />
          </Suspense>
        )}
        {mode === 'workspaces' && (
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
              <Workspaces
                embedded
                selection={iamScope}
                onSelection={scopeIAM}
                onIdentity={(tab)=>{select('users');showIdentityTab(tab)}}
                key={authStatus.username}
                auth={authStatus}
                refresh={refreshAuth}
                logout={handleLogout}
                onOpenAccessCenter={openAccessCenter}
                onOpenApprovals={() => select('approvals')}
              />
            </Suspense>
          </div>
        )}
        {mode === 'approvals' && (
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
              <ApprovalCenter
                hosts={hosts}
                onCountChange={setPendingApprovals}
                onNavigate={(target) => select(target)}
              />
            </Suspense>
          </div>
        )}
        {mode === 'hosts' && (
          <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
            <HostLibrary
              hosts={hosts}
              loading={!inventoryReady}
              loadError={inventoryError}
              onRetry={() => void refreshData()}
              onProjects={openProjects}
              testingHostId={testingHostId}
              testResults={testResults}
              onFocusHostTerminal={focusOrOpenDefaultTerminal}
              onNewTerminal={(h) => openTerminalForHost(h)}
              onOpenSftp={openSftpForHost}
              onOpenMonitor={openMonitorForHost}
              onOpenAi={openAiForHost}
              onAddHost={newHost}
              onEditHost={(h) => {
                setEditingHost(h);
                setHostModalOpen(true);
              }}
              onDeleteHost={handleDeleteHost}
              onBatchDeleteHosts={handleBatchDeleteHosts}
              onTestHost={handleTestHost}
              onDisconnectHost={handleDisconnectHost}
            />
          </Suspense>
        )}
        {/* Keep TerminalWorkspace mounted so active PTY sessions stay alive */}
        <div className={mode === 'terminal' ? 'flex min-h-0 flex-1 overflow-hidden' : 'hidden'}>
          {(mode === 'terminal' || visited.terminal) && (
            <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
              <TerminalWorkspace
                visible={mode === 'terminal'}
                hosts={hosts}
                tabs={tabs}
                activeTabByPane={activeTabByPane}
                focusedPane={focusedPane}
                splitLayout={splitLayout}
                onFocusPane={setFocusedPane}
                onSelectTab={(pane, tabId) => {
                  const clicked = tabs.find((tb) => tb.id === tabId);
                  if (clicked) setSelectedHostId(clicked.hostId);
                  setActiveTabByPane((prev) => {
                    const next: [string | null, string | null] = [prev[0], prev[1]];
                    next[splitLayout === 'single' ? 0 : pane] = tabId;
                    return next;
                  });
                }}
                onCloseTab={handleCloseTab}
                onMoveTabPane={handleMoveTabPane}
                onOpenHostTab={handleOpenHostTab}
                onChooseHost={setFinder}
                onOpenSftp={openSftpForHost}
                onOpenMonitor={openMonitorForHost}
                onOpenAi={openAiForHost}
                onOpenAiAdmin={openAiAdmin}
                onToast={showToast}
                onReconnectTab={handleReconnectTab}
                onSplitLayoutChange={handleSplitLayoutChange}
                onHostKeyMismatch={(details, tabId) => setPendingMismatch({ details, retryTabId: tabId })}
                onSessionStateChange={() => void refreshData()}
                registerSender={registerSender}
              />
            </Suspense>
          )}
        </div>

        {/* Keep SftpWorkspace mounted so multi-session tabs, editors, and transfers persist across page switches */}
        <div className={mode === 'sftp' ? 'flex min-h-0 flex-1 overflow-hidden' : 'hidden'}>
          {(mode === 'sftp' || visited.sftp) && (
            <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
              <SftpWorkspace
                hosts={hosts}
                selectedHostId={selectedHostId}
                openHostRequest={sftpOpenReq}
                onHostKeyMismatch={handleSimpleHostKeyMismatch}
                onToast={showToast}
              />
            </Suspense>
          )}
        </div>

        {mode === 'monitor' && showAgents && (
          <Suspense fallback={null}>
            <AgentDeployment onClose={() => setShowAgents(false)} />
          </Suspense>
        )}
        {mode === 'monitor' && (
          <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
            <MonitorWorkspace
              key={authStatus.username}
              startOnHost={!!monitorHost}
              inventoryReady={inventoryReady}
              session={fleetSession}
              onAddHost={newHost}
              onManageAgents={() => setShowAgents(true)}
              onTerminal={focusOrOpenDefaultTerminal}
              onDiagnose={(hostId, prompt) => {
                setSelectedHostId(hostId);
                setAiRequest({ hostId, prompt });
                setMode('ai');
              }}
              hosts={hosts}
              selectedHostId={selectedHostId}
              onSelectHost={setSelectedHostId}
              onHostKeyMismatch={handleSimpleHostKeyMismatch}
              onToast={showToast}
            />
          </Suspense>
        )}

        {/* Keep AiWorkspace mounted so active SSE streams, chat history, and fleet watch stay alive */}
        <div className={mode === 'ai' ? 'flex min-h-0 flex-1 overflow-hidden' : 'hidden'}>
          {(mode === 'ai' || visited.ai) && (
            <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
              <AiWorkspace
                hosts={hosts}
                visible={mode === 'ai'}
                request={aiRequest}
                onToast={showToast}
                onOpenAiAdmin={openAiAdmin}
                onOpenApprovals={() => select('approvals')}
              />
            </Suspense>
          )}
        </div>

        {mode === 'ai_admin' && (
          <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
            <AiAdminCenter initialTab={aiAdminTab} onToast={showToast} />
          </Suspense>
        )}

        {mode === 'access' && (
          <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
            <Suspense fallback={<span className="m-auto p-4 text-xs text-muted">{t('app.loading')}</span>}>
              <AccessCenter
                hosts={hosts}
                initialWorkspaceId={accessWorkspaceFilter}
                onOpenApprovals={() => select('approvals')}
              />
            </Suspense>
          </div>
        )}
      </div>

      {finder !== null && (
        <QuickSwitch
          pages={pages}
          favorites={historyPages.favorites}
          recent={historyPages.recent}
          hosts={hosts}
          close={() => setFinder(null)}
          change={select}
          openSnippets={showSnippets}
          terminalOnly={finder !== 'switch'}
          connect={
            finder === 'switch' ? focusOrOpenDefaultTerminal : (host) => openTerminalForHost(host, finder)
          }
        />
      )}
      <Suspense
        fallback={
          <span role="status" className="fixed bottom-4 right-4 text-muted">
            {t('app.loading')}
          </span>
        }
      >
        {snippetsOpen && (
          <>
            {!isDesktop && (
              <button
                type="button"
                className="rail-mask"
                aria-label={zh ? '关闭命令片段' : 'Close snippets'}
                onClick={() => setSnippetsOpen(false)}
              />
            )}
            <SnippetsDrawer
              snippets={snippets}
              onClose={() => setSnippetsOpen(false)}
              onRefresh={() => bumpSnippets((n) => n + 1)}
              onSendCommand={(command, execute) => {
                if (!isDesktop) setSnippetsOpen(false);
                handleSendSnippet(command, execute);
              }}
            />
          </>
        )}

        {hostModalOpen && (
          <HostModal
            hosts={hosts}
            editing={editingHost}
            onClose={() => setHostModalOpen(false)}
            onSaved={() => {
              setHostModalOpen(false);
              void refreshData();
            }}
          />
        )}

        {pendingMismatch && (
          <HostKeyAlertModal
            mismatch={pendingMismatch.details}
            onClose={() => setPendingMismatch(null)}
            onAccepted={() => {
              const current = pendingMismatch;
              setPendingMismatch(null);
              void refreshData();
              if (current.retryTabId) {
                handleReconnectTab(current.retryTabId);
              } else if (current.retryTestHost) {
                void handleTestHost(current.retryTestHost);
              }
            }}
          />
        )}
        {confirmState && (
          <ConfirmModal
            open
            title={confirmState.title}
            description={confirmState.description}
            impacts={confirmState.impacts}
            confirmLabel={confirmState.confirmLabel}
            busy={confirmBusy}
            onCancel={() => {
              if (!confirmBusy) setConfirmState(null);
            }}
            onConfirm={async () => {
              setConfirmBusy(true);
              try {
                await confirmState.onConfirm();
                setConfirmState(null);
              } catch (err) {
                showToast(err instanceof Error ? err.message : String(err), 'danger');
              } finally {
                setConfirmBusy(false);
              }
            }}
          />
        )}
      </Suspense>
    </div>
  );
}

export default App;
