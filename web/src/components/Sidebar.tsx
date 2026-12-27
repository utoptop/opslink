import { ArrowUpRight, Lock, LogOut, X } from 'lucide-react';
import { useEffect, useRef } from 'react';
import type { Navigation } from '../lib/navigation';
import { useI18n } from '../lib/i18n';
import type { AuthStatus, HostDto, WorkspaceMode } from '../types';

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className={'brand' + (compact ? ' brand-compact' : '')}>
      <svg aria-hidden="true" width={compact ? 28 : 34} viewBox="0 0 36 36" fill="none">
        <path
          d="m16 3-11 6q-2 1-2 4v10q0 3 2 4l11 6q2 1 4 0l11-6q2-1 2-4V13q0-3-2-4L20 3q-2-1-4 0Z"
          fill="var(--brand)"
        />
        <path
          d="M10 13l5 5-5 5m9 0h7"
          stroke="var(--brand-fg)"
          strokeWidth="2.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {!compact && <span>OpsLink</span>}
    </div>
  );
}

interface SidebarProps {
  navigation: Navigation;
  mobile: boolean;
  mode: WorkspaceMode;
  select: (mode: WorkspaceMode) => void;
  hosts: HostDto[];
  selectedHostId: string | null;
  authStatus: AuthStatus;
  tabs: number;
  pendingApprovals?: number;
  close: () => void;
  onFocusHostTerminal: (h: HostDto) => void;
  onLogout: () => void;
  onLockVault: () => void;
}

export function Sidebar(p: SidebarProps) {
  const { locale, t } = useI18n();
  const connected = p.hosts.filter((h) => h.connected);
  const zh = locale === 'zh';
  const rail = useRef<HTMLElement>(null);
  useEffect(() => {
    const active = rail.current?.querySelector<HTMLElement>('[aria-current="page"]');
    if (p.mobile) active?.focus({ preventScroll: true });
    active?.scrollIntoView({ block: 'nearest' });
  }, [p.mobile, p.mode]);
  const counts: Partial<Record<WorkspaceMode, number>> = {
    hosts: p.hosts.length, terminal: p.tabs, approvals: p.pendingApprovals,
  };
  const lockSeconds = p.authStatus.seconds_until_auto_lock;
  return (
    <aside ref={rail} id="app-navigation" className="rail" aria-label={zh ? '侧边栏' : 'Sidebar'}>
      <div className="rail-head">
        <Brand />
        <button type="button" className="mobile-close" onClick={p.close} aria-label={zh ? '关闭侧边栏' : 'Close sidebar'}>
          <X size={17} />
        </button>
      </div>
      <div className="rail-menu">
        <nav aria-label={zh ? '主导航' : 'Main navigation'}>
          {p.navigation.map(({ group, entries }) => (
            <div key={group} className="rail-section" role="group" aria-label={group}>
              <div className="rail-label" aria-hidden="true">{group}</div>
              {entries.map(({ id, icon: Icon, name }) => (
                <button
                  type="button"
                  key={id}
                  data-active={id === p.mode}
                  aria-current={id === p.mode ? 'page' : undefined}
                  aria-label={name}
                  onClick={() => p.select(id)}
                >
                  <Icon size={16} aria-hidden="true" />
                  <span className="truncate">{name}</span>
                  {!!counts[id] && <small data-pending={id === 'approvals'}>{counts[id]}</small>}
                </button>
              ))}
            </div>
          ))}
        </nav>
        {connected.length > 0 && (
          <>
            <div className="rail-group">
              <span>{zh ? 'SSH 已连接' : 'Connected SSH'}</span>
              <span>{connected.length}</span>
            </div>
            <div className="rail-hosts">
              {connected.map((h) => (
                <button
                  type="button"
                  key={h.id}
                  data-selected={h.id === p.selectedHostId && p.mode === 'terminal'}
                  title={h.username + '@' + h.hostname + ':' + h.port}
                  onClick={() => p.onFocusHostTerminal(h)}
                >
                  <span className="status-dot connected" />
                  <span className="truncate">{h.name}</span>
                  <ArrowUpRight size={13} className="ml-auto" />
                </button>
              ))}
            </div>
          </>
        )}
      </div>
      <footer>
        <button
          className="rail-avatar"
          aria-label={zh ? '我的账号' : 'My profile'}
          title={zh ? '账号与安全' : 'Identity'}
          onClick={() => p.select('users')}
        >
          {Array.from(p.authStatus.username || 'A')[0]?.toUpperCase()}
        </button>
        <span className="min-w-0 truncate">
          {p.authStatus.username || t('sidebar.vaultUnlocked')}
          <small>
            {lockSeconds != null
              ? zh ? `${Math.ceil(lockSeconds / 60)} 分钟后锁定` : `Lock in ${Math.ceil(lockSeconds / 60)} min`
              : t('sidebar.vaultUnlocked')}
          </small>
        </span>
        <button type="button" title={t('nav.lockVault')} onClick={p.onLockVault}>
          <Lock size={16} />
        </button>
        <button type="button" title={t('nav.logout')} onClick={p.onLogout}>
          <LogOut size={16} />
        </button>
      </footer>
    </aside>
  );
}
