import {
  Activity,
  Building2,
  ClipboardCheck,
  Users,
  Workflow,
  ArrowUpRight,
  FolderOpen,
  KeyRound,
  Lock,
  LogOut,
  Server,
  Boxes,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  X,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';
import type { AuthStatus, HostDto, WorkspaceMode } from '../types';

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className={'brand' + (compact ? ' brand-compact' : '')}>
      <svg aria-hidden="true" width={compact ? 28 : 34} viewBox="0 0 36 36" fill="none">
        <path
          d="m16 3-11 6q-2 1-2 4v10q0 3 2 4l11 6q2 1 4 0l11-6q2-1 2-4V13q0-3-2-4L20 3q-2-1-4 0Z"
          fill="var(--accent)"
        />
        <path
          d="M10 13l5 5-5 5m9 0h7"
          stroke="var(--accent-fg)"
          strokeWidth="2.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {!compact && <span>OpsLink</span>}
    </div>
  );
}

interface Navigation {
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

export function Sidebar(p: Navigation) {
  const { locale, t } = useI18n();
  const connected = p.hosts.filter((h) => h.connected);
  const zh = locale === 'zh';
  const groups = [
    [
      zh ? '工作台' : 'Workbench',
      [
        ['monitor', Activity, zh ? '监控' : 'Monitoring'],
        ['hosts', Server, zh ? '主机' : 'Hosts', p.hosts.length],
        ['terminal', Terminal, t('nav.terminal'), p.tabs],
        ['sftp', FolderOpen, zh ? '文件（SFTP）' : 'Files (SFTP)'],
        ['ai', Sparkles, 'AI Copilot'],
      ],
    ],
    [
      zh ? '部署' : 'Deployment',
      [['projects', Boxes, zh ? '项目与部署' : 'Projects & Deploy']],
    ],
    [
      zh ? '工作空间' : 'Workspaces',
      [['workspaces', Building2, zh ? '工作空间' : 'Workspaces']],
    ],
    [
      zh ? '自动化' : 'Automation',
      [
        ['ops', Workflow, zh ? '运维中心' : 'Operations'],
        ['approvals', ClipboardCheck, zh ? '审批中心' : 'Approvals', p.pendingApprovals || 0],
      ],
    ],
    [
      zh ? '设置' : 'Settings',
      [
        ['access', KeyRound, zh ? '授权中心' : 'Access Center'],
        ['ai_admin', SlidersHorizontal, zh ? 'AI 管理中心' : 'AI Admin'],
        ['users', Users, zh ? '账号与安全' : 'Identity'],
      ],
    ],
  ] as const;
  const mins = p.authStatus.seconds_until_auto_lock;
  return (
    <aside className="rail">
      <div className="rail-head">
        <Brand />
        <button type="button" className="mobile-close" onClick={p.close} aria-label="Close">
          <X size={17} />
        </button>
      </div>
      <nav aria-label={zh ? '主导航' : 'Main navigation'}>
        {groups.map(([heading, entries], index) => (
          <div key={index} className="rail-section">
            <div className="rail-label">{heading}</div>
            {entries.map(([id, Icon, label, count]) => (
              <button
                type="button"
                key={id}
                data-active={id === p.mode}
                aria-current={id === p.mode ? 'page' : undefined}
                aria-label={label}
                onClick={() => p.select(id)}
              >
                <Icon size={17} />
                <span className="truncate">{label}</span>
                {!!count && <small>{count}</small>}
              </button>
            ))}
          </div>
        ))}
      </nav>
      {connected.length > 0 ? (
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
      ) : (
        <div className="flex-1" />
      )}
      <footer>
        <button
          className="rail-avatar"
          title={zh ? '账号与安全' : 'Identity'}
          onClick={() => p.select('users')}
        >
          {Array.from(p.authStatus.username || 'A')[0]?.toUpperCase()}
        </button>
        <span className="min-w-0 truncate">
          {p.authStatus.username || t('sidebar.vaultUnlocked')}
          <small>
            {mins != null
              ? (zh ? '自动锁定 · ' : 'Lock in ') + Math.ceil(mins / 60) + ' min'
              : t('sidebar.vaultUnlocked')}
          </small>
        </span>
        <button type="button" title={t('nav.lockVault')} onClick={p.onLockVault}>
          <Lock size={15} />
        </button>
        <button type="button" title={t('nav.logout')} onClick={p.onLogout}>
          <LogOut size={15} />
        </button>
      </footer>
    </aside>
  );
}
