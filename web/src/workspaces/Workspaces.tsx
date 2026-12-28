import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  Boxes,
  Cloud,
  FolderKanban,
  Plug,
  GitPullRequest,
  History,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Network,
  Plus,
  RefreshCw,
  ShieldCheck,
  UserRound,
  Users,
  Waypoints,
  type LucideIcon,
} from 'lucide-react';
import type { AuthStatus } from '../types';
import { Brand } from '../components/Sidebar';
import { ThemeLangSwitcher } from '../components/ThemeLangSwitcher';
import {
  Context,
  Form,
  Notice,
  Empty,
  post,
  useGet,
  useText,
  value,
  type Space,
  type Detail,
  type Workspace,
} from './shared';
import { Integrations } from './Integrations';
import type { IamLink } from '../iam/Organizations';
import { Access } from './Access';
import { Assets, Monitor } from './Assets';
import { Clouds } from './Clouds';
import { Ledger, Plans } from './Changes';
import { ErrorBanner, PermissionBanner } from '../ui';
import './workspaces.css';

type Props = {
  auth: AuthStatus;
  logout: () => Promise<void>;
  refresh: () => Promise<AuthStatus | null>;
  leave?: () => void;
  embedded?: boolean;
  onOpenAccessCenter?: (wsId: string) => void;
  onOpenApprovals?: () => void;
  selection?: IamLink;
  onSelection?: (s: IamLink) => void;
  openAccount?: () => void;
  onIdentity?: (tab: 'users' | 'organizations') => void;
};
type Index = { spaces: Space[]; username: string; workspace_only: boolean };
type View =
  | 'integrations'
  | 'overview'
  | 'inventory'
  | 'graph'
  | 'cloud'
  | 'members'
  | 'keys'
  | 'plans'
  | 'events'
  | 'audit';

export default function Workspaces({
  auth,
  logout,
  refresh,
  leave,
  embedded = false,
  onOpenAccessCenter,
  onOpenApprovals,
  selection,
  onSelection,
  onIdentity,
  openAccount,
}: Props) {
  const t = useText();
  const [revision, inc] = useState(0);
  const [liveRevision, restart] = useState(0);
  const reload = useCallback(() => {
    inc((n) => n + 1);
    restart((n) => n + 1);
  }, []);
  const [choice, choose] = useState(selection?.workspace || '');
  const [organization, filter] = useState(selection?.organization || '');
  const [view, go] = useState<View>('overview');
  const [dialog, show] = useState<'create' | 'join' | null>(null);
  const [signout, failed] = useState(false);
  const [blocked, block] = useState(false);
  const accessLost = useCallback(() => {
    block(true);
    go('overview');
    show(null);
    void refresh();
  }, [refresh]);
  useEffect(() => {
    const tick = () => {
      if (!document.hidden) {
        inc((n) => n + 1);
        void refresh();
      }
    };
    const id = setInterval(tick, 20000);
    document.addEventListener('visibilitychange', tick);
    window.addEventListener('online', tick);
    return () => {
      clearInterval(id);
      document.removeEventListener('visibilitychange', tick);
      window.removeEventListener('online', tick);
    };
  }, [refresh, reload]);
  const root = useGet<Index>('/workspaces', revision);
  const index = root?.data;
  const match = index && index.username === auth.username;
  const all = match ? index.spaces : [];
  const orgs = new Map(all.filter((s) => s.organization_id).map((s) => [s.organization_id!, s.organization]));
  const available = organization ? all.filter((s) => s.organization_id === organization) : all;
  const current = choice ? available.find((s) => s.id === choice) : available[0];
  const url = current ? '/workspaces/' + encodeURIComponent(current.id) : '';
  const snapshot = useGet<Detail>(blocked ? null : url || null, revision);
  const data = snapshot?.data;
  const space = data && data.id === current?.id ? data : undefined;
  const can = (p: string) => Boolean(space?.permissions.includes(p));
  const context: Workspace | undefined = space
    ? {
        space,
        url,
        can,
        auth,
        reload,
        revision,
        liveRevision,
        accessLost,
        onOpenAccessCenter,
        onOpenApprovals,
        onIdentity,
      }
    : undefined;
  function switchSpace(id: string, org = '') {
    block(false);
    filter(org);
    onSelection?.({ organization: org, workspace: id });
    choose(id);
    go('overview');
    show(null);
    reload();
  }
  const options: [View, LucideIcon, string, string?][] = [
    ['overview', LayoutDashboard, t('空间概览', 'Overview')],
    ['inventory', Boxes, t('资源清单', 'Inventory'), 'inventory.read'],
    ['graph', Network, t('依赖拓扑', 'Dependencies'), 'inventory.read'],
    ['cloud', Cloud, t('云账户', 'Cloud accounts'), 'cloud.read'],
    ...(space && space.kind !== 'personal' && (can('github.read') || can('cloud.read'))
      ? [['integrations', Plug, t('集成授权', 'Integrations')] as [View, LucideIcon, string]]
      : []),
    ['plans', GitPullRequest, t('变更与审批', 'Change plans'), 'plan.read'],
    ['members', Users, t('成员与角色', 'Membership'), 'team.manage'],
    ['keys', KeyRound, t('客户端密钥', 'Client keys'), 'keys.manage'],
    ['events', Waypoints, t('事件流', 'Events'), 'events.read'],
    ['audit', History, t('审计记录', 'Audit log'), 'audit.read'],
  ];
  const allowed = options.filter(([, , , permission]) => !permission || can(permission));
  const [selected, , heading] = allowed.find(([v]) => v === view) ?? allowed[0];
  const scope =
    space &&
    [
      space.id,
      space.role,
      ...space.permissions,
      ...space.groups.map((g) => g.id),
      ...(space.members.find((m) => m.username === auth.username)?.group_ids || []),
    ].join('|');
  const navigation = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const bar = navigation.current!;
    const center = () => {
      if (!bar.clientWidth || bar.scrollWidth <= bar.clientWidth) return;
      const button = bar.querySelector<HTMLElement>('[aria-current="page"]');
      if (button) {
        const left = button.getBoundingClientRect().left - bar.getBoundingClientRect().left;
        bar.scrollLeft += left - (bar.clientWidth - button.clientWidth) / 2;
      }
    };
    const resize = new ResizeObserver(center);
    resize.observe(bar);
    center();
    return () => resize.disconnect();
  }, [selected, scope, heading]);
  const personal = space?.kind === 'personal';
  const admin = auth.role === 'admin' && !auth.workspace_only;
  const switchers = (
    <>
      {(orgs.size > 0 || organization) && (
        <select
          value={organization}
          aria-label={t('切换组织', 'Switch organization')}
          onChange={(e) => switchSpace('', e.target.value)}
        >
          <option value="">{t('全部组织', 'All organizations')}</option>
          {organization && !orgs.has(organization) && (
            <option value={organization} disabled>
              {t('组织不可用', 'Unavailable organization')}
            </option>
          )}
          {[...orgs].map(([id, label]) => (
            <option key={id} value={id}>
              {label || id}
            </option>
          ))}
        </select>
      )}
      <select
        value={current?.id || ''}
        aria-label={t('切换工作空间', 'Switch workspace')}
        onChange={(e) => switchSpace(e.target.value, organization)}
      >
        {match &&
          available.map((s) => (
            <option key={s.id} value={s.id}>
              {s.kind === 'personal' ? t('个人 · ', 'Personal · ') : s.organization + ' / '}
              {s.name}
            </option>
          ))}
        {!current && <option value="">{t('工作空间', 'Workspaces')}</option>}
      </select>
    </>
  );
  return (
    <div className={embedded ? 'ws ws-embedded' : 'ws'}>
      {!embedded && (
        <header className="ws-top">
          <Brand />
          <div className="ws-row">
            {leave && !index?.workspace_only && (
              <button onClick={leave}>
                <ArrowLeft size={15} />
                {t('返回控制台', 'Console')}
              </button>
            )}
            {openAccount && (
              <button
                onClick={openAccount}
                aria-label={t('账号与安全', 'Account & security')}
                title={t('账号与安全', 'Account & security')}
              >
                <UserRound size={16} />
              </button>
            )}
            <ThemeLangSwitcher compact />
            <button
              aria-label={t('退出登录', 'Sign out')}
              title={auth.username}
              onClick={() => void logout().catch(() => failed(true))}
            >
              <LogOut size={16} />
              <span className="ws-wide">{auth.username}</span>
            </button>
          </div>
        </header>
      )}
      {embedded ? (
        <div className="ws-embedded-bar">
          <div className="ws-embedded-switcher">
            {switchers}
            <div className="ws-row">
              {admin && (
                <button type="button" onClick={() => show('create')}>
                  <Plus size={14} />
                  {t('新建团队', 'New team')}
                </button>
              )}
              <button type="button" onClick={() => show('join')}>
                {t('接受邀请', 'Join team')}
              </button>
              <button
                type="button"
                onClick={() => {
                  block(false);
                  reload();
                  void refresh();
                }}
              >
                <RefreshCw size={14} />
                {t('刷新', 'Refresh')}
              </button>
            </div>
          </div>
          <nav
            ref={navigation}
            className="ws-embedded-nav"
            aria-label={t('工作空间导航', 'Workspace navigation')}
          >
            {allowed.map(([v, Icon, label]) => (
              <button
                type="button"
                key={v}
                onClick={() => go(v)}
                aria-current={selected === v ? 'page' : undefined}
              >
                <Icon size={15} />
                {label}
              </button>
            ))}
          </nav>
        </div>
      ) : (
        <aside className="ws-aside">
          <div className="ws-context">
            {switchers}
            <div className="ws-row">
              {admin && (
                <button onClick={() => show('create')}>
                  <Plus size={14} />
                  {t('新建团队', 'New team')}
                </button>
              )}
              <button onClick={() => show('join')}>{t('接受邀请', 'Join team')}</button>
            </div>
          </div>
          <nav ref={navigation} aria-label={t('工作空间导航', 'Workspace navigation')}>
            {allowed.map(([v, Icon, label]) => (
              <button key={v} onClick={() => go(v)} aria-current={selected === v ? 'page' : undefined}>
                <Icon size={17} />
                {label}
              </button>
            ))}
          </nav>
          <div className="ws-id">
            <ShieldCheck size={17} />
            <div>
              <strong>{auth.username}</strong>
              <p>{space?.role || '—'}</p>
            </div>
          </div>
        </aside>
      )}
      <main key={selected + scope}>
        <div className="ws-wrap">
          {!embedded && (
            <div className="ws-head">
              <div>
                <p className="ws-breadcrumb">
                  {personal ? t('个人空间', 'Personal') : space?.organization || 'OpsLink'}
                  <span>/</span>
                  {space?.name || t('工作空间', 'Workspaces')}
                </p>
                <h1>{heading}</h1>
              </div>
              <button
                onClick={() => {
                  block(false);
                  reload();
                  void refresh();
                }}
              >
                <RefreshCw size={14} />
                {t('刷新', 'Refresh')}
              </button>
            </div>
          )}
          {signout && (
            <ErrorBanner
              message={t('退出失败，请检查连接并重试。', 'Sign-out failed. Check your connection and retry.')}
              onRetry={() => void logout().catch(() => failed(true))}
              onDismiss={() => failed(false)}
            />
          )}
          <Notice snapshot={root} onRetry={reload} />
          {index && !match && (
            <ErrorBanner
              tone="warning"
              message={t('登录身份已变更，请刷新。', 'Identity changed. Reload this page.')}
              onRetry={() => {
                reload();
                void refresh();
              }}
            />
          )}
          {match && !current && !blocked && (
            <Empty>
              {t(
                index.spaces.length ? '请选择其他空间。' : '还没有可访问的空间。请使用团队邀请码加入。',
                index.spaces.length
                  ? 'Select another space.'
                  : 'No spaces yet. Accept an invitation to join a team.',
              )}
            </Empty>
          )}
          {blocked ? (
            <PermissionBanner
              message={t(
                '授权状态已变化，已清空当前数据。请刷新或切换工作空间。',
                'Access changed and this view was cleared. Refresh or switch workspaces.',
              )}
              onRetry={() => {
                block(false);
                reload();
                void refresh();
              }}
            />
          ) : (
            current && <Notice snapshot={snapshot} onRetry={reload} />
          )}
          {context && space && (
            <Context.Provider value={context}>
              {selected === 'overview' && (
                <>
                  <section className="ws-hero">
                    <div className="ws-row">
                      <span className="ws-mark">
                        <FolderKanban size={24} />
                      </span>
                      <div>
                        <h2>{space.name}</h2>
                        <p>
                          {personal ? t('个人空间', 'Personal') : space.organization} · {space.role}
                        </p>
                      </div>
                    </div>
                    <div className="ws-facts">
                      <div>
                        Web<strong>{auth.username}</strong>
                      </div>
                      <div>
                        {t('凭据库', 'Vault')}
                        <strong>
                          {auth.vault_unlocked ? t('已解锁', 'Unlocked') : t('已锁定', 'Locked')}
                        </strong>
                      </div>
                      {can('keys.manage') && (
                        <div>
                          {t('服务账户', 'Services')}
                          <strong>
                            {space.services.filter((s) => !s.disabled).length} {t('启用', 'enabled')}
                          </strong>
                        </div>
                      )}
                      {can('keys.manage') && (
                        <div>
                          {t('有效 API 密钥', 'Active API keys')}
                          <strong>
                            {
                              space.keys.filter(
                                (k) =>
                                  !k.disabled &&
                                  !k.revoked &&
                                  k.expires > Date.now() / 1000 &&
                                  space.services.some((s) => s.id === k.service_id && !s.disabled),
                              ).length
                            }
                          </strong>
                        </div>
                      )}
                    </div>
                  </section>
                  {can('monitor.read') && <Monitor />}
                  <section className="ws-card">
                    <div className="ws-head">
                      <h2>{t('我的权限', 'My permissions')}</h2>
                      <span>{space.role}</span>
                    </div>
                    <div className="ws-row">
                      {space.permissions.map((p) => (
                        <code key={p}>{p}</code>
                      ))}
                    </div>
                  </section>
                </>
              )}
              {(selected === 'inventory' || selected === 'graph') && <Assets graph={selected === 'graph'} />}
              {(selected === 'members' || selected === 'keys') && <Access keys={selected === 'keys'} />}
              {selected === 'cloud' && <Clouds />}
              {selected === 'integrations' && <Integrations />}
              {selected === 'plans' && <Plans />}
              {(selected === 'audit' || selected === 'events') && <Ledger audit={selected === 'audit'} />}
            </Context.Provider>
          )}
        </div>
      </main>
      {dialog && (
        <Form
          title={dialog === 'create' ? t('新建团队', 'New team') : t('接受邀请', 'Join team')}
          close={() => show(null)}
          submit={(f) =>
            dialog === 'create'
              ? post('/workspaces', {
                  name: value(f, 'name'),
                  ...(organization
                    ? { organization_id: organization }
                    : { organization: value(f, 'organization') }),
                })
              : post('/workspaces/join', { token: value(f, 'token') })
          }
          done={(r) => switchSpace(r?.id || '')}
        >
          {dialog === 'create' ? (
            <>
              {organization ? (
                <p>
                  {t('组织', 'Organization')} · {orgs.get(organization)}
                </p>
              ) : (
                <label>
                  {t('组织', 'Organization')}
                  <input required name="organization" maxLength={64} />
                </label>
              )}
              <label>
                {t('团队名称', 'Team name')}
                <input required name="name" maxLength={64} />
              </label>
            </>
          ) : (
            <label>
              {t('邀请码', 'Invitation token')}
              <input type="password" name="token" required autoComplete="off" />
            </label>
          )}
        </Form>
      )}
    </div>
  );
}
