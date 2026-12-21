import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  ArrowRight,
  Braces,
  History,
  KeyRound,
  Plug,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { Approvals, Calls, type Change } from './ClientActivity';
import { Recheck, Unattended } from './Unattended';
import ClientConfig from './ClientConfig';
import { clientMode } from './clientTemplates';
import { ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { HostDto } from '../types';
import './client-access.css';

import { PolicyFields, draft, policy, type ClientPolicy } from './ClientPolicy';
type EditMode = 'rotate' | 'policy' | 'grace' | 'enable';
type Credential = ClientPolicy & {
  id: string;
  name: string;
  hint: string;
  host_ids: string[];
  scopes: string[];
  effective_tools?: string[];
  direct: boolean;
  expires: number;
  revoked: number | null;
  last_used: number | null;
  turbo_until: number | null;
};
type CloudAccountSummary = {
  account_id: string;
  provider: string;
  name: string;
  region?: string;
  provider_account_id?: string;
  enabled: boolean;
  unattended?: boolean;
  shared?: boolean;
  source_ws?: string | null;
  status: string;
  last_error?: string | null;
  resource_count: number;
};
type Board = {
  authenticated?: boolean;
  vault_unlocked?: boolean;
  keys: Credential[];
  requests: Change[];
  cloud_workspace?: string;
  cloud_accounts?: CloudAccountSummary[];
  origin: string;
  server_time: number;
};
type Tab = 'keys' | 'config' | 'activity' | 'calls';
const format = (s: number) => new Date(s * 1000).toLocaleString();
const toggle = (set: string[], s: string) => (set.includes(s) ? set.filter((x) => x !== s) : [...set, s]);
const isCloudScope = (s: string) => s === 'cloud.read' || s === 'cloud.write';
const mutable = (scopes: string[]) =>
  scopes.some((s) =>
    ['operate', 'shell', 'terminal', 'files', 'containers', 'compose', 'deploy', 'database', 'cloud.write'].includes(s),
  );
const withService = (scopes: string[]) =>
  scopes.some((s) =>
    ['operate', 'shell', 'files', 'containers', 'compose', 'diagnose', 'network', 'logs', 'database'].includes(s),
  );
export default function ClientAccess({ hosts }: { hosts: HostDto[] }) {
  const zh = useI18n().locale === 'zh';
  const t = (a: string, b: string) => (zh ? a : b);
  const [board, setBoard] = useState<Board>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [service, setService] = useState('');
  const [editing, setEditing] = useState<Credential>();
  const [changeMode, change] = useState<EditMode>('rotate');
  const [limits, configure] = useState(() => draft());
  const [form, setForm] = useState(false);
  const [token, setToken] = useState('');
  const [tab, setTab] = useState<Tab>('keys');
  const [selected, select] = useState('');
  const [turbo, setTurbo] = useState('');
  const [revision, bump] = useState(0);
  const [targets, setTargets] = useState<string[]>([]);
  const [scopes, setScopes] = useState<string[]>(['monitor']);
  const [direct, setDirect] = useState(false);
  const [mfa, setMfa] = useState(false);
  const rev = useRef(0);
  const enabled = board?.requests.some((r) => ['running', 'queued'].includes(r.state || r.status));
  const refresh = tab === 'activity' && enabled ? 2200 : tab === 'activity' || tab === 'calls' ? 5500 : 15000;
  const [syncError, failSync] = useState('');
  const latest = useCallback(async () => {
    const epoch = ++rev.current;
    try {
      const data = await request<Board>('/clients', {
        signal: AbortSignal.timeout(10000),
        cache: 'no-store',
      });
      if (epoch === rev.current) {
        setBoard(data);
        failSync('');
        bump((v) => v + 1);
      }
    } catch (e) {
      if (epoch === rev.current) {
        if (e instanceof ApiError && [401, 403, 423].includes(e.status)) {
          setBoard(undefined);
          setService('');
          setToken('');
          setForm(false);
          setTurbo('');
        }
        failSync(String(e));
      }
    }
  }, []);
  useEffect(() => {
    let stop = false,
      timer: number;
    const sync = async () => {
      window.clearTimeout(timer);
      if (document.hidden || stop) return;
      await latest();
      if (!stop && !document.hidden) timer = window.setTimeout(sync, refresh);
    };
    void sync();
    document.addEventListener('visibilitychange', sync);
    return () => {
      stop = true;
      ++rev.current;
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', sync);
    };
  }, [latest, refresh]);
  useEffect(() => {
    if (!token) return;
    const timer = setTimeout(() => setToken(''), 120000);
    return () => clearTimeout(timer);
  }, [token]);
  useEffect(() => {
    const hide = () => {
      if (document.hidden) setToken('');
    };
    document.addEventListener('visibilitychange', hide);
    return () => document.removeEventListener('visibilitychange', hide);
  }, []);
  const perform = async (fn: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      await fn();
      await latest();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  const open = (value: Tab, id = '') => {
    setService('');
    setTab(value);
    setToken('');
    setError('');
    setTurbo('');
    select(id);
  };
  const start = (key?: Credential, action: EditMode = 'rotate') =>
    perform(async () => {
      setMfa((await request<{ totp: boolean }>('/auth/methods')).totp);
      setEditing(key);
      change(action);
      configure(draft(key));
      setTargets(key?.host_ids.filter((id) => hosts.some((h) => h.id === id)) || []);
      setDirect(key?.direct ?? false);
      setScopes(key?.scopes ?? ['monitor']);
      open('keys');
      setForm(true);
    });
  const canDirect = mutable(scopes);
  const cloudOnly = scopes.length > 0 && scopes.every(isCloudScope);
  const { valid, host_tags, tools, actions } = policy(limits, scopes);
  const needsHost = scopes.some((s) => !isCloudScope(s) && !(s === 'monitor' && host_tags.length));
  const minimal = editing && (changeMode === 'grace' || changeMode === 'enable');
  const patch = editing && (changeMode === 'policy' || changeMode === 'enable');
  const submitLabel = !editing
    ? t('签发密钥', 'Issue key')
    : changeMode === 'policy'
      ? t('保存权限', 'Save access')
      : changeMode === 'enable'
        ? t('重新启用', 'Re-enable')
        : changeMode === 'grace'
          ? t('平滑轮换', 'Rotate with grace period')
          : t('确认轮换', 'Rotate key');
  const warning =
    changeMode === 'grace'
      ? t(
          '新旧令牌在并行期间均有效，授权和到期时间保持不变。怀疑泄漏时请立即撤销。',
          'Both tokens retain access during overlap. Revoke immediately if compromised.',
        )
      : changeMode === 'policy'
        ? t(
            '保留现有令牌。更改范围、优先级或有效期会取消待执行请求，并清除无人值守、Turbo 及并行令牌。',
            'Keep this token. Policy changes cancel pending work and clear grants, Turbo and previous tokens.',
          )
        : changeMode === 'enable'
          ? t('重新启用后，持有者可再次调用授权工具。', 'This holder can call authorized tools again.')
          : t(
              '保存后旧密钥立即失效，取消待执行请求并清除 Turbo、无人值守授权。请更新客户端配置。',
              'The old token expires immediately. Pending work, Turbo and unattended grants will be cleared. Update client configuration.',
            );
  const narrow = (key: Credential, end: boolean) => {
    if (
      !confirm(
        (end
          ? t('立即使旧令牌失效？', 'Expire the previous token immediately?')
          : t(
              '停用并清除授权及待执行请求？已发出的命令无法撤回。',
              'Disable access, cancel pending work and clear grants? Sent commands cannot be recalled.',
            )) +
          ' ' +
          key.name,
      )
    )
      return;
    void perform(async () => {
      setService('');
      setTurbo('');
      await request('/clients/' + key.id, {
        method: 'PATCH',
        body: JSON.stringify({ version: key.version, ...(end ? { end_overlap: true } : { disabled: true }) }),
      });
    });
  };
  const removeInactive = (keys: Credential[]) => {
    const message = keys.length === 1
      ? t('删除密钥', 'Delete key') + ' “' + keys[0].name + '”'
      : t(`清理当前列表中 ${keys.length} 把已撤销或过期的密钥`,
          `Delete all ${keys.length} revoked or expired keys shown`);
    if (!confirm(message + t('？此操作无法撤销。调用与审计记录会保留。',
      '? This cannot be undone. Call and audit records will be kept.'))) return;
    void perform(async () => {
      await request('/clients/cleanup', {
        method: 'POST',
        body: JSON.stringify({ ids: keys.map((k) => k.id) }),
      });
    });
  };
  const issue = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (editing && !confirm(editing.name + ' · ' + warning)) return;
    if (
      !minimal &&
      canDirect &&
      direct &&
      !confirm(
        t('允许该密钥在所选主机上直接执行已授权操作？', 'Allow direct execution on the selected hosts?') +
          ' ' +
          targets.map(host).join(' · '),
      )
    )
      return;
    const f = new FormData(e.currentTarget);
    e.currentTarget
      .querySelectorAll<HTMLInputElement>('input[name=pw],input[name=otp]')
      .forEach((el) => (el.value = ''));
    void perform(async () => {
      const updates = minimal
        ? changeMode === 'grace'
          ? { grace_seconds: Number(f.get('grace')) }
          : { disabled: false }
        : {
            name: !editing || patch ? f.get('name') : undefined,
            host_ids: cloudOnly ? [] : targets,
            scopes,
            direct: canDirect && direct,
            days: f.get('days') ? Number(f.get('days')) : undefined,
            priority: Number(f.get('priority')),
            host_tags,
            tools,
            actions,
          };
      const res = await request<{ id: string; token?: string }>(
        editing ? '/clients/' + editing.id + (patch ? '' : '/rotate') : '/clients',
        {
          method: patch ? 'PATCH' : 'POST',
          body: JSON.stringify({
            ...updates,
            version: editing?.version,
            password: f.get('pw'),
            otp: f.get('otp') || '',
          }),
        },
      );
      setForm(false);
      if (res.token) {
        open('config', res.id);
        setToken(res.token);
      } else open('keys');
    });
  };
  const boost = (k: Credential, f?: FormData) =>
    perform(async () => {
      await request('/clients/' + k.id + '/turbo', {
        method: 'POST',
        body: JSON.stringify(
          f
            ? { minutes: Number(f.get('minutes')), password: f.get('pw'), otp: f.get('otp') || '' }
            : { minutes: 0 },
        ),
      });
      setTurbo('');
    });
  const decide = (id: string, approve: boolean) =>
    void perform(async () => {
      await request('/clients/requests/' + id, { method: 'POST', body: JSON.stringify({ approve }) });
    });
  const role: Record<string, string> = {
    monitor: t('监控与告警', 'Monitoring'),
    diagnose: t('只读诊断', 'Diagnostics'),
    projects: t('项目与发布记录', 'Projects'),
    terminal: t('共享终端读写', 'Shared terminals'),
    logs: t('容器、系统服务与本密钥任务日志（只读）', 'Container, service and own task logs (read-only)'),
    network: t('网络诊断', 'Network diagnostics') + ' · network_probe',
    'cloud.read': t('云 API 只读', 'Cloud API (read-only)') + ' · cloud.read',
    'cloud.write': t('云 API 写入与删除', 'Cloud API (write & delete)') + ' · cloud.write',
    files: t('文件读取与列表', 'Read files and directories'),
    containers: t('容器启停与重启', 'Container lifecycle'),
    compose: t('管理 Compose', 'Manage Compose'),
    deploy: t('服务部署', 'Deploy services'),
    database: t('数据库操作', 'Database operations'),
    shell: t('Shell 命令执行', 'Shell execution'),
    operate: t('旧版 SSH、Docker 与文件', 'Legacy SSH, Docker & files'),
  };
  const [collectOpen, setCollectOpen] = useState(false);
  const host = (id: string) => hosts.find((h) => h.id === id)?.name ?? id;
  const pending =
    board?.requests.filter((r) => ['pending', 'pending_approval'].includes(r.state || r.status)).length || 0;
  const tabs = [
    ['keys', KeyRound, t('访问密钥', 'Keys')],
    ['config', Braces, t('接入配置', 'Connect')],
    ['activity', ShieldCheck, t('审批与执行', 'Approvals')],
    ['calls', History, t('调用记录', 'Calls')],
  ] as const;
  const now = board?.server_time || Math.floor(Date.now() / 1000);
  useEffect(() => {
    if (!board || tab !== 'keys') return;
    const remaining = board.keys
      .filter((k) => !k.revoked && k.turbo_until && k.turbo_until > now)
      .map((k) => (k.turbo_until! - now) * 1000);
    if (!remaining.length) return;
    const timer = window.setTimeout(
      () => {
        if (!document.hidden) void latest();
      },
      Math.min(...remaining) + 50,
    );
    return () => window.clearTimeout(timer);
  }, [board, now, tab, latest]);
  const validKeys = board?.keys.filter((k) => !k.revoked && !k.disabled && k.expires > now) || [];
  const inactive = board?.keys.filter((k) => k.revoked || k.expires <= now) || [];
  const selectedKey = validKeys.find((k) => k.id === selected);
  const selectedService = validKeys.find((k) => k.id === service && withService(k.scopes));
  const authValue = (value: boolean | undefined, yes: string, no: string) =>
    syncError || value == null ? '—' : value ? yes : no;
  return (
    <section className="ca" aria-label={t('API 与客户端', 'API & clients')}>
      <header>
        <div>
          <h2>{t('外部客户端', 'External clients')}</h2>
          <p>
            {t(
              '按客户端分配主机和权限，跟踪每次调用。',
              'Scope host access per client and track tool calls.',
            )}
          </p>
        </div>
        <button onClick={() => void latest()} title={t('刷新', 'Refresh')} aria-label={t('刷新', 'Refresh')}>
          <RefreshCw size={15} />
        </button>
        {!form && (
          <button className="ca-primary" disabled={busy} onClick={() => void start()}>
            <Plus size={16} />
            {t('创建密钥', 'New key')}
          </button>
        )}
      </header>
      {board && !form && (
        <div className="ca-auth">
          <span>
            {t('Web 会话', 'Web session')}
            <b>{authValue(board.authenticated, t('已登录', 'Signed in'), t('已退出', 'Signed out'))}</b>
          </span>
          <span>
            {t('有效 API 密钥', 'Active API keys')}
            <b>{syncError ? '—' : validKeys.length}</b>
          </span>
          <span>
            {t('凭据库', 'Vault')}
            <b>{authValue(board.vault_unlocked, t('已解锁', 'Unlocked'), t('已锁定', 'Locked'))}</b>
          </span>
        </div>
      )}
      {board && !form && <div className="ca-collection">
        <button type="button" aria-expanded={collectOpen} onClick={()=>setCollectOpen(o=>!o)}>
          {t('独立采集授权','Collector grants')} {collectOpen?'−':'+'}
        </button>
        {collectOpen && <Unattended clientId="" name={t('独立采集','Collector')} t={t} host={host} />}
      </div>}
      {syncError && (
        <p role="alert">
          {board
            ? t('同步失败，显示上次数据。', 'Sync failed. Showing previous data.')
            : t('同步失败。', 'Sync failed.')}{' '}
          {syncError}
        </p>
      )}
      {error && (
        <div className="ca-alert" role="alert">
          {error}
          <button onClick={() => setError('')} aria-label={t('关闭', 'Dismiss')}>
            <X size={14} />
          </button>
        </div>
      )}
      {form ? (
        <form onSubmit={issue} className="ca-box ca-form">
          <h3>
            <KeyRound size={17} />
            {editing
              ? t('轮换密钥与权限', 'Rotate key and access')
              : t('创建客户端密钥', 'Create a client key')}
          </h3>
          {editing && (
            <>
              <label>
                {editing.name} · {editing.hint}…
              </label>
              {!editing.disabled && (
                <div className="ca-two">
                  <label>
                    {t('操作方式', 'Change type')}
                    <select value={changeMode} onChange={(e) => change(e.target.value as EditMode)}>
                      <option value="rotate">
                        {t('立即轮换，可修改授权', 'Rotate now and adjust access')}
                      </option>
                      <option value="grace">{t('平滑轮换，保留授权', 'Rotate with overlap')}</option>
                      <option value="policy">{t('只修改权限与名称', 'Edit policy without rotation')}</option>
                    </select>
                  </label>
                  {changeMode === 'grace' && (
                    <label>
                      {t('并行时间', 'Overlap duration')}
                      <select name="grace" defaultValue="300">
                        {[60, 300, 900, 1800, 3600].map((n) => (
                          <option key={n} value={n}>
                            {n / 60} min
                          </option>
                        ))}
                      </select>
                    </label>
                  )}
                </div>
              )}
              <p className="ca-warning">{warning}</p>
            </>
          )}
          {!minimal && (
            <>
              <div className="ca-two">
                <label>
                  {t('客户端名称', 'Client name')}
                  <input
                    name="name"
                    defaultValue={editing?.name}
                    disabled={!!editing && !patch}
                    placeholder="Gemini CLI"
                    maxLength={48}
                    required
                    autoFocus
                  />
                </label>
                <label>
                  {t('有效期', 'Validity')}
                  <select name="days" defaultValue={editing ? '' : '7'}>
                    {editing && (
                      <option value="">
                        {t('沿用原到期时间', 'Keep expiry')} · {format(editing.expires)}
                      </option>
                    )}
                    {[1, 7, 30, 90].map((n) => (
                      <option key={n} value={n}>
                        {n} {t('天', 'days')}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <fieldset hidden={cloudOnly} disabled={cloudOnly}>
                <legend>
                  {t('授权主机', 'Allowed hosts')} · {targets.length}
                </legend>
                <div className="ca-choices">
                  {hosts.map((h) => (
                    <label key={h.id}>
                      <input
                        type="checkbox"
                        checked={targets.includes(h.id)}
                        onChange={() => setTargets(toggle(targets, h.id))}
                      />
                      {h.name}
                      <small>{h.hostname}</small>
                    </label>
                  ))}
                </div>
              </fieldset>
              <fieldset>
                <legend>{t('权限范围', 'Scopes')}</legend>
                <div className="ca-choices">
                  {Object.entries(role)
                    .filter(([id]) => id !== 'operate' || editing?.scopes.includes('operate'))
                    .map(([id, label]) => (
                      <label key={id}>
                        <input
                          type="checkbox"
                          checked={scopes.includes(id)}
                          onChange={() => {
                            setScopes(toggle(scopes, id));
                            setDirect(false);
                          }}
                        />
                        {label}
                      </label>
                    ))}
                </div>
              </fieldset>
              <fieldset>
                <legend>
                  {t('关联工作空间与云账户', 'Associated workspace & cloud accounts')} ·{' '}
                  <code>{board?.cloud_workspace || 'personal'}</code>
                </legend>
                <p>
                  {t(
                    '此处的全局客户端密钥默认绑定个人工作空间（personal）。团队空间的云账户请前往对应工作空间的「服务与密钥」签发 ows_ 密钥。',
                    'Global client keys are scoped to the personal workspace by default. For team workspace cloud accounts, issue an ows_ key under that workspace.',
                  )}
                </p>
                {board?.cloud_accounts?.length ? (
                  <div className="ca-choices">
                    {board.cloud_accounts.map((acc) => (
                      <span
                        key={acc.account_id}
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.4rem',
                          padding: '0.35rem 0.6rem',
                          borderRadius: '6px',
                          border: '1px solid var(--border, rgba(128,128,128,0.28))',
                          fontSize: '0.85rem',
                          opacity: acc.enabled ? 1 : 0.6,
                        }}
                      >
                        <strong>{acc.name}</strong>
                        <code>{acc.provider}</code>
                        {acc.provider === 'cloudflare' && acc.provider_account_id && (
                          <small>ID:{acc.provider_account_id.slice(0, 8)}…</small>
                        )}
                        <small>
                          {acc.enabled ? acc.status : t('已停用', 'disabled')}
                          {acc.unattended ? ' · ' + t('独立运行', 'unattended') : ''}
                          {acc.shared && acc.source_ws ? ` · ${t('来自', 'from')} ${acc.source_ws}` : ''} ·{' '}
                          {acc.resource_count}
                        </small>
                      </span>
                    ))}
                  </div>
                ) : (
                  <p>
                    {t(
                      '当前 personal 工作空间暂未绑定云账户，请前往「工作空间 → 云账户」统一添加 Cloudflare / 阿里云 / 腾讯云 / Netcup。',
                      'No cloud accounts bound in the personal workspace yet. Add Cloudflare / Aliyun / Tencent / Netcup under Workspaces → Cloud accounts.',
                    )}
                  </p>
                )}
              </fieldset>
              {(scopes.includes('cloud.read') || scopes.includes('cloud.write')) && (
                <p className={scopes.includes('cloud.write') ? 'ca-warning' : undefined}>
                  {t(
                    'cloud.read 允许列出个人空间已绑定云账号并发起只读云 API 查询；cloud.write 允许执行云 API 增删改（高危删除默认走面板审批）。仅访问云 API 时无需选择主机。',
                    'cloud.read lists bound personal cloud accounts and allows read-only cloud API calls; cloud.write allows mutations (high-risk deletes default to panel approval). No hosts are required for cloud-only keys.',
                  )}
                </p>
              )}
              {scopes.includes('network') && (
                <p className={targets.length < 2 ? 'ca-warning' : undefined}>
                  {t(
                    '网络诊断仅限两台不同的已选主机。可在下方限制探测类型，动态标签不授予探测权限。',
                    'Network probes need two distinct selected hosts. Limit probe types below. Tags do not grant network access.',
                  )}
                </p>
              )}
              <PolicyFields
                form={limits}
                change={configure}
                scopes={scopes}
                t={t}
                priority={editing?.priority}
              />
              {scopes.includes('shell') && (
                <p className="ca-warning">
                  {t(
                    'Shell 具有主机账号的全部命令权限。若仅需管理容器，请单独选择容器权限。',
                    'Shell grants the full command access of the host account. For containers alone, use the container scope.',
                  )}
                </p>
              )}
              {editing?.scopes.includes('operate') &&
                scopes.includes('projects') &&
                scopes.includes('operate') && (
                  <p>
                    {t(
                      '旧版操作权限与项目权限同时保留时，仍允许发布现有服务、管理项目数据库。',
                      'Keeping both legacy operations and project access also permits deployment and project database operations.',
                    )}
                  </p>
                )}
              {canDirect && (
                <div className="ca-risk">
                  <label>
                    <input type="checkbox" checked={direct} onChange={(e) => setDirect(e.target.checked)} />
                    {t('允许直控，跳过逐次审批', 'Direct execution without per-action approval')}
                  </label>
                  <p>
                    {direct
                      ? t(
                          '持有者可直接执行已授权的操作。仅为可信客户端开启。',
                          'The holder can perform the selected actions directly. Enable only for trusted clients.',
                        )
                      : t(
                          '执行、文件和变更请求需逐次审批。共享终端还需在对应终端标签页开启 AI 接管。',
                          'Approve commands and file access here. Terminal input also requires AI control on the shared tab.',
                        )}
                  </p>
                </div>
              )}
            </>
          )}
          <div className="ca-two">
            <Recheck t={t} mfa={mfa} />
          </div>
          <footer>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setForm(false);
                setError('');
              }}
            >
              {t('取消', 'Cancel')}
            </button>
            <button
              type="submit"
              className="ca-primary"
              disabled={
                busy ||
                (!minimal &&
                  (!valid ||
                    (!targets.length && needsHost) ||
                    !scopes.length))
              }
            >
              {submitLabel}
              <ArrowRight size={15} />
            </button>
          </footer>
        </form>
      ) : (
        <>
          <nav aria-label={t('客户端管理', 'Client management')}>
            {tabs.map(([value, Icon, label]) => (
              <button
                disabled={busy}
                key={value}
                data-on={tab === value}
                aria-current={tab === value ? 'page' : undefined}
                onClick={() => {
                  if (tab !== value) open(value);
                }}
              >
                <Icon size={15} />
                {label}
                {value === 'activity' && pending > 0 && <b>{pending}</b>}
              </button>
            ))}
          </nav>
          {!syncError && !board && <p role="status">{t('正在同步…', 'Syncing…')}</p>}
          {board && tab === 'config' && (
            <>
              {validKeys.length > 0 && (
                <div className="ca-select">
                  <KeyRound size={15} />
                  <select
                    aria-label={t('关联密钥', 'Target key')}
                    value={selectedKey?.id || ''}
                    onChange={(e) => open('config', e.target.value)}
                  >
                    <option value="">{t('通用配置', 'Generic config')}</option>
                    {validKeys.map((k) => (
                      <option value={k.id} key={k.id}>
                        {k.name} · {k.hint}…
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <ClientConfig
                key={selectedKey?.id || ''}
                selected={selectedKey}
                initial={clientMode(selectedKey?.name || '')}
                origin={board.origin}
                t={t}
                issued={token}
                hide={() => setToken('')}
              />
            </>
          )}
          {board && tab === 'keys' && (
            <>
              {!board.keys.length && (
                <section className="ca-box ca-empty">
                  <Plug size={26} />
                  <h3>
                    {t('还没有客户端密钥', 'No client keys yet')}
                  </h3>
                  <p>
                    {t(
                      '默认仅读取监控数据，密钥可随时撤销。',
                      'Read-only monitoring by default. Revoke access at any time.',
                    )}
                  </p>
                  <button onClick={() => open('config')}>
                    <Braces size={15} />
                    {t('查看接入配置', 'View client setup')}
                  </button>
                </section>
              )}
              {board.keys.length > 0 && (
                <p>
                  {t(
                    'Web 退出后密钥仍可用。缓存查询无需解锁。SSH 默认需要解锁，管理员可以为指定密钥和主机启用无人值守。',
                    'Signing out does not revoke API keys. Cached data stays available. SSH requires an unlocked vault unless unattended access has been granted.',
                  )}
                </p>
              )}
              {inactive.length > 1 && (
                <div>
                  <button disabled={busy || !!syncError} onClick={() => removeInactive(inactive)}>
                    <Trash2 size={14} />
                    {t('清理已撤销或过期密钥', 'Clear revoked or expired keys')} · {inactive.length}
                  </button>
                </div>
              )}
              {board.keys.map((k) => {
                const unexpired = !k.revoked && k.expires > now;
                const active = unexpired && !k.disabled;
                const grace = active && !!k.previous_until && k.previous_until > now;
                const canTurbo =
                  active && !grace && !k.direct && mutable(k.scopes) && (k.host_ids.length > 0 || k.scopes.includes('cloud.write'));
                const hot = canTurbo && !!k.turbo_until && k.turbo_until > now;
                const label = k.revoked
                  ? t('已撤销', 'Revoked')
                  : !unexpired
                    ? t('已过期', 'Expired')
                    : k.disabled
                      ? t('已停用', 'Disabled')
                      : k.direct
                        ? t('直控', 'Direct')
                        : hot
                          ? 'Turbo'
                          : canTurbo
                            ? t('需审批', 'Approval')
                            : t('只读', 'Read only');
                return (
                  <article key={k.id} className="ca-box ca-key" data-expired={!active}>
                    <header>
                      <h3>{k.name}</h3>
                      <code>{k.hint}…</code>
                      <span data-risk={Boolean(hot || k.direct)}>{label}</span>
                    </header>
                    <p>
                      <strong>
                        {[...k.host_ids.map(host), ...(k.host_tags || []).map((x) => '#' + x)].join(' · ') ||
                          (k.scopes.length > 0 && k.scopes.every(isCloudScope)
                            ? t('个人空间 · 云 API', 'Personal workspace · Cloud API')
                            : t('主机已移除', 'Host removed'))}
                      </strong>{' '}
                      · {k.scopes.map((s) => role[s] || s).join(' · ')}
                    </p>
                    {(k.scopes.includes('cloud.read') || k.scopes.includes('cloud.write')) && (
                      <small>
                        {t('关联云空间', 'Cloud workspace')}: <code>{board.cloud_workspace || 'personal'}</code> ·{' '}
                        {t(
                          `可访问 ${board.cloud_accounts?.filter((a) => a.enabled).length ?? 0} 个已启用云账户`,
                          `${board.cloud_accounts?.filter((a) => a.enabled).length ?? 0} enabled cloud accounts`,
                        )}
                        {board.cloud_accounts?.filter((a) => a.enabled).length
                          ? ' (' +
                            board.cloud_accounts
                              .filter((a) => a.enabled)
                              .map(
                                (a) =>
                                  `${a.name}[${a.provider}${a.unattended ? '/独立' : ''}${a.shared && a.source_ws ? `/共享:${a.source_ws}` : ''}]`,
                              )
                              .join(', ') +
                            ')'
                          : ''}
                      </small>
                    )}
                    {!!k.effective_tools?.length && (
                      <details style={{ margin: '0.2rem 0' }}>
                        <summary style={{ cursor: 'pointer', fontSize: '0.84rem' }}>
                          {t('实际生效工具清单', 'Effective tools')} · {k.effective_tools.length}
                          {k.tools?.length
                            ? ` (${t('已启用白名单', 'allowlist active')})`
                            : ` (${t('跟随权限范围自动同步', 'auto-synced with scopes')})`}
                        </summary>
                        <p style={{ marginTop: '0.25rem', fontSize: '0.8rem', lineHeight: 1.5 }}>
                          {k.effective_tools.join(' · ')}
                        </p>
                      </details>
                    )}
                    {Object.entries(k.actions || {}).map(([tool, ops]) => (
                      <small key={tool}>
                        {tool} · {ops.join(' / ')}
                      </small>
                    ))}
                    {grace && (
                      <p className="ca-warning">
                        {t('旧令牌并行至', 'Previous token until')} {format(k.previous_until!)} ·{' '}
                        {k.previous_hint}…
                      </p>
                    )}
                    <small>
                      {active && (
                        <>
                          {k.last_used && now - k.last_used <= 120
                            ? t('两分钟内有调用', 'Used in last 2 min')
                            : t('暂无近期调用', 'No recent calls')}{' '}
                          ·{' '}
                        </>
                      )}
                      {t('到期', 'Expires')} {format(k.expires)} · {t('上次调用', 'Last used')}{' '}
                      {k.last_used ? format(k.last_used) : '—'}
                    </small>
                    <footer>
                      {hot && (
                        <small className="ca-warning">
                          {t('恢复审批', 'Approvals resume')} {format(k.turbo_until!)}
                        </small>
                      )}
                      {active && (
                        <button disabled={busy} onClick={() => open('config', k.id)}>
                          <Braces size={14} />
                          {t('配置与测试', 'Configure')}
                        </button>
                      )}
                      <button disabled={busy} onClick={() => open('calls', k.id)}>
                        <History size={14} />
                        {t('查看调用', 'Calls')}
                      </button>
                      {!unexpired && (
                        <button disabled={busy || !!syncError} onClick={() => removeInactive([k])}>
                          <Trash2 size={14} />
                          {t('删除', 'Delete')}
                        </button>
                      )}
                      {active && withService(k.scopes) && (
                        <button
                          disabled={busy}
                          aria-expanded={service === k.id}
                          onClick={() => {
                            setTurbo('');
                            setService(service === k.id ? '' : k.id);
                          }}
                        >
                          {t('无人值守', 'Unattended')}
                        </button>
                      )}
                      {active && (
                        <>
                          <button disabled={busy} onClick={() => void start(k, 'policy')}>
                            {t('编辑权限', 'Edit policy')}
                          </button>
                          <button disabled={busy} onClick={() => void start(k, 'rotate')}>
                            {t('轮换密钥', 'Rotate')}
                          </button>
                        </>
                      )}
                      {canTurbo && (
                        <button
                          disabled={busy}
                          data-risk={Boolean(hot)}
                          onClick={() => {
                            if (hot) void boost(k);
                            else if (turbo === k.id) setTurbo('');
                            else
                              void perform(async () => {
                                setMfa((await request<{ totp: boolean }>('/auth/methods')).totp);
                                setService('');
                                setTurbo(k.id);
                              });
                          }}
                        >
                          <Zap size={14} />
                          {hot ? t('关闭 Turbo', 'Stop Turbo') : 'Turbo'}
                        </button>
                      )}
                      {active && (
                        <button disabled={busy} onClick={() => narrow(k, false)}>
                          {t('停用', 'Disable')}
                        </button>
                      )}
                      {unexpired && k.disabled && (
                        <button disabled={busy} onClick={() => void start(k, 'enable')}>
                          {t('重新启用', 'Re-enable')}
                        </button>
                      )}
                      {grace && (
                        <button disabled={busy} onClick={() => narrow(k, true)}>
                          {t('结束并行', 'End overlap')}
                        </button>
                      )}
                      {unexpired && (
                        <button
                          disabled={busy}
                          onClick={() => {
                            if (
                              confirm(
                                t(
                                  '撤销此密钥并取消待审批请求？',
                                  'Revoke this key and cancel pending actions?',
                                ) +
                                  ' ' +
                                  k.name,
                              )
                            )
                              void perform(async () => {
                                setTurbo('');
                                await request('/clients/' + k.id, { method: 'DELETE' });
                              });
                          }}
                        >
                          {t('撤销', 'Revoke')}
                        </button>
                      )}
                    </footer>
                    {selectedService?.id === k.id && (
                      <Unattended key={k.hint} clientId={k.id} name={k.name} t={t} host={host} />
                    )}
                    {canTurbo && !hot && turbo === k.id && (
                      <form
                        className="ca-form ca-boost"
                        onSubmit={(e) => {
                          e.preventDefault();
                          void boost(k, new FormData(e.currentTarget));
                        }}
                      >
                        <p className="ca-warning">
                          {t(
                            '限时免审批执行上述主机的已授权操作。锁定凭据库或重启服务会提前结束 Turbo。已有待审请求仍需确认。',
                            'Allow authorized actions on these hosts without approval for a limited time. Locking the vault or restarting ends Turbo early. Existing requests still need approval.',
                          )}
                        </p>
                        <div className="ca-two">
                          <label>
                            {t('Turbo 时长', 'Turbo duration')}
                            <select name="minutes" defaultValue="5">
                              {[5, 15, 30].map((n) => (
                                <option value={n} key={n}>
                                  {n} {t('分钟', 'min')}
                                </option>
                              ))}
                            </select>
                          </label>
                          <Recheck t={t} mfa={mfa} />
                        </div>
                        <footer>
                          <button type="button" disabled={busy} onClick={() => setTurbo('')}>
                            {t('取消', 'Cancel')}
                          </button>
                          <button className="ca-primary" type="submit" disabled={busy}>
                            <Zap size={15} />
                            {t('开启 Turbo', 'Start Turbo')}
                          </button>
                        </footer>
                      </form>
                    )}
                  </article>
                );
              })}
            </>
          )}
          {board && tab === 'activity' && (
            <Approvals
              rows={board.requests}
              t={t}
              host={host}
              busy={busy}
              decide={decide}
              cancel={(id) =>
                void perform(async () => {
                  await request('/clients/requests/' + id + '/cancel', { method: 'POST', body: '{}' });
                })
              }
            />
          )}
          {board && tab === 'calls' && (
            <Calls credentials={board.keys} t={t} host={host} initial={selected} revision={revision} />
          )}
        </>
      )}
    </section>
  );
}
