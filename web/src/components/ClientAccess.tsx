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
  Zap,
} from 'lucide-react';
import { Approvals, Calls, type Change } from './ClientActivity';
import { Recheck, Unattended } from './Unattended';
import ClientConfig from './ClientConfig';
import { clientMode } from './clientTemplates';
import { ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { HostDto } from '../types';
import {
  Button,
  ConfirmModal,
  DirtyBadge,
  EmptyState,
  ErrorBanner,
  Pagination,
  SearchInput,
  Select,
  Skeleton,
  StatusBadge,
  useDirtyGuard,
  useToast,
} from '../ui';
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
  const toast = useToast();
  const [board, setBoard] = useState<Board>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [service, setService] = useState('');
  const [editing, setEditing] = useState<Credential>();
  const [changeMode, change] = useState<EditMode>('rotate');
  const [limits, configure] = useState(() => draft());
  const [form, setForm] = useState(false);
  const [formDirty, setFormDirty] = useState(false);
  const [keyQuery, setKeyQuery] = useState('');
  const [keyStatus, setKeyStatus] = useState('');
  const [keySort, setKeySort] = useState<'created' | 'name' | 'expires' | 'last_used'>('created');
  const [keyPage, setKeyPage] = useState(1);
  const [pickedInactive, setPickedInactive] = useState<string[]>([]);
  const [confirmDlg, setConfirmDlg] = useState<{
    title: string;
    description?: string;
    impacts: string[];
    confirmLabel?: string;
    onConfirm: () => Promise<void> | void;
  } | null>(null);
  const [token, setToken] = useState('');
  const keyPageSize = 8;
  useDirtyGuard(form && formDirty);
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
      setFormDirty(false);
      open('keys');
      setForm(true);
    });
  const closeForm = () => {
    if (busy) return;
    if (formDirty) {
      setConfirmDlg({
        title: t('放弃未保存的密钥配置？', 'Discard unsaved key changes?'),
        impacts: [t('当前表单中尚未提交的权限、主机或轮换设置将丢失', 'Unsaved scopes, host targets, or rotation changes will be lost')],
        confirmLabel: t('放弃并关闭', 'Discard & close'),
        onConfirm: () => {
          setFormDirty(false);
          setForm(false);
          setError('');
        },
      });
      return;
    }
    setForm(false);
    setError('');
  };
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
    setConfirmDlg({
      title: end
        ? t(`立即结束并行令牌 · ${key.name}`, `End token overlap · ${key.name}`)
        : t(`停用密钥 · ${key.name}`, `Disable key · ${key.name}`),
      description: end
        ? t('旧令牌将立即失效，仅新令牌可继续访问。', 'The previous token expires immediately; only the new token remains valid.')
        : t('停用后持有者将无法继续调用任何工具。', 'The holder will no longer be able to call any tools.'),
      impacts: end
        ? [t(`旧令牌前缀 ${key.previous_hint || '—'}… 立即失效`, `Previous token ${key.previous_hint || '—'}… stops working immediately`)]
        : [
            t(`停用密钥 ${key.name} (${key.hint}…)`, `Disables key ${key.name} (${key.hint}…)`),
            t('取消该密钥的待执行请求，并清除无人值守及 Turbo 状态', 'Cancels pending requests and clears unattended / Turbo grants'),
            t('已发出的命令无法撤回', 'Already-sent commands cannot be recalled'),
          ],
      confirmLabel: end ? t('结束并行', 'End overlap') : t('确认停用', 'Disable key'),
      onConfirm: () =>
        perform(async () => {
          setService('');
          setTurbo('');
          await request('/clients/' + key.id, {
            method: 'PATCH',
            body: JSON.stringify({ version: key.version, ...(end ? { end_overlap: true } : { disabled: true }) }),
          });
          toast.push(end ? t('已结束旧令牌并行期', 'Token overlap ended') : t(`已停用密钥 ${key.name}`, `Disabled ${key.name}`), 'success');
        }),
    });
  };
  const removeInactive = (keys: Credential[]) => {
    setConfirmDlg({
      title:
        keys.length === 1
          ? t(`删除密钥「${keys[0].name}」`, `Delete key "${keys[0].name}"`)
          : t(`批量删除 ${keys.length} 把失效密钥`, `Delete ${keys.length} inactive keys`),
      description: t('此操作无法撤销，调用日志与审计记录会保留。', 'This cannot be undone. Call logs and audit history are preserved.'),
      impacts: [
        ...keys.slice(0, 6).map((k) => `${k.name} (${k.hint}…)`),
        ...(keys.length > 6 ? [t(`以及其他 ${keys.length - 6} 把密钥`, `and ${keys.length - 6} more key(s)`)] : []),
      ],
      confirmLabel: t(`确认删除 (${keys.length})`, `Delete (${keys.length})`),
      onConfirm: () =>
        perform(async () => {
          await request('/clients/cleanup', {
            method: 'POST',
            body: JSON.stringify({ ids: keys.map((k) => k.id) }),
          });
          setPickedInactive([]);
          toast.push(t(`已清理 ${keys.length} 把失效密钥`, `Deleted ${keys.length} inactive key(s)`), 'success');
        }),
    });
  };
  const executeIssue = (payload: {
    name?: FormDataEntryValue | null;
    days?: FormDataEntryValue | null;
    priority?: FormDataEntryValue | null;
    grace?: FormDataEntryValue | null;
    pw: FormDataEntryValue | null;
    otp: FormDataEntryValue | null;
  }) => {
    void perform(async () => {
      const updates = minimal
        ? changeMode === 'grace'
          ? { grace_seconds: Number(payload.grace) }
          : { disabled: false }
        : {
            name: !editing || patch ? payload.name : undefined,
            host_ids: cloudOnly ? [] : targets,
            scopes,
            direct: canDirect && direct,
            days: payload.days ? Number(payload.days) : undefined,
            priority: Number(payload.priority),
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
            password: payload.pw,
            otp: payload.otp || '',
          }),
        },
      );
      setFormDirty(false);
      setForm(false);
      toast.push(editing ? t('密钥配置已更新并即时生效', 'Key policy updated') : t('新客户端密钥已签发', 'Client key issued'), 'success');
      if (res.token) {
        open('config', res.id);
        setToken(res.token);
      } else open('keys');
    });
  };
  const issue = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busy) return;
    const f = new FormData(e.currentTarget);
    const payload = {
      name: f.get('name'),
      days: f.get('days'),
      priority: f.get('priority'),
      grace: f.get('grace'),
      pw: f.get('pw'),
      otp: f.get('otp'),
    };
    e.currentTarget
      .querySelectorAll<HTMLInputElement>('input[name=pw],input[name=otp]')
      .forEach((el) => (el.value = ''));
    if (editing || (!minimal && canDirect && direct)) {
      const impacts: string[] = [];
      if (editing) impacts.push(`${editing.name} · ${warning}`);
      if (!minimal && canDirect && direct) {
        impacts.push(
          t('已启用直控模式，授权操作将跳过逐次审批：', 'Direct execution skips per-action approval on: ') +
            (targets.map(host).join(' · ') || t('个人云空间', 'personal cloud workspace')),
        );
      }
      setConfirmDlg({
        title: editing ? `${submitLabel} · ${editing.name}` : t('确认签发直控密钥', 'Confirm direct-execution key'),
        impacts,
        confirmLabel: submitLabel,
        onConfirm: () => executeIssue(payload),
      });
      return;
    }
    executeIssue(payload);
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
        <div style={{ marginBottom: 12 }}>
          <ErrorBanner
            title={
              board
                ? t('同步失败（显示上次缓存数据）', 'Sync failed (showing cached data)')
                : t('加载客户端密钥失败', 'Failed to load client keys')
            }
            message={syncError}
            onRetry={() => void latest()}
          />
        </div>
      )}
      {error && (
        <div style={{ marginBottom: 12 }}>
          <ErrorBanner message={error} onDismiss={() => setError('')} />
        </div>
      )}
      {form ? (
        <form
          onSubmit={issue}
          onInput={() => setFormDirty(true)}
          onChange={() => setFormDirty(true)}
          className="ca-box ca-form"
        >
          <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <KeyRound size={17} />
            {editing
              ? changeMode === 'policy'
                ? t('编辑密钥权限', 'Edit key policy')
                : t('轮换密钥与权限', 'Rotate key and access')
              : t('创建客户端密钥', 'Create a client key')}
            <DirtyBadge dirty={formDirty} />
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
            <Button variant="secondary" disabled={busy} onClick={closeForm}>
              {t('取消', 'Cancel')}
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={busy}
              disabled={
                !minimal &&
                (!valid || (!targets.length && needsHost) || !scopes.length)
              }
            >
              {submitLabel}
              <ArrowRight size={15} />
            </Button>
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
          {!syncError && !board && <Skeleton rows={3} label={t('正在同步客户端密钥…', 'Syncing client keys…')} />}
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
                <EmptyState
                  icon={<Plug size={24} />}
                  title={t('还没有客户端密钥', 'No client keys yet')}
                  description={t(
                    '默认仅授予只读监控权限，可按主机与云空间精确限制范围，密钥可随时轮换或撤销。',
                    'Read-only monitoring by default. Scope per host or cloud workspace and rotate or revoke anytime.',
                  )}
                  actions={
                    <>
                      <Button variant="primary" icon={<Plus size={15} />} onClick={() => void start()}>
                        {t('创建密钥', 'New key')}
                      </Button>
                      <Button icon={<Braces size={15} />} onClick={() => open('config')}>
                        {t('查看接入配置', 'View client setup')}
                      </Button>
                    </>
                  }
                />
              )}
              {board.keys.length > 0 && (() => {
                const statusOf = (k: Credential) => {
                  const unexpired = !k.revoked && k.expires > now;
                  if (k.revoked) return 'revoked';
                  if (!unexpired) return 'expired';
                  if (k.disabled) return 'disabled';
                  return 'active';
                };
                const filteredKeys = board.keys
                  .filter((k) => {
                    if (keyStatus && statusOf(k) !== keyStatus) return false;
                    const q = keyQuery.trim().toLowerCase();
                    if (
                      q &&
                      ![k.name, k.hint, ...k.scopes, ...(k.effective_tools || []), ...k.host_ids.map(host)]
                        .join(' ')
                        .toLowerCase()
                        .includes(q)
                    ) {
                      return false;
                    }
                    return true;
                  })
                  .sort((a, b) => {
                    if (keySort === 'name') return a.name.localeCompare(b.name);
                    if (keySort === 'expires') return a.expires - b.expires;
                    if (keySort === 'last_used') return (b.last_used || 0) - (a.last_used || 0);
                    return 0;
                  });
                const safePage = Math.min(keyPage, Math.max(1, Math.ceil(filteredKeys.length / keyPageSize)));
                const visibleKeys = filteredKeys.slice((safePage - 1) * keyPageSize, safePage * keyPageSize);
                const selectedInactiveKeys = inactive.filter((k) => pickedInactive.includes(k.id));
                return (
                  <>
                    <p>
                      {t(
                        'Web 退出后密钥仍可用。已授权的无人值守主机与独立云账户在锁库或重启后仍可执行。',
                        'Signing out does not revoke API keys. Delegated hosts and unattended cloud accounts keep working after lock or restart.',
                      )}
                    </p>
                    <div className="ui-toolbar">
                      <SearchInput
                        value={keyQuery}
                        onChange={(v) => {
                          setKeyQuery(v);
                          setKeyPage(1);
                        }}
                        placeholder={t('搜索密钥名称、前缀、权限、工具或主机', 'Search key name, prefix, scope, tool, or host')}
                      />
                      <Select
                        aria-label={t('按状态筛选密钥', 'Filter keys by status')}
                        value={keyStatus}
                        onChange={(e) => {
                          setKeyStatus(e.target.value);
                          setKeyPage(1);
                        }}
                        style={{ width: 'auto' }}
                      >
                        <option value="">{t('全部状态', 'All states')}</option>
                        <option value="active">{t('有效', 'Active')}</option>
                        <option value="disabled">{t('已停用', 'Disabled')}</option>
                        <option value="revoked">{t('已撤销', 'Revoked')}</option>
                        <option value="expired">{t('已过期', 'Expired')}</option>
                      </Select>
                      <Select
                        aria-label={t('排序方式', 'Sort keys')}
                        value={keySort}
                        onChange={(e) =>
                          setKeySort(e.target.value as 'created' | 'name' | 'expires' | 'last_used')
                        }
                        style={{ width: 'auto' }}
                      >
                        <option value="created">{t('默认排序', 'Default order')}</option>
                        <option value="name">{t('按名称排序', 'Sort by name')}</option>
                        <option value="expires">{t('按到期时间', 'Sort by expiry')}</option>
                        <option value="last_used">{t('按最近调用', 'Sort by last used')}</option>
                      </Select>
                      {inactive.length > 1 && (
                        <Button
                          size="sm"
                          variant="danger"
                          disabled={busy || !!syncError}
                          icon={<Trash2 size={14} />}
                          onClick={() => removeInactive(inactive)}
                        >
                          {t('一键清理失效', 'Clear inactive')} · {inactive.length}
                        </Button>
                      )}
                    </div>
                    {selectedInactiveKeys.length > 0 && (
                      <div className="ui-batch-bar">
                        <strong>
                          {t(
                            `已选 ${selectedInactiveKeys.length} 把失效密钥`,
                            `${selectedInactiveKeys.length} inactive key(s) selected`,
                          )}
                        </strong>
                        <div style={{ display: 'flex', gap: 8 }}>
                          <Button
                            size="sm"
                            variant="danger"
                            icon={<Trash2 size={13} />}
                            onClick={() => removeInactive(selectedInactiveKeys)}
                          >
                            {t('批量删除', 'Delete selected')}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => setPickedInactive([])}>
                            {t('取消选择', 'Clear')}
                          </Button>
                        </div>
                      </div>
                    )}
                    {!filteredKeys.length && (
                      <EmptyState
                        title={t('无匹配的客户端密钥', 'No matching client keys')}
                        actions={
                          <Button
                            onClick={() => {
                              setKeyQuery('');
                              setKeyStatus('');
                              setKeyPage(1);
                            }}
                          >
                            {t('清除筛选', 'Reset filters')}
                          </Button>
                        }
                      />
                    )}
                    {visibleKeys.map((k) => {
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
                      const badgeKey = k.revoked
                        ? 'revoked'
                        : !unexpired
                          ? 'expired'
                          : k.disabled
                            ? 'disabled'
                            : k.direct || hot
                              ? 'warning'
                              : 'active';
                      return (
                        <article key={k.id} className="ca-box ca-key" data-expired={!active}>
                          <header>
                            {!unexpired && (
                              <input
                                type="checkbox"
                                aria-label={t(`选择失效密钥 ${k.name}`, `Select inactive key ${k.name}`)}
                                checked={pickedInactive.includes(k.id)}
                                onChange={() =>
                                  setPickedInactive((prev) =>
                                    prev.includes(k.id) ? prev.filter((x) => x !== k.id) : [...prev, k.id],
                                  )
                                }
                              />
                            )}
                            <h3>{k.name}</h3>
                            <code>{k.hint}…</code>
                            <StatusBadge status={badgeKey} label={label} />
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
                          onClick={() =>
                            setConfirmDlg({
                              title: t(`撤销密钥「${k.name}」`, `Revoke key "${k.name}"`),
                              description: t(
                                '撤销后该令牌永久失效，无法重新启用。',
                                'Revoking permanently invalidates this key and cannot be undone.',
                              ),
                              impacts: [
                                t(`令牌 ${k.hint}… 立即停止所有 MCP / REST / OpenAI 调用`, `Token ${k.hint}… immediately loses MCP / REST / OpenAI access`),
                                t('取消所有待审批任务并回收无人值守授权', 'Cancels pending requests and revokes unattended grants'),
                              ],
                              confirmLabel: t('确认撤销', 'Revoke key'),
                              onConfirm: () =>
                                perform(async () => {
                                  setTurbo('');
                                  await request('/clients/' + k.id, { method: 'DELETE' });
                                  toast.push(t(`已撤销密钥 ${k.name}`, `Revoked ${k.name}`), 'success');
                                }),
                            })
                          }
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
                    <Pagination
                      page={safePage}
                      pageSize={keyPageSize}
                      total={filteredKeys.length}
                      onPageChange={setKeyPage}
                    />
                  </>
                );
              })()}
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
      {confirmDlg && (
        <ConfirmModal
          open
          title={confirmDlg.title}
          description={confirmDlg.description}
          impacts={confirmDlg.impacts}
          confirmLabel={confirmDlg.confirmLabel}
          busy={busy}
          onCancel={() => setConfirmDlg(null)}
          onConfirm={async () => {
            const fn = confirmDlg.onConfirm;
            setConfirmDlg(null);
            await fn();
          }}
        />
      )}
    </section>
  );
}
