import { FullscreenButton } from './FullscreenButton';
import { Maintenance } from './Maintenance';
import { Authenticator, randomSecret } from './Authenticator';
import { SecurityMethods } from './SecurityMethods';
import { useEffect, useState, lazy, Suspense, type FormEvent } from 'react';
import {
  Activity,
  Lock,
  LogOut,
  RefreshCw,
  ShieldCheck,
  Users as MemberIcon,
  Fingerprint,
  Bot,
  KeyRound,
  Plug,
  Timer,
  History,
  BookOpen,
  Layers3,
  Settings2,
} from 'lucide-react';
import { request } from '../lib/api';
import { useLive, useLivePoll, type Host } from './useLive';
export { useLive } from './useLive';
import { useI18n } from '../lib/i18n';
import type { AuthStatus, HostDto } from '../types';
import { Brand } from './Sidebar';
import { SparkChart } from './SparkChart';
import { AgentPanel, RecoveryCodes, Replay, DockerCenter } from './AccessAndFleet';
import { Liquid } from './Liquid';
const ClientAccess = lazy(() => import('./ClientAccess'));
const Rich = lazy(() => import('./RichMessage'));
type Metric = Pick<Host, 'cpu' | 'ram' | 'disk'> & { time: number };
type Job = {
  id: number;
  kind: string;
  actor: string;
  target: string;
  report: string;
  started: number;
  finished?: number;
  status: string;
};
type Review = {
  details: string;
  id: string;
  title: string;
  host: string;
  kind: string;
  risk: string;
  decision?: string;
  by?: string;
};
type Props = {
  mode: 'users' | 'compose' | 'ops';
  openClients?: boolean;
  onProjects: (hostId: string) => void;
  onDiagnose: (id: string, prompt: string) => void;
  hosts: HostDto[];
  auth: AuthStatus;
  selected: string | null;
  refresh: () => void;
};
type User = { workspace_only?: boolean; username: string; role: string; disabled: boolean; mfa: boolean };
type Project = { Name: string; Status: string; ConfigFiles: string };
type Policy = {
  cpu: number;
  ram: number;
  disk: number;
  duration: number;
  mute_until: number;
  inspection: number;
  backup: number;
  dual: boolean;
};
type Config = { policy: Policy; channels: string[]; encrypted_backup: boolean; background_ai: boolean };
export type Book = { title: string; body: string; id: string };
const scheduled = (unix?: number | null) =>
  unix
    ? new Date(unix * 1000).toLocaleString(undefined, {
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      })
    : '—';
const date = (unix?: number | null) => (unix ? new Date(unix * 1000).toLocaleString() : '—');
const post = <T,>(path: string, data: unknown, method = 'POST') =>
  request<T>(path, { method, body: JSON.stringify(data) });
const msg = (err: unknown) => (err instanceof Error ? err.message : String(err));
export function Duty({
  auth,
  unlock,
  logout,
  workspace,
}: {
  workspace: () => void;
  auth: AuthStatus;
  unlock: () => void;
  logout: () => void;
}) {
  return (
    <main className="ops duty">
      <div className="ops-inner">
        <div className="ops-flex">
          <Brand />
          <span className="spacer" />
          <FullscreenButton />
          <Lock size={15} />
          {auth.username} · {auth.role}
          {auth.role === 'admin' && <button onClick={unlock}>解锁凭据库</button>}
          <button onClick={workspace}>工作空间</button>
          <button onClick={logout}>
            <LogOut size={15} />
            退出
          </button>
        </div>
        {auth.role !== 'admin' && <SecurityMethods auth={auth} member />}
        {auth.role === 'approver' && <ReviewPanel />}
        <Overview locked />
      </div>
    </main>
  );
}
function ReviewPanel() {
  const [items, set] = useState<Review[]>([]),
    [error, fail] = useState('');
  const reload = () =>
    request<Review[]>('/ops/reviews')
      .then(set)
      .catch((e) => fail(msg(e)));
  useEffect(() => {
    void reload();
  }, []);
  return (
    <section className="ops-panel">
      <h3>
        独立审批 · AI 提案{' '}
        <button onClick={reload}>
          <RefreshCw size={13} />
        </button>
      </h3>
      <p>审批后仍需管理员在 AI 助手确认执行。拒绝后该提案不能执行。</p>
      {error && <p role="alert">{error}</p>}
      {!items.length && <p>暂无待审批提案</p>}
      {items.map((v) => (
        <div className="ops-row" key={v.id}>
          <details>
            <summary>
              {v.host} · {v.title}
            </summary>
            <pre>{v.details}</pre>
          </details>
          <span>
            {v.kind} · {v.risk}
          </span>
          <span className="spacer" />
          {v.decision ? (
            <span>
              {v.by} · {v.decision}
            </span>
          ) : (
            ['accept', 'reject'].map((d) => (
              <button
                key={d}
                onClick={() => {
                  if (confirm(v.title + ' · ' + d + '?'))
                    void post('/ops/reviews', { id: v.id, decision: d })
                      .then(reload)
                      .catch((e) => fail(msg(e)));
                }}
              >
                {d === 'accept' ? '通过' : '拒绝'}
              </button>
            ))
          )}
        </div>
      ))}
    </section>
  );
}
function Overview({ locked = false }: { locked?: boolean }) {
  const { data, error } = useLive();
  const [host, select] = useState(''),
    [days, range] = useState(7),
    [chart, plot] = useState<Metric[]>([]);
  const [line, key] = useState(''),
    [feedback, tell] = useState(''),
    [busy, setBusy] = useState(false);
  const current = data?.hosts.find((h) => h.id === host) || data?.hosts[0];
  const id = current?.id;
  useEffect(() => {
    plot([]);
  }, [id, days]);
  useEffect(() => {
    let ok = true;
    if (id)
      void request<Metric[]>('/ops/metrics/' + id + '?days=' + days)
        .then((v) => {
          if (ok) plot(v);
        })
        .catch((e) => tell(msg(e)));
    return () => {
      ok = false;
    };
  }, [id, days, current?.time]);
  async function enroll(action: string) {
    if (action === 'revoke' && !confirm('清除本地采集私钥？请同时从远端 authorized_keys 移除对应公钥。'))
      return;
    setBusy(true);
    tell('');
    try {
      const r = await post<{ line?: string }>('/hosts/' + id + '/collector', { action });
      key(r.line || '');
      tell(
        action === 'verify'
          ? '已完成 SSH 采集测试'
          : action === 'revoke'
            ? '采集密钥已撤销'
            : '请将下方完整一行追加至该主机 SSH 用户的 ~/.ssh/authorized_keys，再验证。请保留 restrict 和 command 限制。',
      );
    } catch (e) {
      tell(msg(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {locked && (
        <p className="duty-label">
          Web 已登录 · 凭据库已锁定 · 仅展示摘要。独立 API 密钥和已授权的无人值守服务继续生效。
        </p>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="ops-stats ops-strip">
        <div>
          <label>在线主机 · {data?.interval || '—'} s</label>
          <strong className="text-accent">
            {data ? data.hosts.filter((h) => h.live).length + ' / ' + data.hosts.length : '—'}
          </strong>
        </div>
        {[
          ['运行任务', data?.scheduler.active ?? 0],
          ['未恢复事件', data?.hosts.reduce((a, h) => a + h.alerts, 0) ?? 0],
          ['下次巡检', scheduled(data?.scheduler.next_inspection)],
          ['下次备份', scheduled(data?.scheduler.next_backup)],
        ].map(([k, v]) => (
          <div key={k}>
            <label>{k}</label>
            <strong>{v}</strong>
          </div>
        ))}
      </div>
      <div className="ops-cards">
        {data?.hosts.map((h) => (
          <button
            className="ops-panel"
            key={h.id}
            data-on={id === h.id}
            disabled={busy && id !== h.id}
            onClick={() => {
              select(h.id);
              key('');
              tell('');
            }}
          >
            <div className="ops-flex">
              <i className={'dot ' + (h.live ? 'up' : '')} />
              <strong>{h.name}</strong>
              <span className="spacer" />
              <small>{h.live ? '在线' : h.time ? '已过期' : '等待采样'}</small>
            </div>
            <div className="gauge-row">
              <Liquid label="CPU" value={h.cpu} />
              <Liquid label="RAM" value={h.ram} />
              <Liquid label="Disk" value={h.disk} />
            </div>
            <div className="ops-flex">
              <small>
                {h.time ? new Date(h.time).toLocaleTimeString() : '—'} · Docker {h.running ?? '—'}/
                {h.total ?? '—'}
              </small>
              <span className="spacer" />
              <small>
                {h.agent ? '独立 Agent' : h.ssh_grant === 'enabled' ? '独立 SSH 采集'
                  : h.ssh_grant === 'locked' ? '独立采集已锁定' : h.persistent ? '专用密钥' : '会话采集'}
              </small>
            </div>
          </button>
        ))}
      </div>
      {!data?.hosts.length && <p className="ops-panel">暂无主机采样</p>}
      {current && (
        <div className="ops-split">
          <section className="ops-panel">
            <div className="ops-flex">
              <h3>{current.name} · 历史趋势</h3>
              <span className="spacer" />
              {[7, 30, 90].map((n) => (
                <button key={n} data-on={n === days} onClick={() => range(n)}>
                  {n}d
                </button>
              ))}
            </div>
            <p>CPU 均值 · RAM 均值 · 磁盘峰值</p>
            <SparkChart
              maxValue={100}
              height={128}
              unit="%"
              timestamps={chart.map((v) => new Date(v.time * 1000).toISOString())}
              timeLabels={
                chart.length
                  ? [
                      new Date(chart[0].time * 1000).toLocaleDateString(),
                      new Date(chart.at(-1)!.time * 1000).toLocaleDateString(),
                    ]
                  : undefined
              }
              series={(['cpu', 'ram', 'disk'] as const).map((k, i) => ({
                label: k.toUpperCase(),
                color: ['#2ad4ae', '#948dff', '#49b8fa'][i],
                values: chart.map((v) => v[k]),
              }))}
            />
            {!locked && <Replay key={current.id} host={current} />}
          </section>
          {!locked && (
            <section className="ops-panel">
              <h3>
                <ShieldCheck size={18} />
                {current.name} · 采集方式
              </h3>
              <AgentPanel key={current.id} host={current} />
              <p>
                SSH
                在锁库后继续采样。重启或断线后如需自动重连，请在直连主机上安装仅限采样的公钥。生成后会切换到新密钥。
              </p>
              <div className="ops-flex">
                <button disabled={busy} onClick={() => void enroll('generate')}>
                  {current.persistent ? '查看受限公钥' : '生成受限公钥'}
                </button>
                {(line || current.persistent) && (
                  <>
                    <button disabled={busy} onClick={() => void enroll('verify')}>
                      验证
                    </button>
                    <button disabled={busy} onClick={() => void enroll('revoke')}>
                      撤销
                    </button>
                  </>
                )}
              </div>
              {feedback && <p>{feedback}</p>}
              {line && (
                <>
                  <textarea readOnly value={line} onFocus={(e) => e.target.select()} />
                  <button onClick={() => void navigator.clipboard?.writeText(line)}>复制完整公钥</button>
                </>
              )}
            </section>
          )}
        </div>
      )}
    </>
  );
}
export function Operations(props: Props) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const [tab, set] = useState('overview');
  const tabs = [
    ['overview', Activity, zh ? '运行状态' : 'Live'],
    ['history', History, zh ? '任务历史' : 'History'],
    ['policy', Settings2, zh ? '巡检与告警' : 'Schedule'],
    ['maintenance', ShieldCheck, zh ? '主动维护' : 'Maintenance'],
    ['books', BookOpen, zh ? '知识库' : 'Runbooks'],
  ] as const;
  return (
    <main className="ops">
      <div className="ops-inner">
        {props.mode === 'users' ? (
          <Users {...props} />
        ) : props.mode === 'compose' ? (
          <Compose {...props} />
        ) : (
          <>
            <nav className="ops-tabs">
              {tabs.map(([k, I, t]) => (
                <button key={k} data-on={tab === k} onClick={() => set(k)}>
                  <I size={16} />
                  {t}
                </button>
              ))}
            </nav>
            {tab === 'overview' ? (
              <Overview />
            ) : tab === 'maintenance' ? (
              <Maintenance onDiagnose={props.onDiagnose} />
            ) : tab === 'history' ? (
              <Tasks />
            ) : tab === 'books' ? (
              <Books />
            ) : (
              <Settings done={() => set('history')} />
            )}
          </>
        )}
      </div>
    </main>
  );
}
const taskDelay = (jobs?: Job[]) => (jobs?.some((i) => i.status === 'running') ? 1500 : 10000);
function Tasks() {
  const { data: items = [], error } = useLivePoll<Job[]>('/ops/history', taskDelay);
  const [filter, find] = useState('');
  return (
    <>
      <div className="ops-heading">
        <h2>任务历史</h2>
        <input value={filter} onChange={(e) => find(e.target.value)} placeholder="搜索任务、主机或执行人" />
      </div>
      {error && <p role="alert">{error}</p>}
      <section className="ops-panel">
        {items
          .filter((i) =>
            [i.kind, i.actor, i.target, i.status].join(' ').toLowerCase().includes(filter.toLowerCase()),
          )
          .map((i) => (
            <details key={i.id}>
              <summary>
                <b>{i.kind}</b>
                <span>{i.target}</span>
                <small>
                  {i.actor} · {date(i.started)}
                </small>
                <em data-status={i.status}>{i.status}</em>
              </summary>
              <p>
                #{i.id} · {i.finished != null ? i.finished - i.started + 's' : '执行中'}
              </p>
              {i.kind === 'inspection' ? (
                <Suspense>
                  <Rich content={i.report} streaming={false} />
                </Suspense>
              ) : (
                <pre>{i.report}</pre>
              )}
            </details>
          ))}
        {!items.length && <p>尚无执行记录</p>}
      </section>
    </>
  );
}
function Settings({ done }: { done: () => void }) {
  const [cfg, set] = useState<Config>(),
    [feedback, tell] = useState('');
  useEffect(() => {
    void request<Config>('/ops/settings')
      .then(set)
      .catch((e) => tell(msg(e)));
  }, []);
  if (!cfg) return <p>{feedback || '…'}</p>;
  const p = cfg.policy;
  const update = (data: Partial<Policy>) => set({ ...cfg, policy: { ...p, ...data } });
  const num = (k: Exclude<keyof Policy, 'dual'>, label: string) => (
    <label>
      {label}
      <input type="number" min={0} value={p[k]} onChange={(e) => update({ [k]: Number(e.target.value) })} />
    </label>
  );
  const run = (k: string) =>
    post('/ops/run/' + k, {})
      .then(done)
      .catch((e) => tell(msg(e)));
  return (
    <>
      <header className="ops-heading">
        <h2>自动化策略</h2>
        <button
          className="primary"
          onClick={() =>
            void post('/ops/settings', p, 'PUT')
              .then(() => tell('设置已保存'))
              .catch((e) => tell(msg(e)))
          }
        >
          保存策略
        </button>
      </header>
      {feedback && <p className="ops-panel">{feedback}</p>}
      <div className="ops-split">
        <section className="ops-panel">
          <h3>
            <Timer size={16} />
            AI 定时巡检
          </h3>
          <p>
            {cfg.background_ai
              ? '使用独立后台模型'
              : '解锁时调用默认模型，锁定时生成本地摘要。在 opslink.toml 的 [inspection] 中配置 key、url 和 model 可启用后台 AI。'}{' '}
            仅发送匿名指标，无执行权限。
          </p>
          {num('inspection', '每隔几分钟巡检 · ≥ 5，0 关闭')}
          <button onClick={() => void run('inspection')}>立即巡检</button>
        </section>
        <section className="ops-panel">
          <h3>加密快照</h3>
          <p>保留最近 7 份 SQLite 快照，自动校验完整性。单独保管 service.key 和备份密钥。</p>
          {num('backup', '每隔几分钟备份 · ≥ 60，0 关闭')}
          <button disabled={!cfg.encrypted_backup} onClick={() => void run('backup')}>
            {cfg.encrypted_backup ? '立即备份' : '请在 opslink.toml 配置 backup.key'}
          </button>
        </section>
        <section className="ops-panel">
          <h3>告警与恢复</h3>
          <p>通道 · {cfg.channels.join(' / ') || '尚未配置外部通知'}</p>
          <div className="ops-fields">
            {num('cpu', 'CPU %')}
            {num('ram', 'RAM %')}
            {num('disk', '磁盘 %')}
          </div>
          {num('duration', '持续秒数 · 达到时发送外部通知')}
          <button
            onClick={() =>
              update({
                mute_until: p.mute_until > Date.now() / 1000 ? 0 : Math.floor(Date.now() / 1000) + 3600,
              })
            }
          >
            {p.mute_until > Date.now() / 1000 ? '解除静默 · ' + date(p.mute_until) : '静默 1 小时'}
          </button>
        </section>
        <section className="ops-panel">
          <h3>执行保护</h3>
          <label className="ops-flex">
            <input type="checkbox" checked={p.dual} onChange={(e) => update({ dual: e.target.checked })} />
            AI 提案需要独立审批
          </label>
          <p>审批员只审阅提案。通过后管理员在 AI 助手中确认执行。</p>
        </section>
      </div>
      <ReviewPanel />
    </>
  );
}

function Users({ auth, hosts, refresh, openClients }: Props) {
  const zh = useI18n().locale === 'zh';
  const isAdmin = auth.role === 'admin';
  const [section, showSection] = useState<'signin' | 'users' | 'policy' | 'clients'>(
    isAdmin && openClients ? 'clients' : 'signin',
  );
  const pages = [
    ['signin', Fingerprint, zh ? '登录与恢复' : 'Sign-in & recovery'],
    ['users', MemberIcon, zh ? '团队成员' : 'Members'],
    ['policy', Bot, zh ? 'AI 权限' : 'AI permissions'],
    ['clients', Plug, zh ? 'API 与客户端' : 'API & clients'],
  ] as const;

  const [items, set] = useState<User[]>([]),
    [error, fail] = useState(''),
    [busy, pending] = useState(false);
  const [permUser, setPermUser] = useState(auth.username || '');
  const [permRows, setPermRows] = useState<
    Array<{ host_id: string; host_name: string | null; mode: string; inherited_default: boolean }>
  >([]);
  const [permBusy, setPermBusy] = useState(false);
  const [permMsg, setPermMsg] = useState('');
  const [permVersion, loadPerms] = useState(0);
  useEffect(() => {
    if (section !== 'policy' || !permUser || !hosts.length) return;
    const controller = new AbortController();
    const { signal } = controller;
    request<{ permissions: typeof permRows }>('/ai/permissions?username=' + encodeURIComponent(permUser), {
      signal,
    })
      .then((res) => {
        if (!signal.aborted) setPermRows(res.permissions);
      })
      .catch((e) => {
        if (!signal.aborted) {
          setPermRows([]);
          setPermMsg(msg(e));
        }
      });
    return () => controller.abort();
  }, [section, permUser, hosts, permVersion]);
  async function updateHostPerm(hostId: string, mode: string) {
    if (!permUser) return;
    if (
      mode === 'turbo' &&
      !window.confirm(
        zh ? '允许 AI 在此主机上免审批执行变更？' : 'Allow AI changes without approval on this host?',
      )
    )
      return;
    setPermBusy(true);
    setPermMsg('');
    try {
      await request('/ai/permissions', {
        method: 'PUT',
        body: JSON.stringify({ username: permUser, host_id: hostId, mode }),
      });
      loadPerms((v) => v + 1);
      setPermMsg('已更新 AI 服务器权限并记录审计日志');
    } catch (e) {
      setPermMsg(msg(e));
    } finally {
      setPermBusy(false);
    }
  }
  const [username, name] = useState(''),
    [password, pw] = useState(''),
    [role, roleSet] = useState(auth.managed ? 'workspace' : 'admin'),
    [secret, seed] = useState(''),
    [code, otp] = useState(''),
    [mode, change] = useState('create');
  const load = () =>
    request<User[]>('/auth/users')
      .then(set)
      .catch((e) => fail(msg(e)));
  const showAccounts = section !== 'clients';
  useEffect(() => {
    if (showAccounts) void load();
  }, [showAccounts]);
  const [current, oldPass] = useState(''),
    [currentOTP, oldCode] = useState(''),
    [repeat, confirmPass] = useState('');
  const self = mode === 'profile';
  const own = items.find((u) => u.username === auth.username);
  function generate() {
    seed(randomSecret());
    otp('');
  }
  function reset() {
    oldPass('');
    oldCode('');
    confirmPass('');
    change('create');
    name('');
    pw('');
    otp('');
    seed('');
    fail('');
    roleSet(auth.managed ? 'workspace' : 'admin');
  }
  async function mutate(action: string, target = username) {
    if (self && repeat !== password) {
      fail('两次新密码不一致');
      return;
    }
    if (!['create', 'reset', 'mfa', 'profile'].includes(action) && !confirm(action + ' · ' + target + '?'))
      return;
    pending(true);
    fail('');
    try {
      const result = await post<{ login_required: boolean }>(
        self ? '/auth/profile' : '/auth/users',
        self
          ? { current_password: current, current_otp: currentOTP, username, password, secret, code }
          : ['create', 'reset', 'mfa'].includes(action)
            ? {
                username: target,
                role: role === 'workspace' ? 'viewer' : role,
                workspace_only: action === 'create' && role === 'workspace' ? true : undefined,
                password,
                secret,
                code,
                action,
              }
            : { username: target, action },
      );
      reset();
      if (result.login_required || auth.username === target) {
        refresh();
        return;
      }
      await load();
      fail('已保存');
    } catch (e) {
      fail(msg(e));
    } finally {
      pending(false);
    }
  }
  return (
    <>
      <nav className="ops-tabs identity-nav" aria-label={zh ? '账号管理' : 'Account settings'}>
        {pages
          .filter(([id]) => id !== 'clients' || isAdmin)
          .map(([id, I, label]) => (
            <button
              key={id}
              type="button"
              data-on={section === id}
              aria-current={section === id ? 'page' : undefined}
              disabled={busy || permBusy}
              onClick={() => {
                if (section !== id) {
                  setPermRows([]);
                  setPermMsg('');
                  reset();
                  showSection(id);
                }
              }}
            >
              <I size={16} />
              {label}
            </button>
          ))}
      </nav>
      {section === 'clients' && isAdmin && (
        <Suspense fallback={<p role="status">{zh ? '加载客户端设置…' : 'Loading client settings…'}</p>}>
          <ClientAccess hosts={hosts} />
        </Suspense>
      )}
      {section === 'signin' && (
        <div className="identity-overview">
          <section className="ops-panel profile-summary">
            <span>{Array.from(auth.username || 'A')[0]?.toUpperCase()}</span>
            <div>
              <h2>{auth.username}</h2>
              <p>
                {zh ? '管理员' : 'Administrator'} · {zh ? '凭据库已解锁' : 'Vault unlocked'}
              </p>
            </div>
            <button
              type="button"
              disabled={busy || !own}
              onClick={() => {
                reset();
                change('profile');
                name(auth.username ?? '');
              }}
            >
              <KeyRound size={15} />
              {zh ? '修改 ID、密码与验证器' : 'Edit ID, password & authenticator'}
            </button>
          </section>
          {!self && <SecurityMethods auth={auth} />}
          {!self && auth.role === 'admin' && <RecoveryCodes mfa={!!own?.mfa} />}
          {!self && error && <p role="alert">{error}</p>}
        </div>
      )}
      {(section === 'users' || self) && (
        <div className={self ? 'identity-edit' : 'ops-split identity-team'}>
          {!self && (
            <section className="ops-panel">
              <h3>成员 · {items.length}</h3>
              {!items.length && <p>请先设置独立管理员账号。请妥善保管动态码密钥。</p>}
              {items.map((u) => (
                <div className="user-row" key={u.username}>
                  <div className="ops-flex">
                    <strong>{u.username}</strong>
                    <span>{u.workspace_only ? '限工作空间' : u.role}</span>
                    <small>
                      {u.mfa ? 'TOTP ✓' : '单因素'} · {u.disabled ? '停用' : '启用'}
                    </small>
                  </div>
                  <div className="ops-flex">
                    {auth.username === u.username && <small>{zh ? '当前账号' : 'You'}</small>}
                    {u.role !== 'admin' && (
                      <button
                        onClick={() => {
                          reset();
                          change('mfa');
                          name(u.username);
                          generate();
                        }}
                      >
                        扫码绑定 / 更换 TOTP
                      </button>
                    )}
                    {u.role !== 'admin' && (
                      <>
                        <button
                          onClick={() => {
                            reset();
                            change('reset');
                            name(u.username);
                          }}
                        >
                          重置密码
                        </button>
                        <button onClick={() => void mutate('revoke', u.username)}>注销会话</button>
                        <button onClick={() => void mutate(u.disabled ? 'enable' : 'disable', u.username)}>
                          {u.disabled ? '启用' : '停用'}
                        </button>
                        <button onClick={() => void mutate('delete', u.username)}>删除</button>
                      </>
                    )}
                  </div>
                </div>
              ))}
              <p>
                管理员可解锁凭据库，管理主机、用户及自动化。只读成员查看指标。审批员可以复核 AI
                提案，无法打开终端。
              </p>
            </section>
          )}
          <form
            className="ops-panel"
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              void mutate(mode);
            }}
          >
            <h3>
              {self
                ? '管理员安全设置'
                : mode === 'create'
                  ? '新增账号'
                  : mode === 'reset'
                    ? '重置密码'
                    : '身份验证器'}
            </h3>
            <label>
              {self ? '管理员 ID' : '用户名'}
              <input
                autoComplete="off"
                required
                minLength={3}
                maxLength={48}
                pattern="[a-zA-Z0-9._\-]+"
                disabled={mode !== 'create' && !self}
                value={username}
                onChange={(e) => name(e.target.value)}
              />
            </label>
            {mode === 'create' && (
              <label>
                角色
                <select value={role} disabled={!auth.managed} onChange={(e) => roleSet(e.target.value)}>
                  <option value="workspace">仅限工作空间 · 需另行加入团队</option>
                  <option value="viewer">只读成员 · 全平台监控</option>
                  <option value="approver">审批员</option>
                </select>
              </label>
            )}
            {self && (
              <>
                <p>修改后当前账号的所有会话会退出。留空新密码可保留现有密码。加密凭据自动迁移。</p>
                <label>
                  当前登录密码
                  <input
                    required
                    type="password"
                    value={current}
                    autoComplete="current-password"
                    onChange={(e) => oldPass(e.target.value)}
                  />
                </label>
                {own?.mfa && (
                  <label>
                    当前动态码
                    <input
                      required
                      value={currentOTP}
                      pattern="[0-9]{6}"
                      inputMode="numeric"
                      placeholder="请使用登录后新一期的动态码"
                      onChange={(e) => oldCode(e.target.value)}
                    />
                  </label>
                )}
              </>
            )}
            {mode !== 'mfa' && (
              <label>
                {self ? '新登录密码（选填）' : '独立登录密码'}
                <input
                  autoComplete="new-password"
                  placeholder="至少 12 位"
                  type="password"
                  required={!self}
                  minLength={12}
                  value={password}
                  onChange={(e) => pw(e.target.value)}
                />
              </label>
            )}
            {self && password && (
              <label>
                确认新密码
                <input
                  required
                  type="password"
                  autoComplete="new-password"
                  value={repeat}
                  onChange={(e) => confirmPass(e.target.value)}
                />
              </label>
            )}
            {mode !== 'reset' && (
              <>
                <button type="button" onClick={generate}>
                  {secret ? '重新生成二维码' : '扫码绑定身份验证器'} · TOTP
                </button>
                {secret && <Authenticator name={username} secret={secret} code={code} setCode={otp} />}
              </>
            )}
            {error && <p role="alert">{error}</p>}
            <div className="ops-flex identity-actions">
              <button
                disabled={
                  busy ||
                  (self && !secret && !password && username === auth.username) ||
                  (mode === 'create' && auth.require_totp && !secret)
                }
                className="primary"
                type="submit"
              >
                {mode === 'create' ? '创建账号' : '确认保存'}
              </button>
              <button type="button" onClick={reset}>
                取消
              </button>
            </div>
          </form>
        </div>
      )}
      {section === 'policy' && !hosts.length && (
        <p>{zh ? '添加主机后即可设置 AI 权限。' : 'Add a host to configure permissions.'}</p>
      )}
      {section === 'policy' && hosts.length > 0 && (
        <section className="ops-panel" style={{ marginTop: 18 }}>
          <div className="ops-heading" style={{ margin: '0 0 10px' }}>
            <div>
              <h3 style={{ margin: 0 }}>{zh ? '主机授权' : 'Host permissions'}</h3>
              <p style={{ margin: '4px 0 0' }}>
                {zh
                  ? '为所选账号分配各主机上的 AI 权限。Turbo 模式允许免审批执行，请只授予可信目标。'
                  : 'Set per-host permissions. Turbo can run changes without approval.'}
              </p>
            </div>
            <select
              value={permUser}
              disabled={permBusy}
              aria-label={zh ? '授权账号' : 'Account'}
              onChange={(e) => {
                setPermRows([]);
                setPermMsg('');
                setPermUser(e.target.value);
              }}
              style={{ maxWidth: 200 }}
            >
              {items.map((u) => (
                <option key={u.username} value={u.username}>
                  {u.username} ({u.role})
                </option>
              ))}
              {!items.some((u) => u.username === permUser) && permUser && (
                <option value={permUser}>{permUser}</option>
              )}
            </select>
          </div>
          {permMsg && <p role="status">{permMsg}</p>}
          <div className="user-row" style={{ display: 'grid', gap: 8 }}>
            {permRows.map((row) => (
              <div
                key={row.host_id}
                className="ops-flex"
                style={{
                  justifyContent: 'space-between',
                  padding: '6px 0',
                  borderTop: '1px solid var(--border-subtle)',
                }}
              >
                <div>
                  <strong>{row.host_name || row.host_id}</strong>
                  <small style={{ marginLeft: 8 }}>{row.inherited_default ? '默认策略' : '自定义授权'}</small>
                </div>
                <select
                  disabled={permBusy}
                  aria-label={(zh ? '权限 · ' : 'Access · ') + (row.host_name || row.host_id)}
                  value={row.mode}
                  onChange={(e) => void updateHostPerm(row.host_id, e.target.value)}
                  style={{ maxWidth: 220 }}
                >
                  <option value="basic_monitor">{zh ? '基础监控' : 'Monitor'}</option>
                  <option value="deep_diagnostic">{zh ? '深度诊断' : 'Diagnostics'}</option>
                  <option value="collab_terminal">{zh ? '协同终端' : 'Shared terminal'}</option>
                  <option value="turbo">{zh ? 'Turbo · 免审批' : 'Turbo · no approval'}</option>
                </select>
              </div>
            ))}
          </div>
        </section>
      )}
    </>
  );
}
function Compose({ hosts, selected, onProjects }: Props) {
  const zh = useI18n().locale === 'zh';
  const [host, pick] = useState(selected || hosts[0]?.id || ''),
    [projects, list] = useState<Project[]>([]),
    [project, choose] = useState(''),
    [output, log] = useState(''),
    [error, fail] = useState(''),
    [busy, wait] = useState(false);
  useEffect(() => {
    if (!host && hosts.length) pick(selected || hosts[0].id);
  }, [host, hosts, selected]);
  const [content, edit] = useState(''),
    [revision, rev] = useState(''),
    [action, ask] = useState(''),
    [confirm, type] = useState('');
  async function exec(a: string) {
    wait(true);
    fail('');
    log('');
    try {
      const path = '/hosts/' + encodeURIComponent(host) + '/compose';
      if (a === 'list') {
        const v = await post<Project[]>(path, { action: 'list' });
        list(v);
        choose(v[0]?.Name || '');
        rev('');
        if (!v.length) log('未发现 Compose 项目');
        return;
      }
      const r = await post<{ output?: string; content?: string; revision?: string }>(path, {
        project,
        action: a,
        content: a === 'save' ? content : undefined,
        revision,
        confirm,
      });
      if (a === 'read') {
        edit(r.content || '');
        rev(r.revision || '');
      } else {
        log(r.output || '✓ 执行成功');
        if (a === 'save' || a === 'rollback') rev('');
      }
    } catch (e) {
      fail(msg(e));
    } finally {
      wait(false);
      ask('');
      type('');
    }
  }
  const primary = [
    ['ps', zh ? '服务状态' : 'Status'],
    ['logs', zh ? '日志' : 'Logs'],
    ['read', zh ? '编辑 YAML' : 'Edit YAML'],
    ['restart', zh ? '重启' : 'Restart'],
  ];
  const more = [
    ['validate', zh ? '校验配置' : 'Validate'],
    ['start', zh ? '启动' : 'Start'],
    ['stop', zh ? '停止' : 'Stop'],
    ['pull', zh ? '拉取镜像' : 'Pull images'],
    ['up', zh ? '部署' : 'Deploy'],
    ['update', zh ? '拉取并部署' : 'Pull & deploy'],
    ['restore-images', zh ? '回退镜像' : 'Roll back images'],
  ];
  const label = [
    ...primary,
    ...more,
    ['save', zh ? '校验并保存' : 'Validate & save'],
    ['rollback', zh ? '恢复上一版配置' : 'Restore YAML'],
  ].find(([id]) => id === action)?.[1];
  function chooseAction(id: string) {
    if (['ps', 'logs', 'read', 'validate'].includes(id)) void exec(id);
    else if (id) ask(id);
  }
  const target = hosts.find((h) => h.id === host);
  const locked = busy || !!action || !!revision;
  const current = projects.find((p) => p.Name === project);
  return (
    <>
      <header className="ops-flex compose-controls">
        <label htmlFor="compose-target">{zh ? '目标主机' : 'Host'}</label>
        <select
          id="compose-target"
          disabled={locked || !hosts.length}
          value={host}
          onChange={(e) => {
            pick(e.target.value);
            list([]);
            choose('');
            ask('');
            log('');
            fail('');
            rev('');
            type('');
          }}
        >
          {!target && <option value={host}>{zh ? '请选择主机' : 'Select host'}</option>}
          {hosts.map((h) => (
            <option key={h.id} value={h.id}>
              {h.name}
            </option>
          ))}
        </select>
        <button disabled={!target || locked} className="primary" onClick={() => void exec('list')}>
          <RefreshCw size={15} />
          {busy ? (zh ? '执行中' : 'Working…') : zh ? '发现项目' : 'Find projects'}
        </button>
        <button
          className="compose-git"
          disabled={locked}
          type="button"
          onClick={() => onProjects(target?.id || '')}
        >
          {zh ? '从 GitHub 部署' : 'Deploy from GitHub'}
        </button>
      </header>
      {error && <p role="alert">{error}</p>}
      {!projects.length ? (
        <div className="ops-panel compose-empty">
          <Layers3 size={29} />
          <h3>
            {!hosts.length
              ? zh
                ? '尚未添加主机'
                : 'No hosts yet'
              : output || (zh ? '查找远端 Compose 项目' : 'Find remote Compose projects')}
          </h3>
          <p>
            {hosts.length
              ? zh
                ? '选择目标主机，点击「发现项目」读取服务列表。'
                : 'Select a host and find its projects over SSH.'
              : zh
                ? '先在主机库添加 SSH 连接。'
                : 'Add an SSH connection in Hosts first.'}
          </p>
        </div>
      ) : (
        <div className="ops-split compose-layout">
          <section className="ops-panel">
            <h3>
              <Layers3 size={16} />
              {zh ? '项目' : 'Projects'} · {projects.length}
            </h3>
            {projects.map((p) => (
              <button
                className="project"
                key={p.Name}
                data-on={project === p.Name}
                disabled={locked}
                onClick={() => {
                  choose(p.Name);
                  rev('');
                  log('');
                  ask('');
                  type('');
                  fail('');
                }}
              >
                {p.Name}
                <small>{p.Status}</small>
              </button>
            ))}
          </section>
          <section className="ops-panel">
            {current && (
              <>
                <h3>{current.Name}</h3>
                <p>{current.ConfigFiles}</p>
                {!action && !revision && (
                  <div className="ops-flex compose-actions">
                    {primary.map(([k, title]) => (
                      <button disabled={busy || !target} key={k} onClick={() => chooseAction(k)}>
                        {title}
                      </button>
                    ))}
                    <select
                      aria-label={zh ? '更多操作' : 'More actions'}
                      value=""
                      disabled={busy || !target}
                      onChange={(e) => chooseAction(e.target.value)}
                    >
                      <option value="" disabled>
                        {zh ? '更多操作' : 'More actions'}
                      </option>
                      {more.map(([k, title]) => (
                        <option value={k} key={k}>
                          {title}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                {revision && (
                  <>
                    <textarea
                      className="yaml"
                      readOnly={busy || !!action}
                      spellCheck={false}
                      value={content}
                      onChange={(e) => edit(e.target.value)}
                    />
                    <p>保存前校验并备份旧 YAML。回退只恢复配置，不部署或回退镜像。</p>
                    {!action && (
                      <div className="ops-flex">
                        <button disabled={busy || !target} onClick={() => ask('save')}>
                          校验并保存
                        </button>
                        <button disabled={busy || !target} onClick={() => ask('rollback')}>
                          恢复上一版配置
                        </button>
                        <button
                          disabled={busy}
                          onClick={() => {
                            rev('');
                            edit('');
                          }}
                        >
                          关闭
                        </button>
                      </div>
                    )}
                  </>
                )}
                {action && (
                  <div className="ops-confirm">
                    <strong>
                      {label} · {target?.name || host} / {project}
                    </strong>
                    <p>
                      {zh
                        ? '操作可能中断服务。请输入项目名 '
                        : 'This may interrupt service. Type the project name '}
                      {project}
                    </p>
                    {['up', 'update', 'restore-images'].includes(action) && (
                      <p>
                        {zh
                          ? '回退需要完整的镜像摘要和本地旧镜像，沿用当前配置，不恢复数据卷。'
                          : 'Image rollback needs complete digests and local images. It retains the current configuration and volumes.'}
                      </p>
                    )}
                    <div className="ops-flex">
                      <input
                        autoFocus
                        aria-label={zh ? '确认项目名' : 'Confirm project name'}
                        autoComplete="off"
                        value={confirm}
                        onChange={(e) => type(e.target.value)}
                      />
                      <button
                        className="primary"
                        disabled={busy || !target || confirm !== project}
                        onClick={() => void exec(action)}
                      >
                        确认执行
                      </button>
                      <button
                        disabled={busy}
                        onClick={() => {
                          ask('');
                          type('');
                        }}
                      >
                        取消
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
            {output && <pre>{output}</pre>}
          </section>
        </div>
      )}
      {target && <DockerCenter key={host + ':' + project} host={host} project={project} />}
    </>
  );
}
function Books() {
  const [items, set] = useState<Book[]>([]),
    [title, name] = useState(''),
    [body, content] = useState(''),
    [error, fail] = useState(''),
    [query, find] = useState('');
  const load = () =>
    request<Book[]>('/ops/runbooks')
      .then(set)
      .catch((e) => fail(msg(e)));
  useEffect(() => {
    void load();
  }, []);
  async function save(id = '') {
    if (id && !confirm('删除该文档？')) return;
    try {
      await post('/ops/runbooks', { id, title, body });
      content('');
      name('');
      fail('');
      await load();
    } catch (e) {
      fail(msg(e));
    }
  }
  return (
    <>
      <header className="ops-heading">
        <h2>运维知识库</h2>
        <input placeholder="搜索故障或操作手册" value={query} onChange={(e) => find(e.target.value)} />
      </header>
      <div className="ops-split">
        <section className="ops-panel">
          <h3>操作手册与复盘</h3>
          {!items.length && <p>保存常用排查步骤后，可在 AI 助手中检索并引用。</p>}
          {items
            .filter((v) => (v.title + v.body).toLowerCase().includes(query.toLowerCase()))
            .map((v) => (
              <details key={v.id}>
                <summary>{v.title}</summary>
                <pre>{v.body}</pre>
                <button onClick={() => void save(v.id)}>删除</button>
              </details>
            ))}
        </section>
        <form
          className="ops-panel"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <h3>添加文档</h3>
          <label>
            标题
            <input required value={title} onChange={(e) => name(e.target.value)} />
          </label>
          <textarea
            rows={9}
            required
            placeholder="正文加密存储，标题请勿包含敏感信息"
            value={body}
            onChange={(e) => content(e.target.value)}
          />
          <button className="primary">保存</button>
          {error && <p role="alert">{error}</p>}
        </form>
      </div>
    </>
  );
}
