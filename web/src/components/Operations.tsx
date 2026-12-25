import { FullscreenButton } from './FullscreenButton';
import { Maintenance } from './Maintenance';
import { Authenticator, randomSecret } from './Authenticator';
import { SecurityMethods } from './SecurityMethods';
import { PanelProxySettings } from './PanelProxySettings';
import { Suspense, useEffect, useState, lazy, type FormEvent } from 'react';
import {
  Activity,
  Lock,
  LogOut,
  Network,
  RefreshCw,
  ShieldCheck,
  Users as MemberIcon,
  Fingerprint,
  Bot,
  KeyRound,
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
  TaskProgress,
  useDirtyGuard,
  useToast,
} from '../ui';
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
  onOpenAccessCenter?: () => void;
  onOpenApprovals?: () => void;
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
function ReviewPanel({ onOpenApprovals }: { onOpenApprovals?: () => void }) {
  const [items, set] = useState<Review[]>([]),
    [error, fail] = useState(''),
    [pending, setPending] = useState<{ item: Review; decision: 'accept' | 'reject' } | null>(null),
    [busy, setBusy] = useState(false);
  const reload = () =>
    request<Review[]>('/ops/reviews')
      .then((rows) => {
        set(rows);
        fail('');
      })
      .catch((e) => fail(msg(e)));
  useEffect(() => {
    void reload();
  }, []);
  return (
    <section className="ops-panel">
      <h3>
        独立审批 · AI 提案{' '}
        <Button size="sm" variant="ghost" onClick={reload} aria-label="刷新审批列表" icon={<RefreshCw size={13} />} />
        {onOpenApprovals && (
          <Button size="sm" variant="secondary" onClick={onOpenApprovals}>
            查看全部审批
          </Button>
        )}
      </h3>
      <p>审批后仍需管理员在 AI 助手确认执行。拒绝后该提案不能执行。</p>
      {error && <ErrorBanner message={error} onRetry={reload} />}
      {!error && !items.length && <EmptyState title="暂无待审批提案" description="新的高危 AI 操作提案会在此展示。" />}
      {items.map((v) => (
        <div className="ops-row" key={v.id}>
          <details>
            <summary>
              {v.host} · {v.title}
            </summary>
            <pre>{v.details}</pre>
          </details>
          <StatusBadge status={v.risk} label={`${v.kind} · ${v.risk}`} />
          <span className="spacer" />
          {v.decision ? (
            <StatusBadge status={v.decision === 'accept' ? 'approved' : 'rejected'} label={`${v.by} · ${v.decision}`} />
          ) : (
            (['accept', 'reject'] as const).map((d) => (
              <Button
                key={d}
                size="sm"
                variant={d === 'reject' ? 'danger' : 'primary'}
                onClick={() => setPending({ item: v, decision: d })}
              >
                {d === 'accept' ? '通过' : '拒绝'}
              </Button>
            ))
          )}
        </div>
      ))}
      <ConfirmModal
        open={Boolean(pending)}
        title={pending ? `${pending.decision === 'accept' ? '通过提案' : '拒绝提案'} · ${pending.item.title}` : ''}
        impacts={
          pending
            ? [
                `目标主机：${pending.item.host}（风险等级：${pending.item.risk}）`,
                pending.decision === 'accept'
                  ? '通过后允许管理员在 AI 助手确认执行该提案'
                  : '拒绝后该提案将永久终止且不可执行',
              ]
            : []
        }
        danger={pending?.decision === 'reject'}
        busy={busy}
        onCancel={() => setPending(null)}
        onConfirm={async () => {
          if (!pending) return;
          setBusy(true);
          try {
            await post('/ops/reviews', { id: pending.item.id, decision: pending.decision });
            setPending(null);
            await reload();
          } catch (e) {
            fail(msg(e));
          } finally {
            setBusy(false);
          }
        }}
      />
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
    [busy, setBusy] = useState(false),
    [confirmRevokeKey, setConfirmRevokeKey] = useState(false);
  const current = data?.hosts?.find((h) => h.id === host) || data?.hosts?.[0];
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
  async function enroll(action: string, confirmed = false) {
    if (action === 'revoke' && !confirmed) {
      setConfirmRevokeKey(true);
      return;
    }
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
          Web 已登录 · 凭据库已锁定 · 仅展示摘要。独立 API 密钥和已授权的后台独立运行服务继续生效。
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
      <ConfirmModal
        open={confirmRevokeKey}
        title="清除本地采集私钥"
        description={current ? `目标主机：${current.name}` : undefined}
        impacts={[
          '将清除本主机在 OpsLink 中保存的专用 SSH 采集私钥',
          '请同时从远端 ~/.ssh/authorized_keys 中移除对应公钥',
          '重新采集需再次生成并部署采集公钥',
        ]}
        confirmLabel="确认撤销"
        busy={busy}
        onCancel={() => setConfirmRevokeKey(false)}
        onConfirm={async () => {
          setConfirmRevokeKey(false);
          await enroll('revoke', true);
        }}
      />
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
              <Settings done={() => set('history')} onOpenApprovals={props.onOpenApprovals} />
            )}
          </>
        )}
      </div>
    </main>
  );
}
const taskDelay = (jobs?: Job[]) => (jobs?.some((i) => i.status === 'running') ? 1500 : 10000);
function Tasks() {
  const zh = useI18n().locale === 'zh';
  const { data: items, error } = useLivePoll<Job[]>('/ops/history', taskDelay);
  const [filter, find] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [sortBy, setSortBy] = useState<'newest' | 'oldest' | 'kind'>('newest');
  const [page, setPage] = useState(1);
  const [retrySeq, setRetrySeq] = useState(0);
  const pageSize = 10;
  const rows = (items ?? [])
    .filter((i) => {
      if (statusFilter && i.status !== statusFilter) return false;
      const q = filter.trim().toLowerCase();
      if (q && ![i.kind, i.actor, i.target, i.status, String(i.id)].join(' ').toLowerCase().includes(q)) {
        return false;
      }
      return true;
    })
    .sort((a, b) => {
      if (sortBy === 'oldest') return a.started - b.started;
      if (sortBy === 'kind') return a.kind.localeCompare(b.kind) || b.started - a.started;
      return b.started - a.started;
    });
  const safePage = Math.min(page, Math.max(1, Math.ceil(rows.length / pageSize)));
  const visible = rows.slice((safePage - 1) * pageSize, safePage * pageSize);
  const runningJobs = (items ?? []).filter((i) => i.status === 'running');
  return (
    <div key={retrySeq}>
      <div className="ops-heading">
        <h2>{zh ? '任务历史' : 'Job history'}</h2>
      </div>
      <div className="ui-toolbar">
        <SearchInput
          value={filter}
          onChange={(v) => {
            find(v);
            setPage(1);
          }}
          placeholder={zh ? '搜索任务、主机、ID 或执行人' : 'Search job, host, ID, or actor'}
        />
        <Select
          aria-label={zh ? '按状态筛选任务' : 'Filter jobs by status'}
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          className="ui-w-auto"
        >
          <option value="">{zh ? '全部状态' : 'All statuses'}</option>
          <option value="running">{zh ? '运行中' : 'Running'}</option>
          <option value="success">{zh ? '成功' : 'Success'}</option>
          <option value="failed">{zh ? '失败' : 'Failed'}</option>
        </Select>
        <Select
          aria-label={zh ? '排序方式' : 'Sort jobs'}
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as 'newest' | 'oldest' | 'kind')}
          className="ui-w-auto"
        >
          <option value="newest">{zh ? '最新优先' : 'Newest first'}</option>
          <option value="oldest">{zh ? '最早优先' : 'Oldest first'}</option>
          <option value="kind">{zh ? '按类型排序' : 'Sort by type'}</option>
        </Select>
      </div>
      {error && (
        <div className="ui-mb-3">
          <ErrorBanner message={error} onRetry={() => setRetrySeq((n) => n + 1)} />
        </div>
      )}
      {runningJobs.length > 0 && (
        <div style={{ marginBottom: 12, display: 'grid', gap: 8 }}>
          {runningJobs.slice(0, 3).map((j) => (
            <TaskProgress
              key={j.id}
              label={`${j.kind} · ${j.target}`}
              status="running"
              detail={`#${j.id} · ${j.actor} · ${date(j.started)}`}
            />
          ))}
        </div>
      )}
      {!items && !error ? (
        <Skeleton rows={4} label={zh ? '正在加载任务历史…' : 'Loading jobs…'} />
      ) : (
        <section className="ops-panel">
          {visible.map((i) => (
            <details key={i.id}>
              <summary>
                <b>{i.kind}</b>
                <span>{i.target}</span>
                <small>
                  {i.actor} · {date(i.started)}
                </small>
                <StatusBadge status={i.status} />
              </summary>
              <p>
                #{i.id} · {i.finished != null ? i.finished - i.started + 's' : zh ? '执行中' : 'Running'}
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
          {!visible.length && (
            <EmptyState
              title={items?.length ? (zh ? '无匹配任务记录' : 'No matching jobs') : zh ? '尚无执行记录' : 'No job history yet'}
              actions={
                items?.length ? (
                  <Button
                    onClick={() => {
                      find('');
                      setStatusFilter('');
                      setPage(1);
                    }}
                  >
                    {zh ? '清除筛选' : 'Reset filters'}
                  </Button>
                ) : undefined
              }
            />
          )}
          <Pagination page={safePage} pageSize={pageSize} total={rows.length} onPageChange={setPage} />
        </section>
      )}
    </div>
  );
}
function Settings({ done, onOpenApprovals }: { done: () => void; onOpenApprovals?: () => void }) {
  const toast = useToast();
  const [cfg, set] = useState<Config>(),
    [savedPolicy, setSavedPolicy] = useState(''),
    [loadError, setLoadError] = useState(''),
    [saving, setSaving] = useState(false),
    [feedback, tell] = useState('');
  const load = () => {
    setLoadError('');
    void request<Config>('/ops/settings')
      .then((c) => {
        set(c);
        setSavedPolicy(JSON.stringify(c.policy));
      })
      .catch((e) => setLoadError(msg(e)));
  };
  useEffect(() => {
    load();
  }, []);
  const dirty = Boolean(cfg && savedPolicy && JSON.stringify(cfg.policy) !== savedPolicy);
  useDirtyGuard(dirty);
  if (loadError) return <ErrorBanner message={loadError} onRetry={load} />;
  if (!cfg) return <Skeleton rows={3} label="正在加载自动化策略…" />;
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
        <h2 className="ui-inline-md">
          自动化策略
          <DirtyBadge dirty={dirty} />
        </h2>
        <Button
          variant="primary"
          loading={saving}
          onClick={async () => {
            if (p.inspection > 0 && p.inspection < 5) {
              tell('定时巡检周期须为 0（关闭）或 ≥ 5 分钟');
              return;
            }
            if (p.backup > 0 && p.backup < 60) {
              tell('定时备份周期须为 0（关闭）或 ≥ 60 分钟');
              return;
            }
            setSaving(true);
            tell('');
            try {
              await post('/ops/settings', p, 'PUT');
              setSavedPolicy(JSON.stringify(p));
              toast.push('自动化策略已保存', 'success');
              tell('设置已保存');
            } catch (e) {
              tell(msg(e));
            } finally {
              setSaving(false);
            }
          }}
        >
          保存策略
        </Button>
      </header>
      {feedback && (
        <div className="ui-mb-3">
          <ErrorBanner
            tone={feedback === '设置已保存' ? 'success' : 'danger'}
            message={feedback}
            onDismiss={() => tell('')}
          />
        </div>
      )}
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
      <ReviewPanel onOpenApprovals={onOpenApprovals} />
    </>
  );
}

function Users({ auth, hosts, refresh, openClients, onOpenAccessCenter }: Props) {
  const zh = useI18n().locale === 'zh';
  const [section, showSection] = useState<'signin' | 'users' | 'policy' | 'proxy'>('signin');
  const pages = [
    ['signin', Fingerprint, zh ? '登录与恢复' : 'Sign-in & recovery'],
    ['users', MemberIcon, zh ? '团队成员' : 'Members'],
    ['policy', Bot, zh ? 'AI 权限' : 'AI permissions'],
    ['proxy', Network, zh ? '网络代理' : 'Panel Proxy'],
  ] as const;
  useEffect(() => {
    if (openClients && onOpenAccessCenter) {
      onOpenAccessCenter();
    }
  }, [openClients, onOpenAccessCenter]);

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
  const [userConfirm, setUserConfirm] = useState<{
    title: string;
    impacts: string[];
    confirmLabel: string;
    onConfirm: () => Promise<void>;
  } | null>(null);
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
  async function updateHostPerm(hostId: string, mode: string, confirmed = false) {
    if (!permUser) return;
    if (mode === 'turbo' && !confirmed) {
      const hostLabel = hosts.find((h) => h.id === hostId)?.name || hostId;
      setUserConfirm({
        title: zh ? `授予 Turbo 免审批权限（${hostLabel}）` : `Grant Turbo mode (${hostLabel})`,
        impacts: [
          zh ? `账号 ${permUser} 的 AI 会话将可在此主机上免审批执行写操作与变更` : `${permUser} AI sessions may run changes without approval on this host`,
          zh ? '请仅对可信主机与可信成员开启此级别' : 'Enable only for trusted hosts and operators',
        ],
        confirmLabel: zh ? '确认开启 Turbo' : 'Enable Turbo',
        onConfirm: async () => {
          await updateHostPerm(hostId, mode, true);
        },
      });
      return;
    }
    setPermBusy(true);
    setPermMsg('');
    try {
      await request('/ai/permissions', {
        method: 'PUT',
        body: JSON.stringify({ username: permUser, host_id: hostId, mode }),
      });
      loadPerms((v) => v + 1);
      setPermMsg('已更新 AI 主机权限并记录审计日志');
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
  useEffect(() => {
    void load();
  }, []);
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
  async function mutate(action: string, target = username, confirmed = false) {
    if (self && repeat !== password) {
      fail('两次新密码不一致');
      return;
    }
    if (!['create', 'reset', 'mfa', 'profile'].includes(action) && !confirmed) {
      setUserConfirm({
        title: zh ? `确认对账号「${target}」执行 ${action}` : `Confirm ${action} for ${target}`,
        impacts: [
          zh ? `操作类型：${action} · 目标账号：${target}` : `Action: ${action} · Account: ${target}`,
          zh ? '该操作将立即影响该账号的登录会话与访问权限' : 'Immediately affects sign-in sessions and permissions for this account',
        ],
        confirmLabel: zh ? '确认执行' : 'Confirm',
        onConfirm: async () => {
          await mutate(action, target, true);
        },
      });
      return;
    }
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
        {pages.map(([id, I, label]) => (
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
              <h3 className="ui-m-0">{zh ? '主机授权' : 'Host permissions'}</h3>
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
      {section === 'proxy' && <PanelProxySettings />}
      {userConfirm && (
        <ConfirmModal
          open
          title={userConfirm.title}
          impacts={userConfirm.impacts}
          confirmLabel={userConfirm.confirmLabel}
          busy={busy || permBusy}
          onCancel={() => setUserConfirm(null)}
          onConfirm={async () => {
            const fn = userConfirm.onConfirm;
            setUserConfirm(null);
            await fn();
          }}
        />
      )}
    </>
  );
}
export function Compose({
  hosts,
  selected,
  onProjects,
}: Pick<Props, 'hosts' | 'selected' | 'onProjects'>) {
  const zh = useI18n().locale === 'zh';
  const toast = useToast();
  const [host, pick] = useState(selected || hosts[0]?.id || ''),
    [projects, list] = useState<Project[]>([]),
    [project, choose] = useState(''),
    [projectQuery, setProjectQuery] = useState(''),
    [stateFilter, setStateFilter] = useState(''),
    [output, log] = useState(''),
    [error, fail] = useState(''),
    [busy, wait] = useState(false),
    [busyAction, setBusyAction] = useState('');
  useEffect(() => {
    if (!host && hosts.length) pick(selected || hosts[0].id);
  }, [host, hosts, selected]);
  const [content, edit] = useState(''),
    [initialYaml, setInitialYaml] = useState(''),
    [revision, rev] = useState(''),
    [action, ask] = useState(''),
    [confirm, type] = useState(''),
    [confirmDiscardYaml, setConfirmDiscardYaml] = useState(false);
  const yamlDirty = Boolean(revision && content !== initialYaml);
  useDirtyGuard(yamlDirty);
  async function exec(a: string) {
    wait(true);
    setBusyAction(a);
    fail('');
    log('');
    try {
      const path = '/hosts/' + encodeURIComponent(host) + '/compose';
      if (a === 'list') {
        const v = await post<Project[]>(path, { action: 'list' });
        list(v);
        choose(v[0]?.Name || '');
        rev('');
        setInitialYaml('');
        if (!v.length) log(zh ? '未发现 Compose 项目' : 'No Compose projects found');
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
        const loaded = r.content || '';
        edit(loaded);
        setInitialYaml(loaded);
        rev(r.revision || '');
      } else {
        log(r.output || '✓ 执行成功');
        toast.push(`${project} · ${a} ${zh ? '已完成' : 'completed'}`, 'success');
        if (a === 'save' || a === 'rollback') {
          rev('');
          setInitialYaml('');
        }
      }
    } catch (e) {
      fail(msg(e));
    } finally {
      wait(false);
      setBusyAction('');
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
      {error && (
        <div className="ui-mb-3">
          <ErrorBanner
            message={error}
            onRetry={target ? () => void exec('list') : undefined}
            onDismiss={() => fail('')}
          />
        </div>
      )}
      {busy && (
        <div className="ui-mb-3">
          <TaskProgress
            label={
              busyAction === 'list'
                ? zh
                  ? '正在扫描远端 Docker Compose 项目…'
                  : 'Scanning remote Compose projects…'
                : `${project} · ${busyAction}`
            }
            status="running"
          />
        </div>
      )}
      {!projects.length ? (
        busy ? (
          <Skeleton rows={3} label={zh ? '正在发现 Compose 项目…' : 'Discovering Compose projects…'} />
        ) : (
          <EmptyState
            icon={<Layers3 size={22} />}
            title={
              !hosts.length
                ? zh
                  ? '尚未添加主机'
                  : 'No hosts yet'
                : output || (zh ? '查找远端 Compose 项目' : 'Find remote Compose projects')
            }
            description={
              hosts.length
                ? zh
                  ? '选择目标主机，点击「发现项目」通过 SSH 读取 Docker Compose 应用列表。'
                  : 'Select a host and click Find projects to list remote Docker Compose apps.'
                : zh
                  ? '请先在主机库添加 SSH 主机连接。'
                  : 'Add an SSH connection in Hosts first.'
            }
            actions={
              target ? (
                <Button variant="primary" icon={<RefreshCw size={14} />} onClick={() => void exec('list')}>
                  {zh ? '发现项目' : 'Find projects'}
                </Button>
              ) : undefined
            }
          />
        )
      ) : (
        <div className="ops-split compose-layout">
          <section className="ops-panel">
            <h3>
              <Layers3 size={16} />
              {zh ? '项目' : 'Projects'} · {projects.length}
            </h3>
            <div className="ui-toolbar" style={{ marginTop: 8 }}>
              <SearchInput
                value={projectQuery}
                onChange={setProjectQuery}
                placeholder={zh ? '筛选项目名…' : 'Filter projects…'}
              />
              <Select
                aria-label={zh ? '按状态筛选项目' : 'Filter by Compose state'}
                value={stateFilter}
                onChange={(e) => setStateFilter(e.target.value)}
                className="ui-w-auto"
              >
                <option value="">{zh ? '全部' : 'All'}</option>
                <option value="running">{zh ? '运行中' : 'Running'}</option>
                <option value="exited">{zh ? '已停止' : 'Exited'}</option>
              </Select>
            </div>
            {projects
              .filter((p) => {
                const q = projectQuery.trim().toLowerCase();
                if (q && !(p.Name + ' ' + p.ConfigFiles).toLowerCase().includes(q)) return false;
                if (stateFilter && !p.Status.toLowerCase().includes(stateFilter)) return false;
                return true;
              })
              .map((p) => {
                const st = p.Status.toLowerCase().includes('running')
                  ? 'running'
                  : p.Status.toLowerCase().includes('exited')
                    ? 'disabled'
                    : 'unknown';
                return (
                  <button
                    className="project"
                    key={p.Name}
                    data-on={project === p.Name}
                    disabled={locked}
                    onClick={() => {
                      choose(p.Name);
                      rev('');
                      setInitialYaml('');
                      log('');
                      ask('');
                      type('');
                      fail('');
                    }}
                  >
                    <span>{p.Name}</span>
                    <StatusBadge status={st} label={p.Status} />
                  </button>
                );
              })}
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
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                      <strong>docker-compose.yml</strong>
                      <DirtyBadge dirty={yamlDirty} />
                    </div>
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
                        <Button variant="primary" disabled={busy || !target} onClick={() => ask('save')}>
                          校验并保存
                        </Button>
                        <Button variant="danger" disabled={busy || !target} onClick={() => ask('rollback')}>
                          恢复上一版配置
                        </Button>
                        <Button
                          variant="secondary"
                          disabled={busy}
                          onClick={() => {
                            if (yamlDirty) {
                              setConfirmDiscardYaml(true);
                              return;
                            }
                            rev('');
                            edit('');
                            setInitialYaml('');
                          }}
                        >
                          关闭
                        </Button>
                      </div>
                    )}
                  </>
                )}
                <ConfirmModal
                  open={confirmDiscardYaml}
                  title={zh ? '放弃未保存的 YAML 修改？' : 'Discard unsaved YAML edits?'}
                  impacts={[zh ? `将丢弃对 ${project} 配置文件的本地未保存更改` : `Unsaved YAML changes for ${project} will be lost`]}
                  confirmLabel={zh ? '放弃并关闭' : 'Discard'}
                  onCancel={() => setConfirmDiscardYaml(false)}
                  onConfirm={() => {
                    setConfirmDiscardYaml(false);
                    rev('');
                    edit('');
                    setInitialYaml('');
                  }}
                />
                {action && (
                  <div className="ops-confirm">
                    <strong>
                      {label} · {target?.name || host} / {project}
                    </strong>
                    <div className="ui-impact-box" style={{ margin: '8px 0' }}>
                      <strong>{zh ? '影响范围' : 'Impact scope'}</strong>
                      <ul>
                        <li>
                          {zh ? `目标主机与项目：${target?.name || host} / ${project}` : `Target: ${target?.name || host} / ${project}`}
                        </li>
                        <li>
                          {action === 'stop'
                            ? zh
                              ? '将停止该项目下全部运行中容器，可能导致对外服务中断'
                              : 'Stops all running containers in this project and may cause downtime'
                            : action === 'save'
                              ? zh
                                ? '将覆盖远端 Compose 配置文件（自动备份旧版）'
                                : 'Overwrites remote Compose YAML (previous version is backed up)'
                              : zh
                                ? '将变更远端容器或配置状态，期间服务可能短暂中断'
                                : 'Mutates remote containers or configuration; brief interruption possible'}
                        </li>
                      </ul>
                    </div>
                    <p>
                      {zh
                        ? '请输入项目名以确认执行：'
                        : 'Type the project name to confirm: '}
                      <code>{project}</code>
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
                      <Button
                        variant="danger-solid"
                        loading={busy}
                        disabled={!target || confirm !== project}
                        onClick={() => void exec(action)}
                      >
                        确认执行
                      </Button>
                      <Button
                        variant="secondary"
                        disabled={busy}
                        onClick={() => {
                          ask('');
                          type('');
                        }}
                      >
                        取消
                      </Button>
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
  const toast = useToast();
  const [items, set] = useState<Book[]>([]),
    [title, name] = useState(''),
    [body, content] = useState(''),
    [error, fail] = useState(''),
    [saving, setSaving] = useState(false),
    [pendingDelete, setPendingDelete] = useState<Book | null>(null),
    [query, find] = useState('');
  const dirty = Boolean(title.trim() || body.trim());
  useDirtyGuard(dirty);
  const load = () =>
    request<Book[]>('/ops/runbooks')
      .then((rows) => {
        set(rows);
        fail('');
      })
      .catch((e) => fail(msg(e)));
  useEffect(() => {
    void load();
  }, []);
  async function save(id = '') {
    if (saving) return;
    setSaving(true);
    try {
      await post('/ops/runbooks', { id, title, body });
      content('');
      name('');
      fail('');
      toast.push(id ? '知识库文档已删除' : '知识库文档已保存', 'success');
      await load();
    } catch (e) {
      fail(msg(e));
    } finally {
      setSaving(false);
    }
  }
  const filtered = items.filter((v) => (v.title + v.body).toLowerCase().includes(query.toLowerCase()));
  return (
    <>
      <header className="ops-heading">
        <h2>运维知识库</h2>
        <SearchInput value={query} onChange={find} placeholder="搜索故障或操作手册" />
      </header>
      {error && (
        <div className="ui-mb-3">
          <ErrorBanner message={error} onRetry={load} onDismiss={() => fail('')} />
        </div>
      )}
      <div className="ops-split">
        <section className="ops-panel">
          <h3>操作手册与复盘</h3>
          {!filtered.length && (
            <EmptyState
              title={items.length ? '无匹配文档' : '暂无操作手册'}
              description="保存常用排查步骤后，可在 AI 助手中检索并引用。"
            />
          )}
          {filtered.map((v) => (
            <details key={v.id}>
              <summary>{v.title}</summary>
              <pre>{v.body}</pre>
              <Button size="sm" variant="danger" onClick={() => setPendingDelete(v)}>
                删除
              </Button>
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
          <h3 className="ui-inline-md">
            添加文档
            <DirtyBadge dirty={dirty} />
          </h3>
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
          <Button type="submit" variant="primary" loading={saving}>
            保存
          </Button>
        </form>
      </div>
      <ConfirmModal
        open={Boolean(pendingDelete)}
        title={pendingDelete ? `删除文档「${pendingDelete.title}」` : ''}
        impacts={['该操作手册将被永久移除且无法恢复', 'AI 助手将不再能检索此文档内容']}
        confirmLabel="确认删除"
        busy={saving}
        onCancel={() => setPendingDelete(null)}
        onConfirm={async () => {
          if (!pendingDelete) return;
          const id = pendingDelete.id;
          setPendingDelete(null);
          await save(id);
        }}
      />
    </>
  );
}
