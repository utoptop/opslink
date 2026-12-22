import { lazy, Suspense, useEffect, useState } from 'react';
import { Radio, ShieldCheck, Play, Pause, Boxes, Network, RefreshCw } from 'lucide-react';
import { request, api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { ContainerInfo } from '../types';
import type { Host } from './useLive';
import { ConfirmModal } from '../ui';

const post = <T,>(path: string, body: unknown) =>
  request<T>(path, { method: 'POST', body: JSON.stringify(body) });
const date = (t: number) => new Date(t * 1000).toLocaleString();
const pct = (n: number | null) => (n == null ? '—' : n.toFixed(1) + '%');

export function RecoveryCodes({ mfa }: { mfa: boolean }) {
  const [codes, show] = useState<string[]>([]),
    [password, setPw] = useState(''),
    [otp, code] = useState(''),
    [err, fail] = useState(''),
    [busy, wait] = useState(false),
    [confirmIssue, setConfirmIssue] = useState(false);
  async function issue() {
    fail('');
    wait(true);
    try {
      show((await post<{ codes: string[] }>('/auth/recovery', { password, otp })).codes);
      setConfirmIssue(false);
    } catch (e) {
      fail(String(e));
    } finally {
      setPw('');
      code('');
      wait(false);
    }
  }
  return (
    <details
      className="ops-panel nova"
      onToggle={(e) => {
        if (!e.currentTarget.open) {
          show([]);
          setPw('');
          code('');
        }
      }}
    >
      <summary>
        <ShieldCheck size={16} />
        管理员恢复码
      </summary>
      <p>恢复码可以重设密码、解除旧的动态码绑定和恢复加密凭据。请离线保管，使用任意一枚后整组失效。</p>
      {codes.length ? (
        <>
          <pre className="nova-codes">{codes.join('\n')}</pre>
          <div className="nova-row">
            <a
              download="opslink-recovery.txt"
              href={'data:text/plain;charset=utf-8,' + encodeURIComponent(codes.join('\n'))}
            >
              保存到本地
            </a>
            <button onClick={() => show([])}>已保存，隐藏恢复码</button>
          </div>
        </>
      ) : (
        <form
          className="nova-row"
          onSubmit={(e) => {
            e.preventDefault();
            setConfirmIssue(true);
          }}
        >
          <input
            aria-label="验证账号密码"
            type="password"
            placeholder="当前账号密码"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPw(e.target.value)}
          />
          {mfa && (
            <input
              aria-label="验证动态码"
              required
              inputMode="numeric"
              placeholder="下一组动态码"
              pattern="[0-9]{6}"
              value={otp}
              onChange={(e) => code(e.target.value)}
            />
          )}
          <button disabled={busy} className="primary">
            生成恢复码
          </button>
        </form>
      )}
      {err && <p role="alert">{err}</p>}
      <ConfirmModal
        open={confirmIssue}
        danger
        busy={busy}
        title="生成新的一组管理员恢复码"
        impacts={[
          '此前生成的所有恢复码将立即失效且无法再用于恢复',
          '请务必在生成后立即离线下载并妥善保管新恢复码',
        ]}
        confirmLabel="确认重新生成"
        onCancel={() => {
          if (!busy) setConfirmIssue(false);
        }}
        onConfirm={() => void issue()}
      />
    </details>
  );
}
type Machine = Pick<Host, 'id' | 'agent' | 'agent_version' | 'agent_metrics' | 'name' | 'cpu_baseline' | 'ram_baseline'>;
const AgentDeployment = lazy(() => import('./AgentDeployment'));
export function AgentPanel({ host }: { host: Machine }) {
  const [install, deploy] = useState(false);
  const metrics = host.agent_metrics;
  const [busy, wait] = useState(false),
    [msg, set] = useState(''),
    [confirmRevoke, setConfirmRevoke] = useState(false);
  async function revoke() {
    wait(true);
    set('');
    try {
      await post('/hosts/' + encodeURIComponent(host.id) + '/agent', {
        action: 'revoke',
      });
      setConfirmRevoke(false);
      set('已撤销，请等待状态刷新。');
    } catch (e) {
      set(String(e));
    } finally {
      wait(false);
    }
  }
  return (
    <details className="nova">
      <summary>
        <Radio size={16} />
        独立监控 Agent{' '}
        <small>
          {host.agent == null
            ? '未启用'
            : host.agent === 0
              ? '等待首报'
              : 'v' + host.agent_version + ' · ' + date(host.agent)}
        </small>
      </summary>
      {host.agent != null && (
        <p>
          {metrics ? <>
            Agent 上次采样　CPU {pct(metrics.cpu_percent)} · RSS {metrics.rss_bytes == null ? '—' : (metrics.rss_bytes / 1048576).toFixed(1) + ' MiB'}
            {' '}· 运行 {metrics.uptime_secs == null ? '—' : Math.floor(metrics.uptime_secs / 60) + ' 分钟'}
          </> : '暂无 Agent 自身指标'}
        </p>
      )}
      <p>面板生成 Docker 或 Compose 部署配置。容器首次有效上报后接管采集，网页退出后继续运行。</p>
      <div className="nova-row">
        <button className="primary" onClick={() => deploy(true)}>{host.agent == null ? '添加 Agent' : '替换 Agent'}</button>
        {install && (
          <Suspense fallback={null}>
            <AgentDeployment initial={host.id} onClose={() => deploy(false)} />
          </Suspense>
        )}
        {host.agent != null && (
          <button disabled={busy} onClick={() => setConfirmRevoke(true)}>
            撤销
          </button>
        )}
      </div>
      {msg && <p role="status">{msg}</p>}
      <ConfirmModal
        open={confirmRevoke}
        danger
        busy={busy}
        title={`撤销「${host.name}」的监控 Agent 上报凭据`}
        impacts={[
          `主机 ${host.name} 上运行的 Agent 容器将立即失去上报权限`,
          '此操作不会自动卸载远端主机上的 Agent 容器',
          '仅当该主机已配置可用 SSH 采集授权时，监控采样才会自动回退恢复',
        ]}
        confirmLabel="确认撤销凭据"
        onCancel={() => {
          if (!busy) setConfirmRevoke(false);
        }}
        onConfirm={() => void revoke()}
      />
    </details>
  );
}
type ReplayData = {
  samples: {
    time: number;
    cpu: number | null;
    ram: number | null;
    disk: number | null;
    running: number | null;
    total: number | null;
  }[];
  events: { time: number; action: string; detail: string }[];
};
export function Replay({ host }: { host: Machine }) {
  const [data, set] = useState<ReplayData>(),
    [index, seek] = useState(0),
    [playing, play] = useState(false),
    [err, fail] = useState('');
  const n = data?.samples.length ?? 0,
    sample = data?.samples[index];
  useEffect(() => {
    if (!playing) return;
    if (index >= n - 1) {
      play(false);
      return;
    }
    const timer = setTimeout(() => seek(index + 1), 450);
    return () => clearTimeout(timer);
  }, [n, playing, index]);
  async function load() {
    fail('');
    play(false);
    try {
      const d = await request<ReplayData>('/ops/replay/' + encodeURIComponent(host.id));
      d.samples.reverse();
      set(d);
      seek(Math.max(0, d.samples.length - 1));
    } catch (e) {
      fail(String(e));
    }
  }
  return (
    <details
      className="nova"
      onToggle={(e) => {
        if (e.currentTarget.open) void load();
        else play(false);
      }}
    >
      <summary>
        <Play size={15} />
        24 小时回放{' '}
        <small>
          7 日基线　CPU {pct(host.cpu_baseline)} · RAM {pct(host.ram_baseline)}
        </small>
      </summary>
      {err && <p role="alert">{err}</p>}
      {data && !n && <p>暂无采样</p>}
      {sample && (
        <>
          <div className="nova-row">
            <button
              onClick={() => {
                if (index === n - 1) seek(0);
                play(!playing);
              }}
              disabled={n < 2}
              aria-label={playing ? '暂停回放' : '播放'}
            >
              {playing ? <Pause size={14} /> : <Play size={14} />}
            </button>
            <input
              type="range"
              min={0}
              max={n - 1}
              aria-label="选择采样时间"
              value={index}
              onChange={(e) => {
                play(false);
                seek(+e.target.value);
              }}
            />
            <small>{date(sample.time)}</small>
          </div>
          <div className="nova-row">
            CPU {pct(sample.cpu)}　RAM {pct(sample.ram)}　磁盘 {pct(sample.disk)}　Docker{' '}
            {sample.running ?? '—'}/{sample.total ?? '—'}
          </div>
          <p>前后 5 分钟的告警与操作</p>
          <div className="nova-list">
            {data?.events
              .filter((e) => Math.abs(e.time - sample.time) <= 300)
              .map((e, i) => (
                <div key={i}>
                  {date(e.time)} · {e.action} · {e.detail}
                </div>
              ))}
          </div>
        </>
      )}
    </details>
  );
}
type Service = {
  name: string;
  depends: string[];
  networks: string[];
  image: string;
  local: string;
  remote: string;
  status: 'current' | 'changed' | 'pinned' | 'unknown';
};
export function DockerCenter({ host, project }: { host: string; project: string }) {
  const zh = useI18n().locale === 'zh';
  const [items, list] = useState<ContainerInfo[]>(),
    [services, show] = useState<Service[]>(),
    [busy, wait] = useState(false),
    [filter, search] = useState(''),
    [err, fail] = useState(''),
    [mode, select] = useState('');
  async function run(action: string) {
    wait(true);
    fail('');
    select(action);
    show(undefined);
    list(undefined);
    search('');
    try {
      if (action === 'stats') list((await api.metricsLatest(host)).containers);
      else
        show(
          (
            await post<{ services: Service[] }>('/hosts/' + encodeURIComponent(host) + '/compose', {
              action,
              project,
            })
          ).services,
        );
    } catch (e) {
      fail(String(e));
    } finally {
      wait(false);
    }
  }
  return (
    <section className="ops-panel nova compose-tools">
      <div className="nova-row">
        <h3>
          <Boxes size={17} />
          {zh ? 'Docker 检查' : 'Docker checks'}
        </h3>
        <button disabled={busy || !host} aria-pressed={mode === 'stats'} onClick={() => void run('stats')}>
          <RefreshCw size={14} />
          {zh ? '容器资源' : 'Resources'}
        </button>
        {project && (
          <>
            <button disabled={busy} aria-pressed={mode === 'topology'} onClick={() => void run('topology')}>
              <Network size={15} />
              {zh ? '服务依赖' : 'Dependencies'}
            </button>
            <button disabled={busy} aria-pressed={mode === 'registry'} onClick={() => void run('registry')}>
              {zh ? '检查镜像更新' : 'Image updates'}
            </button>
          </>
        )}
        {busy && <small role="status">{zh ? '正在读取…' : 'Loading…'}</small>}
      </div>
      {err && <p role="alert">{err}</p>}
      {items && (
        <>
          <div className="nova-row">
            <input
              value={filter}
              onChange={(e) => search(e.target.value)}
              placeholder="筛选容器、镜像或状态"
            />
            <small>全部 {items.length} 个容器</small>
          </div>
          <div className="nova-list">
            {items
              .filter((c) =>
                [c.name, c.image, c.state].join(' ').toLowerCase().includes(filter.toLowerCase()),
              )
              .map((c) => (
                <div className="nova-row" key={c.id}>
                  <div>
                    <b>{c.name}</b>
                    <small>
                      {c.image} · {c.status}
                    </small>
                  </div>
                  <span>CPU {c.cpu_percent ?? '—'}</span>
                  <span>RAM {c.mem_usage ?? '—'}</span>
                </div>
              ))}
          </div>
        </>
      )}
      {services && (
        <>
          {mode === 'registry' && (
            <p>远端与本地摘要不一致时标记差异。多架构索引可能与单平台摘要不同，请核对后再更新。</p>
          )}
          <div className="nova-list">
            {services.map((s) => (
              <div className="nova-row" key={s.name}>
                <div>
                  <b>{s.name}</b> {s.depends.length ? ' → ' + s.depends.join(' · ') : ' · 无前置依赖'}
                  <small>
                    {s.networks.join(' / ')}　{s.image || '本地构建'}
                  </small>
                </div>
                {mode === 'registry' && (
                  <div>
                    <strong>
                      {
                        {
                          current: '已同步',
                          changed: '摘要不同',
                          pinned: '已固定',
                          unknown: '无法确认',
                        }[s.status]
                      }
                    </strong>
                    <small title={s.local + ' / ' + s.remote}>
                      {s.local.slice(7, 19) || '—'} → {s.remote.slice(7, 19) || '—'}
                    </small>
                  </div>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
