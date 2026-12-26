import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  Clock3,
  KeyRound,
  Pause,
  Play,
  Server,
  ShieldCheck,
} from 'lucide-react';
import type { WorkspaceMode, HostDto } from '../types';
import { useI18n } from '../lib/i18n';
import { request } from '../lib/api';
import './control.css';

type Call = {
  id: number;
  client: string;
  protocol: string;
  tool: string;
  target: string | null;
  status: string;
  duration_ms: number;
  created: number;
};
type Overview = {
  paused: boolean;
  revision: number;
  active_keys: number;
  pending: number;
  queued: number;
  running: number;
  calls: Call[];
  reset: boolean;
};
type Props = { hosts: HostDto[]; pendingApprovals: number; onNavigate: (next: WorkspaceMode) => void };

function useControlStream() {
  const [data, setData] = useState<Overview>();
  const [live, setLive] = useState(false);
  useEffect(() => {
    let stream: EventSource | undefined;
    let retry: number | undefined;
    let backoff = 1000;
    const close = () => {
      window.clearTimeout(retry);
      stream?.close();
      stream = undefined;
    };
    const connect = () => {
      close();
      setLive(false);
      if (document.hidden) return;
      const source = new EventSource('/api/v1/control/events');
      stream = source;
      source.addEventListener('control', (event) => {
        if (stream !== source) return;
        const next: Overview = JSON.parse((event as MessageEvent).data);
        setData((old) => {
          if (!old || next.reset) return next;
          const seen = new Set(next.calls.map((c) => c.id));
          return {
            ...next,
            calls: [...next.calls, ...old.calls.filter((c) => !seen.has(c.id))].slice(0, 32),
          };
        });
        setLive(true);
        backoff = 1000;
      });
      source.onerror = () => {
        if (stream !== source) return;
        setLive(false);
        // Native EventSource resumes transient failures with Last-Event-ID.
        if (source.readyState === EventSource.CLOSED) {
          retry = window.setTimeout(connect, backoff);
          backoff = Math.min(30000, backoff * 2);
        }
      };
    };
    connect();
    document.addEventListener('visibilitychange', connect);
    return () => {
      close();
      document.removeEventListener('visibilitychange', connect);
    };
  }, []);
  return { data, live };
}

export default function ControlOverview({ hosts, pendingApprovals, onNavigate }: Props) {
  const zh = useI18n().locale === 'zh';
  const t = (cn: string, en: string) => (zh ? cn : en);
  const { data, live } = useControlStream();
  const modal = useRef<HTMLDialogElement>(null);
  const [intent, setIntent] = useState<{ paused: boolean; revision: number }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [selected, setSelected] = useState<number>();
  const current = data?.calls.find((call) => call.id === selected) ?? data?.calls[0];
  const names = new Map(hosts.map((h) => [h.id, h.name]));
  const cards = [
    { mode: 'hosts', title: t('主机库', 'Hosts'), value: hosts.length, Icon: Server },
    {
      mode: 'access',
      title: t('有效个人密钥', 'Active personal keys'),
      value: data?.active_keys,
      Icon: KeyRound,
    },
    {
      mode: 'approvals',
      title: t('待审批', 'Awaiting review'),
      value: pendingApprovals,
      Icon: ShieldCheck,
    },
    {
      mode: 'ops',
      title: t('排队与执行中', 'Queued and running'),
      value: data && data.queued + data.running,
      Icon: Clock3,
    },
  ] as const;
  const submit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busy || !intent) return;
    const form = e.currentTarget;
    const params = new FormData(form);
    setBusy(true);
    setError('');
    try {
      const result = await request<{ cancelled: number }>('/control', {
        method: 'PUT',
        body: JSON.stringify({
          ...intent,
          password: params.get('password') ?? '',
          otp: params.get('otp') ?? '',
        }),
      });
      setNotice(
        intent.paused
          ? t(
              '已暂停，已取消 ' + result.cancelled + ' 项任务',
              'Paused. Cancelled ' + result.cancelled + ' tasks.',
            )
          : t('已恢复写入，取消的任务不会重放', 'Writes resumed. Cancelled tasks will not replay.'),
      );
      modal.current?.close();
    } catch {
      setError(
        t(
          '变更失败。请核对身份、控制状态与连接后重试。',
          'Change failed. Check your credentials, current state and connection.',
        ),
      );
    } finally {
      form.reset();
      setBusy(false);
    }
  };
  return (
    <main className="control-overview">
      <div className="co-body">
        <header>
          <h1>{t('控制台', 'Control center')}</h1>
          <span role="status" className={live ? 'co-live' : ''}>
            <Activity size={15} />
            {live ? t('实时同步', 'Live') : t('等待同步', 'Waiting for updates')}
          </span>
        </header>
        <div className="co-cards">
          {cards.map(({ mode, title, value, Icon }) => (
            <button key={mode} onClick={() => onNavigate(mode)}>
              <span>
                <Icon size={16} />
                {title}
                <ArrowUpRight size={14} />
              </span>
              <strong>{value ?? '—'}</strong>
            </button>
          ))}
        </div>
        <section className="co-guard">
          <div>
            <h2>
              {t('个人密钥写入', 'Personal key writes')} ·{' '}
              {data ? (data.paused ? t('已暂停', 'Paused') : t('已启用', 'Enabled')) : '—'}
            </h2>
            <p>
              {t(
                '暂停会取消个人密钥待批与排队的写入，关闭 Turbo。工作空间密钥与已发出的操作不受影响。',
                'Pausing cancels pending and queued personal writes and clears Turbo. Workspace keys and operations already sent are unaffected.',
              )}
            </p>
            {notice && <p role="status">{notice}</p>}
          </div>
          <button
            className="co-action"
            disabled={!live || !data || busy}
            onClick={() => {
              if (!data) return;
              setError('');
              setNotice('');
              setIntent({ paused: !data.paused, revision: data.revision });
              modal.current?.showModal();
            }}
          >
            {data?.paused ? (
              <>
                <Play size={14} />
                {t('恢复写入', 'Resume writes')}
              </>
            ) : (
              <>
                <Pause size={14} />
                {t('暂停写入', 'Pause writes')}
              </>
            )}
          </button>
        </section>
        {current && (
          <section className="co-flow">
            <header>
              <h2>
                {t('调用路径', 'Call path')} · #{current.id}
              </h2>
              {current.id !== data?.calls[0]?.id && (
                <button onClick={() => setSelected(undefined)}>{t('跟随最新', 'Follow latest')}</button>
              )}
            </header>
            <ol>
              {[
                [t('客户端', 'Client'), current.client],
                [t('协议', 'Protocol'), current.protocol],
                [t('工具', 'Tool'), current.tool],
                [
                  t('目标', 'Target'),
                  current.target
                    ? (names.get(current.target) ?? current.target)
                    : t('未指定', 'Unspecified'),
                ],
              ].map(([title, value], i) => (
                <li key={title}>
                  {i > 0 && (
                    <svg viewBox="0 0 32 16" aria-hidden="true">
                      <path
                        d="M1 8h29m-6-6 6 6-6 6"
                        stroke="currentColor"
                        strokeWidth="1.5"
                        fill="none"
                      />
                    </svg>
                  )}
                  <small>{title}</small>
                  <strong>{value}</strong>
                </li>
              ))}
            </ol>
          </section>
        )}
        <section className="co-history">
          <header>
            <h2>{t('个人客户端调用', 'Personal client activity')}</h2>
            <button onClick={() => onNavigate('access')}>
              {t('授权中心', 'Access Center')} <ArrowUpRight size={14} />
            </button>
          </header>
          {data?.calls.length ? (
            <div
              className="co-table"
              tabIndex={0}
              role="region"
              aria-label={t('最近调用', 'Recent calls')}
            >
              <table>
                <thead>
                  <tr>
                    {(zh
                      ? ['时间', '客户端', '协议', '工具', '目标', '状态', '耗时']
                      : ['Time', 'Client', 'Protocol', 'Tool', 'Target', 'Status', 'Duration']
                    ).map((l) => (
                      <th key={l}>{l}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.calls.map((c) => (
                    <tr key={c.id}>
                      <td>{new Date(c.created * 1000).toLocaleTimeString()}</td>
                      <td>{c.client}</td>
                      <td>{c.protocol}</td>
                      <td>
                        <button
                          type="button"
                          aria-pressed={current?.id === c.id}
                          onClick={() => setSelected(c.id)}
                          aria-label={t('查看调用路径', 'View call path') + ' #' + c.id + ' ' + c.tool}
                        >
                          <code>{c.tool}</code>
                        </button>
                      </td>
                      <td>{c.target ? (names.get(c.target) ?? c.target) : '—'}</td>
                      <td>{c.status}</td>
                      <td>{c.duration_ms} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="co-empty">
              <Activity size={26} />
              <strong>
                {data
                  ? t('暂无调用记录', 'No calls yet')
                  : t('正在连接事件流', 'Connecting to event stream')}
              </strong>
              <p>
                {t(
                  '此处显示最近 32 次个人密钥调用，不显示输入和输出内容。',
                  'The last 32 calls appear here without inputs or outputs.',
                )}
              </p>
            </div>
          )}
        </section>
        <dialog
          ref={modal}
          aria-labelledby="control-title"
          onCancel={(e) => {
            if (busy) e.preventDefault();
          }}
          onClose={() => setIntent(undefined)}
        >
          <form onSubmit={submit}>
            <h2 id="control-title">
              {intent?.paused
                ? t('暂停个人密钥写入？', 'Pause personal writes?')
                : t('验证身份并恢复写入', 'Verify and resume writes')}
            </h2>
            <p>
              {t(
                '已取消的任务不会自动重试。请在重新提交前核对远端状态。',
                'Cancelled tasks will not retry. Verify remote state before resubmitting.',
              )}
            </p>
            {intent && !intent.paused && (
              <>
                <label>
                  {t('当前密码', 'Current password')}
                  <input type="password" name="password" required autoComplete="current-password" />
                </label>
                <label>
                  {t('动态验证码（如已启用）', 'One-time code (if enabled)')}
                  <input inputMode="numeric" name="otp" autoComplete="one-time-code" maxLength={6} />
                </label>
              </>
            )}
            {error && <p role="alert">{error}</p>}
            <footer>
              <button type="button" disabled={busy} onClick={() => modal.current?.close()}>
                {t('取消', 'Cancel')}
              </button>
              <button
                className="co-action"
                disabled={busy || !live || intent?.revision !== data?.revision}
              >
                {t('确认', 'Confirm')}
              </button>
            </footer>
          </form>
        </dialog>
      </div>
    </main>
  );
}
