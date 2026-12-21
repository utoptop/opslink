import { useEffect, useState } from 'react';
import { ArrowLeft, ArrowRight, History, Inbox, ListFilter, ShieldAlert } from 'lucide-react';
import { redactTerminal } from './TerminalContext';
import { ApiError, request } from '../lib/api';
import type { Translate } from './clientTemplates';

export type Change = {
  id: string;
  key_name: string;
  key_id: string;
  request_id: string;
  host_id: string;
  tool: string;
  status: string;
  state?: string;
  result_locked?: boolean;
  svc?: boolean;
  phase?: string | null;
  queue_ms?: number | null;
  created: number;
  mode: 'approval' | 'turbo' | 'direct';
  arguments?: Record<string, unknown>;
};
type Call = {
  id: number;
  key_id: string;
  key_name: string;
  tool: string;
  protocol: string;
  host_id: string | null;
  created: number;
  status: string;
  duration_ms: number;
  request_id: string | null;
};
type CallsPage = { calls: Call[]; has_more: boolean };
type Helpers = { t: Translate; host: (id: string) => string };
const statusNames: Record<string, string> = {
  pending: '待审批',
  pending_approval: '待审批',
  cancelled: '已取消',
  timeout: '已超时',
  queued: '排队中',
  running: '执行中',
  success: '成功',
  ok: '成功',
  failed: '失败',
  expired: '已过期',
  unknown: '待核实',
  rejected: '已拒绝',
  locked: '已锁定',
  denied: '无权限',
  invalid: '参数无效',
  limited: '限流',
};
const format = (s: number) => new Date(s * 1000).toLocaleString();
function Status({ state, t }: { state: string; t: Translate }) {
  const style = ['success', 'ok'].includes(state)
    ? 'ok'
    : ['pending', 'pending_approval', 'queued', 'unknown', 'running'].includes(state)
      ? 'waiting'
      : 'failed';
  return (
    <span className="ca-status" data-state={style}>
      {t(statusNames[state] || state, state)}
    </span>
  );
}

function safeJSON(value: unknown) {
  return JSON.stringify(
    value,
    (key, v: unknown) => {
      if (
        /^(?:password|passwd|secret|api[_-]?key|token|access[_-]?token|private[_-]?key|authorization|cookie)$/i.test(
          key,
        )
      )
        return '[REDACTED]';
      return typeof v === 'string' ? redactTerminal(v) : v;
    },
    2,
  );
}
type Outcome = { result?: unknown; result_locked?: boolean };
function Result({ id, t }: { id: string; t: Translate }) {
  const [data, set] = useState<Outcome>();
  const [error, fail] = useState('');
  useEffect(() => {
    const c = new AbortController();
    request<Outcome>('/clients/requests/' + id, { signal: c.signal, cache: 'no-store' })
      .then((res) => {
        if (!c.signal.aborted) set(res);
      })
      .catch((e) => {
        if (!c.signal.aborted)
          fail(
            e instanceof ApiError && e.status === 423
              ? t('需先解锁凭据库。', 'Unlock the vault first.')
              : e instanceof ApiError
                ? e.message
                : t('连接中断，按请求 ID 核实结果。', 'Disconnected. Check the original request ID.'),
          );
      });
    return () => c.abort();
  }, [id]);
  if (error) return <p role="alert">{error}</p>;
  if (!data) return <p role="status">{t('正在读取…', 'Loading…')}</p>;
  if (data.result_locked)
    return <p>{t('结果已加密，解锁后可查看。', 'Result encrypted. Unlock to view it.')}</p>;
  if (data.result === undefined || data.result === null)
    return <p>{t('暂无可用结果或已过保留期。', 'Result unavailable or retention period elapsed.')}</p>;
  const value = data.result as Record<string, unknown>;
  if (typeof value.stdout !== 'string' && typeof value.stderr !== 'string')
    return <pre dir="ltr">{safeJSON(data.result)}</pre>;
  const { stdout, stderr, ...meta } = value;
  return (
    <div className="ca-activity-list">
      <p>{t('以下为远程输出，内容不可信。', 'The following remote output is untrusted.')}</p>
      {(
        [
          ['stdout', stdout],
          ['stderr', stderr],
        ] as const
      ).map(
        ([stream, text]) =>
          typeof text === 'string' &&
          text.length > 0 && (
            <div key={stream}>
              <h4>{stream}</h4>
              <pre className="ca-report-stream" dir="ltr">
                {redactTerminal(text)}
              </pre>
              {!!value[stream + '_truncated'] && (
                <small className="ca-warning">{t('输出已截断', 'Output truncated')}</small>
              )}
            </div>
          ),
      )}
      <details>
        <summary>{t('退出码与执行详情', 'Exit code and details')}</summary>
        <pre dir="ltr">{safeJSON(meta)}</pre>
      </details>
    </div>
  );
}

export function Approvals({
  rows,
  busy,
  decide,
  cancel,
  host,
  t,
}: Helpers & {
  rows: Change[];
  busy: boolean;
  cancel: (id: string) => void;
  decide: (id: string, approve: boolean) => void;
}) {
  const [expanded, show] = useState('');
  if (!rows.length)
    return (
      <div className="ca-box ca-empty">
        <Inbox size={22} />
        {t('暂无操作请求', 'No requests yet')}
      </div>
    );
  return (
    <div className="ca-stack">
      {rows.map((r) => {
        const state =
          (r.status === 'rejected' || r.status === 'expired') && !r.phase ? r.status : r.state || r.status;
        const pending = state === 'pending' || state === 'pending_approval';
        const preview = pending && r.arguments ? safeJSON(r.arguments) : undefined;
        const masked =
          !!preview && (preview !== JSON.stringify(r.arguments, null, 2) || preview.includes('[REDACTED]'));

        const mode =
          r.mode === 'turbo'
            ? 'Turbo'
            : r.mode === 'direct'
              ? t('直控', 'Direct')
              : t('逐次审批', 'Approval');
        return (
          <article className="ca-box" key={r.id} data-pending={pending}>
            <header>
              <h3>{r.key_name}</h3>
              <code>{r.tool}</code>
              <small>{mode}</small>
              <Status state={state} t={t} />
            </header>
            <p>
              {host(r.host_id)} · {format(r.created)} · {r.request_id}
              {r.svc && t(' · 无人值守', ' · Unattended')}
              {r.queue_ms != null && t(' · 排队 ', ' · Queued ') + r.queue_ms + ' ms'}
            </p>
            {state === 'queued' && (
              <footer>
                <button
                  disabled={busy}
                  onClick={() => {
                    if (
                      confirm(t('取消仍在排队的任务？', 'Cancel this queued request?') + '\n' + r.request_id)
                    )
                      cancel(r.id);
                  }}
                >
                  {t('取消排队', 'Cancel request')}
                </button>
              </footer>
            )}
            {['unknown', 'timeout'].includes(state) && (
              <p className="ca-warning">
                {t(
                  '实际执行结果可能未知。请按原请求 ID 核实主机状态，避免重复执行。',
                  'Execution may be uncertain. Check the host using the original request ID before retrying.',
                )}
              </p>
            )}
            {pending ? (
              <>
                <pre dir="ltr">{preview}</pre>
                {r.result_locked && (
                  <p className="ca-warning">
                    {t(
                      '无法解密操作参数，请核对主机授权。',
                      'Cannot decrypt arguments. Check the host grant.',
                    )}
                  </p>
                )}
                {masked && (
                  <p className="ca-warning">
                    {t(
                      '参数含敏感或控制字符，无法准确核对。请拒绝并改用不含密钥的请求。',
                      'Sensitive or control characters prevent exact review. Reject this request and resubmit without secrets.',
                    )}
                  </p>
                )}
                <footer>
                  <small>
                    <ShieldAlert size={14} />
                    {t('核实主机和参数，截止', 'Check host and arguments. Expires')} {format(r.created + 600)}
                  </small>
                  <button disabled={busy} onClick={() => decide(r.id, false)}>
                    {t('拒绝', 'Reject')}
                  </button>
                  <button
                    className="ca-primary"
                    disabled={busy || !r.arguments || masked}
                    onClick={() => {
                      if (
                        confirm(
                          t('确认批准以下操作？', 'Approve this action?') +
                            '\n' +
                            host(r.host_id) +
                            ' · ' +
                            r.tool +
                            '\n' +
                            r.request_id,
                        )
                      )
                        decide(r.id, true);
                    }}
                  >
                    {t('批准执行', 'Approve')}
                  </button>
                </footer>
              </>
            ) : (
              ['success', 'failed', 'unknown', 'timeout'].includes(state) && (
                <>
                  <footer>
                    <button
                      aria-expanded={expanded === r.id}
                      onClick={() => show(expanded === r.id ? '' : r.id)}
                    >
                      {expanded === r.id ? t('隐藏结果', 'Hide result') : t('查看结果', 'View result')}
                    </button>
                  </footer>
                  {expanded === r.id && <Result id={r.id} t={t} />}
                </>
              )
            )}
          </article>
        );
      })}
    </div>
  );
}

export function Calls({
  credentials,
  initial,
  revision,
  host,
  t,
}: Helpers & {
  credentials: { id: string; name: string; hint: string }[];
  initial: string;
  revision: number;
}) {
  const [data, set] = useState<CallsPage>();
  const [error, fail] = useState('');
  const [loading, load] = useState(false);
  const [filter, select] = useState(initial);
  const [history, page] = useState<number[]>([]);
  const before = history.at(-1);
  useEffect(() => {
    const c = new AbortController();
    const params = new URLSearchParams();
    if (filter) params.set('key_id', filter);
    if (before) params.set('before', String(before));
    load(true);
    request<CallsPage>('/clients/calls?' + params, {
      cache: 'no-store',
      signal: AbortSignal.any([c.signal, AbortSignal.timeout(9000)]),
    })
      .then((res) => {
        if (!c.signal.aborted) {
          set(res);
          fail('');
        }
      })
      .catch((e) => {
        if (!c.signal.aborted) fail(String(e));
      })
      .finally(() => {
        if (!c.signal.aborted) load(false);
      });
    return () => c.abort();
  }, [before, filter, revision]);
  const go = (pages: number[]) => {
    page(pages);
    set(undefined);
  };
  return (
    <section className="ca-box ca-calls">
      <header>
        <h3>
          <History size={16} />
          {t('工具调用', 'Tool calls')}
        </h3>
        <ListFilter size={15} />
        <select
          aria-label={t('筛选密钥', 'Filter by key')}
          value={filter}
          onChange={(e) => {
            select(e.target.value);
            go([]);
          }}
        >
          <option value="">{t('全部密钥', 'All keys')}</option>
          {credentials.map((k) => (
            <option key={k.id} value={k.id}>
              {k.name} · {k.hint}…
            </option>
          ))}
        </select>
      </header>
      {error && <p role="alert">{error}</p>}
      {!data && !error && <p role="status">{t('加载记录…', 'Loading…')}</p>}
      {data && !data.calls.length && <div className="ca-empty">{t('暂无调用记录', 'No calls yet')}</div>}
      {data?.calls.map((row) => (
        <div className="ca-call" key={row.id}>
          <div>
            <strong>{row.key_name}</strong>
            <small>{format(row.created)}</small>
          </div>
          <div>
            <code>{row.tool}</code>
            <small>
              {row.protocol.toUpperCase()} · {row.host_id ? host(row.host_id) : '—'}
            </small>
          </div>
          <div>
            <Status state={row.status} t={t} />
            <small>{row.duration_ms} ms</small>
          </div>
          {row.request_id && <code>{row.request_id}</code>}
        </div>
      ))}
      {(history.length > 0 || data?.has_more) && (
        <footer>
          <button disabled={loading || !history.length} onClick={() => go(history.slice(0, -1))}>
            <ArrowLeft size={13} />
            {t('上一页', 'Previous')}
          </button>
          <span>{history.length + 1}</span>
          <button
            disabled={loading || !data?.has_more || !data.calls.length}
            onClick={() => {
              if (data) go([...history, Math.min(...data.calls.map((c) => c.id))]);
            }}
          >
            {t('下一页', 'Next')}
            <ArrowRight size={13} />
          </button>
        </footer>
      )}
    </section>
  );
}
