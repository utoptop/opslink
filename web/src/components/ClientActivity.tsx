import { useEffect, useState } from 'react';
import { ArrowLeft, ArrowRight, History, Inbox, ListFilter, ShieldAlert } from 'lucide-react';
import { redactTerminal } from './TerminalContext';
import { ApiError, request } from '../lib/api';
import type { Translate } from './clientTemplates';
import { Button, ConfirmModal, EmptyState, ErrorBanner, Select, Skeleton, StatusBadge } from '../ui';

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
  const tone = ['success', 'ok'].includes(state)
    ? 'success'
    : ['pending', 'pending_approval', 'queued', 'unknown', 'running'].includes(state)
      ? 'warning'
      : 'danger';
  return <StatusBadge tone={tone} label={t(statusNames[state] || state, state)} />;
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
  }, [id, t]);
  if (error) return <ErrorBanner message={error} />;
  if (!data) return <Skeleton rows={2} label={t('正在读取…', 'Loading…')} />;
  if (data.result_locked)
    return <p className="ac-activity-note">{t('结果已加密，解锁凭据库后可查看。', 'Result encrypted. Unlock the vault to view.')}</p>;
  if (data.result === undefined || data.result === null)
    return <p className="ac-activity-note">{t('暂无可用结果或已过保留期。', 'Result unavailable or retention period elapsed.')}</p>;
  const value = data.result as Record<string, unknown>;
  if (typeof value.stdout !== 'string' && typeof value.stderr !== 'string')
    return (
      <pre className="ac-activity-pre" dir="ltr">
        {safeJSON(data.result)}
      </pre>
    );
  const { stdout, stderr, ...meta } = value;
  return (
    <div className="ac-activity-streams">
      <p className="ac-activity-note">{t('以下为远程输出，内容不可信。', 'The following remote output is untrusted.')}</p>
      {(
        [
          ['stdout', stdout],
          ['stderr', stderr],
        ] as const
      ).map(
        ([stream, text]) =>
          typeof text === 'string' &&
          text.length > 0 && (
            <div key={stream} className="ac-activity-stream">
              <h4>{stream}</h4>
              <pre className="ac-activity-pre" dir="ltr">
                {redactTerminal(text)}
              </pre>
              {!!value[stream + '_truncated'] && (
                <small className="ac-activity-warn">{t('输出已截断', 'Output truncated')}</small>
              )}
            </div>
          ),
      )}
      <details className="ac-activity-details">
        <summary>{t('退出码与执行详情', 'Exit code and details')}</summary>
        <pre className="ac-activity-pre" dir="ltr">
          {safeJSON(meta)}
        </pre>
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
  const [pendingConfirm, setPendingConfirm] = useState<{
    row: Change;
    kind: 'approve' | 'reject' | 'cancel';
  } | null>(null);

  if (!rows.length) {
    return (
      <EmptyState
        icon={<Inbox size={22} />}
        title={t('暂无操作请求', 'No requests yet')}
        description={t('来自外部客户端与 MCP 工具的待审批及历史操作会展示在此处。', 'Pending and recent client API / MCP requests appear here.')}
      />
    );
  }
  return (
    <div className="ac-activity-stack">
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
          <article className="ac-activity-card" key={r.id} data-pending={pending}>
            <header className="ac-activity-head">
              <h3>{r.key_name}</h3>
              <code className="ac-mono-chip">{r.tool}</code>
              <small className="ac-activity-meta">{mode}</small>
              <Status state={state} t={t} />
            </header>
            <p className="ac-activity-meta">
              {host(r.host_id)} · {format(r.created)} · <code>{r.request_id}</code>
              {r.svc && t(' · 后台独立运行', ' · Unattended')}
              {r.queue_ms != null && t(' · 排队 ', ' · Queued ') + r.queue_ms + ' ms'}
            </p>
            {state === 'queued' && (
              <footer className="ac-activity-foot">
                <Button
                  size="sm"
                  variant="danger"
                  disabled={busy}
                  onClick={() => setPendingConfirm({ row: r, kind: 'cancel' })}
                >
                  {t('取消排队', 'Cancel request')}
                </Button>
              </footer>
            )}
            {['unknown', 'timeout'].includes(state) && (
              <ErrorBanner
                tone="warning"
                message={t(
                  '实际执行结果可能未知。请按原请求 ID 核实主机状态，避免重复执行。',
                  'Execution may be uncertain. Check the host using the original request ID before retrying.',
                )}
              />
            )}
            {pending ? (
              <>
                <pre className="ac-activity-pre" dir="ltr">
                  {preview}
                </pre>
                {r.result_locked && (
                  <ErrorBanner
                    tone="warning"
                    message={t('无法解密操作参数，请核对主机授权。', 'Cannot decrypt arguments. Check the host grant.')}
                  />
                )}
                {masked && (
                  <ErrorBanner
                    tone="danger"
                    message={t(
                      '参数含敏感或控制字符，无法准确核对。请拒绝并改用不含密钥的请求。',
                      'Sensitive or control characters prevent exact review. Reject this request and resubmit without secrets.',
                    )}
                  />
                )}
                <footer className="ac-activity-foot">
                  <small className="ac-activity-hint">
                    <ShieldAlert size={14} />
                    {t('核实主机和参数，截止', 'Check host and arguments. Expires')} {format(r.created + 600)}
                  </small>
                  <div className="ac-activity-actions">
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={busy}
                      onClick={() => setPendingConfirm({ row: r, kind: 'reject' })}
                    >
                      {t('拒绝', 'Reject')}
                    </Button>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy || !r.arguments || masked}
                      onClick={() => setPendingConfirm({ row: r, kind: 'approve' })}
                    >
                      {t('批准执行', 'Approve')}
                    </Button>
                  </div>
                </footer>
              </>
            ) : (
              ['success', 'failed', 'unknown', 'timeout'].includes(state) && (
                <>
                  <footer className="ac-activity-foot">
                    <Button
                      size="sm"
                      variant="secondary"
                      aria-expanded={expanded === r.id}
                      onClick={() => show(expanded === r.id ? '' : r.id)}
                    >
                      {expanded === r.id ? t('隐藏结果', 'Hide result') : t('查看结果', 'View result')}
                    </Button>
                  </footer>
                  {expanded === r.id && <Result id={r.id} t={t} />}
                </>
              )
            )}
          </article>
        );
      })}
      <ConfirmModal
        open={Boolean(pendingConfirm)}
        title={
          pendingConfirm
            ? pendingConfirm.kind === 'approve'
              ? t('确认批准操作', 'Confirm action approval')
              : pendingConfirm.kind === 'cancel'
                ? t('取消排队任务', 'Cancel queued request')
                : t('确认拒绝操作', 'Reject action request')
            : ''
        }
        impacts={
          pendingConfirm
            ? [
                `${t('目标主机', 'Target host')}: ${host(pendingConfirm.row.host_id)}`,
                `${t('调用工具', 'Tool')}: ${pendingConfirm.row.tool} (${pendingConfirm.row.request_id})`,
                pendingConfirm.kind === 'approve'
                  ? t('批准后将立即在目标主机派发执行，已产生变更不可自动回滚', 'Executes immediately on the target host without automatic rollback')
                  : pendingConfirm.kind === 'cancel'
                    ? t('将中止仍在排队的请求，不再执行', 'Cancels this queued request before execution')
                    : t('拒绝后客户端会收到明确拒绝响应', 'Client receives a structured rejection error'),
              ]
            : []
        }
        danger={pendingConfirm?.kind !== 'approve'}
        confirmLabel={
          pendingConfirm?.kind === 'approve'
            ? t('批准执行', 'Approve')
            : pendingConfirm?.kind === 'cancel'
              ? t('确认取消', 'Cancel request')
              : t('确认拒绝', 'Reject')
        }
        busy={busy}
        onCancel={() => {
          if (!busy) setPendingConfirm(null);
        }}
        onConfirm={() => {
          if (!pendingConfirm) return;
          const { row, kind } = pendingConfirm;
          setPendingConfirm(null);
          if (kind === 'cancel') cancel(row.id);
          else decide(row.id, kind === 'approve');
        }}
      />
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
    <section className="ac-activity-card">
      <header className="ac-activity-head">
        <h3 className="ac-activity-title">
          <History size={16} />
          {t('工具调用记录', 'Tool calls')}
        </h3>
        <div className="ac-activity-filter">
          <ListFilter size={15} />
          <Select
            selectSize="sm"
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
          </Select>
        </div>
      </header>
      {error && <ErrorBanner message={error} onRetry={() => go([...history])} />}
      {!data && !error && <Skeleton rows={3} label={t('正在加载调用记录…', 'Loading call log…')} />}
      {data && !data.calls.length && (
        <EmptyState title={t('暂无调用记录', 'No calls yet')} description={t('客户端 MCP 与 REST API 调用审计日志将在此处记录。', 'MCP and REST API audit entries appear here.')} />
      )}
      {data?.calls.map((row) => (
        <div className="ac-activity-call-row" key={row.id}>
          <div>
            <strong>{row.key_name}</strong>
            <small className="ac-activity-meta">{format(row.created)}</small>
          </div>
          <div>
            <code className="ac-mono-chip">{row.tool}</code>
            <small className="ac-activity-meta">
              {row.protocol.toUpperCase()} · {row.host_id ? host(row.host_id) : '—'}
            </small>
          </div>
          <div>
            <Status state={row.status} t={t} />
            <small className="ac-activity-meta">{row.duration_ms} ms</small>
          </div>
          {row.request_id && <code className="ac-mono-chip">{row.request_id}</code>}
        </div>
      ))}
      {(history.length > 0 || data?.has_more) && (
        <footer className="ac-activity-foot">
          <Button
            size="sm"
            variant="secondary"
            icon={<ArrowLeft size={13} />}
            disabled={loading || !history.length}
            onClick={() => go(history.slice(0, -1))}
          >
            {t('上一页', 'Previous')}
          </Button>
          <span className="ac-activity-meta">
            {t('第', 'Page')} {history.length + 1}
          </span>
          <Button
            size="sm"
            variant="secondary"
            disabled={loading || !data?.has_more || !data.calls.length}
            onClick={() => {
              if (data) go([...history, Math.min(...data.calls.map((c) => c.id))]);
            }}
          >
            {t('下一页', 'Next')}
            <ArrowRight size={13} />
          </Button>
        </footer>
      )}
    </section>
  );
}
