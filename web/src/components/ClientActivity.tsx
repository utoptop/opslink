import { useEffect, useId, useState } from 'react';
import { ArrowLeft, ArrowRight, Check, ChevronDown, Clock3, History, Inbox, ListFilter, Server, ShieldAlert, X } from 'lucide-react';
import { redactTerminal } from './TerminalContext';
import { ApiError, request } from '../lib/api';
import type { Translate } from './clientTemplates';
import { Button, ConfirmModal, EmptyState, ErrorBanner, SearchInput, Select, Skeleton, StatusBadge } from '../ui';
import './client-activity.css';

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
const statusNames: Record<string, [string, string]> = {
  pending: ['待审批', 'Pending approval'],
  pending_approval: ['待审批', 'Pending approval'],
  cancelled: ['已取消', 'Cancelled'],
  timeout: ['已超时', 'Timed out'],
  queued: ['排队中', 'Queued'],
  running: ['执行中', 'Running'],
  success: ['成功', 'Success'],
  ok: ['成功', 'Success'],
  failed: ['失败', 'Failed'],
  expired: ['已过期', 'Expired'],
  unknown: ['待核实', 'Unconfirmed'],
  rejected: ['已拒绝', 'Rejected'],
  locked: ['已锁定', 'Locked'],
  denied: ['无权限', 'Denied'],
  invalid: ['参数无效', 'Invalid arguments'],
  limited: ['限流', 'Rate limited'],
};

function stateOf(row: Change) {
  return (row.status === 'rejected' || row.status === 'expired') && !row.phase
    ? row.status
    : row.state || row.status;
}

function statusName(state: string, t: Translate) {
  return Object.hasOwn(statusNames, state) ? t(...statusNames[state]) : state;
}

function Status({ state, t }: { state: string; t: Translate }) {
  const tone = ['success', 'ok'].includes(state)
    ? 'success'
    : ['pending', 'pending_approval', 'queued', 'unknown', 'running'].includes(state)
      ? 'warning'
      : ['expired', 'cancelled'].includes(state) ? 'neutral' : 'danger';
  return <StatusBadge className="ac-activity-status" tone={tone} label={statusName(state, t)} />;
}

const dates: Record<string, Intl.DateTimeFormat> = {
  zh: new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium' }),
  en: new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium' }),
};
const clock = new Intl.DateTimeFormat('en-GB', { timeStyle: 'medium' });

function Timestamp({ seconds, t }: { seconds: number; t: Translate }) {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return <>—</>;
  return (
    <time dateTime={date.toISOString()}>
      <span>{dates[t('zh', 'en')].format(date)}</span>{' '}<span>{clock.format(date)}</span>
    </time>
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
      <pre className="ac-activity-pre" dir="ltr" tabIndex={0}>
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
              <pre className="ac-activity-pre" dir="ltr" tabIndex={0}>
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
        <pre className="ac-activity-pre" dir="ltr" tabIndex={0}>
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

  const [query, search] = useState('');
  const [status, filterStatus] = useState('');
  const titleId = useId();
  const resultId = useId();
  const needle = query.trim().toLowerCase();
  // Only search the metadata already shown. Never index payloads or remote output.
  const matches = rows.filter((r) =>
    (!status || stateOf(r) === status) &&
    (!needle || [r.key_name, r.tool, host(r.host_id), r.request_id].some((s) => s?.toLowerCase().includes(needle))),
  );
  const statuses = new Set(rows.map(stateOf));
  if (status) statuses.add(status);

  return (
    <section className="ac-activity ac-activity-stack" aria-labelledby={titleId}>
      <header className="ac-activity-toolbar">
        <h2 id={titleId}>
          {t('近期操作请求', 'Recent requests')}
          <span className="ac-activity-count" aria-live="polite" aria-atomic="true">
            {matches.length}{matches.length !== rows.length && ' / ' + rows.length}
          </span>
        </h2>
        {(rows.length > 0 || query || status) && (
          <div className="ac-activity-filters">
            <SearchInput
              value={query}
              onChange={search}
              placeholder={t('搜索密钥、工具、主机或请求 ID', 'Search key, tool, host or request ID')}
            />
            <Select
              aria-label={t('筛选请求状态', 'Filter by request status')}
              value={status}
              onChange={(e) => filterStatus(e.target.value)}
            >
              <option value="">{t('全部状态', 'All statuses')}</option>
              {[...statuses].map((state) => (
                <option value={state} key={state}>{statusName(state, t)}</option>
              ))}
            </Select>
          </div>
        )}
      </header>
      {!rows.length ? (
        <EmptyState
          icon={<Inbox size={21} />}
          title={t('暂无操作请求', 'No requests yet')}
          description={t('客户端与 MCP 工具的待审批及近期操作会显示在这里。', 'Pending and recent client and MCP requests appear here.')}
        />
      ) : !matches.length && (
        <EmptyState
          title={t('没有符合条件的请求', 'No matching requests')}
          actions={
            <Button size="sm" onClick={() => { search(''); filterStatus(''); }}>
              {t('清除筛选', 'Clear filters')}
            </Button>
          }
        />
      )}
      {matches.map((r) => {
        const state = stateOf(r);
        const pending = state === 'pending' || state === 'pending_approval';
        const preview = pending && r.arguments ? safeJSON(r.arguments) : undefined;
        const masked =
          !!preview && (preview !== JSON.stringify(r.arguments, null, 2) || preview.includes('[REDACTED]'));
        const mode = r.mode === 'turbo' ? 'Turbo' : r.mode === 'direct'
          ? t('直控', 'Direct') : t('逐次审批', 'Approval');
        const canView = ['success', 'failed', 'unknown', 'timeout'].includes(state);
        const open = expanded === r.id && canView;
        const target = host(r.host_id);
        const requestLabel = `${titleId}-${r.id}`;

        return (
          <article className="ac-activity-card" key={r.id} data-pending={pending} aria-labelledby={requestLabel}>
            <header className="ac-activity-head">
              <h3 id={requestLabel}>
                <bdi>{r.key_name}</bdi>
                <code dir="ltr">{r.tool}</code>
              </h3>
              <Status state={state} t={t} />
              <div className="ac-activity-meta">
                {target && <span><Server size={13} aria-hidden="true" /><bdi>{target}</bdi></span>}
                <span><Clock3 size={13} aria-hidden="true" /><Timestamp seconds={r.created} t={t} /></span>
                <span>{mode}</span>
                {r.svc && <span>{t('后台独立运行', 'Unattended')}</span>}
                {r.queue_ms != null && <span>{t('排队', 'Queued')} {r.queue_ms} ms</span>}
                <span>{t('请求 ID', 'Request ID')} <code dir="ltr">{r.request_id}</code></span>
              </div>
              {state === 'queued' && (
                <Button
                  className="ac-activity-action"
                  aria-describedby={requestLabel}
                  size="sm"
                  variant="danger"
                  disabled={busy}
                  onClick={() => setPendingConfirm({ row: r, kind: 'cancel' })}
                >
                  {t('取消排队', 'Cancel request')}
                </Button>
              )}
              {canView && (
                <Button
                  className="ac-activity-action"
                  aria-describedby={requestLabel}
                  size="sm"
                  aria-expanded={open}
                  aria-controls={open ? resultId : undefined}
                  onClick={() => show(open ? '' : r.id)}
                >
                  {open ? t('隐藏结果', 'Hide result') : t('查看结果', 'View result')}
                  <ChevronDown size={14} aria-hidden="true" />
                </Button>
              )}
            </header>
            {['unknown', 'timeout'].includes(state) && (
              <ErrorBanner
                tone="warning"
                message={t(
                  '实际执行结果可能未知。请按原请求 ID 核实主机状态，避免重复执行。',
                  'Execution may be uncertain. Check the host using the original request ID before retrying.',
                )}
              />
            )}
            {pending && (
              <>
                {preview && (
                  <div className="ac-activity-arguments">
                    <h4>{t('请求参数', 'Request arguments')}</h4>
                    <pre className="ac-activity-pre" dir="ltr" tabIndex={0}>{preview}</pre>
                  </div>
                )}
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
                    <ShieldAlert size={15} aria-hidden="true" />
                    <span>
                      {t('批准前请核实主机和参数。审批截止', 'Check the host and arguments before approval. Expires')}{' '}
                      <Timestamp seconds={r.created + 600} t={t} />
                    </span>
                  </small>
                  <div className="ac-activity-actions">
                    <Button
                      size="sm"
                      variant="danger"
                      aria-describedby={requestLabel}
                      icon={<X size={14} aria-hidden="true" />}
                      disabled={busy}
                      onClick={() => setPendingConfirm({ row: r, kind: 'reject' })}
                    >
                      {t('拒绝', 'Reject')}
                    </Button>
                    <Button
                      size="sm"
                      variant="primary"
                      aria-describedby={requestLabel}
                      icon={<Check size={14} aria-hidden="true" />}
                      disabled={busy || !r.arguments || masked}
                      onClick={() => setPendingConfirm({ row: r, kind: 'approve' })}
                    >
                      {t('批准执行', 'Approve')}
                    </Button>
                  </div>
                </footer>
              </>
            )}
            {open && (
              <div id={resultId} className="ac-activity-output">
                <Result id={r.id} t={t} />
              </div>
            )}
          </article>
        );
      })}
      <ConfirmModal
        open={Boolean(pendingConfirm && rows.length)}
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
    </section>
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
  const [attempt, retry] = useState(0);
  const titleId = useId();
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
  }, [before, filter, revision, attempt]);
  const go = (pages: number[]) => {
    page(pages);
    fail('');
    set(undefined);
  };
  return (
    <section className="ac-activity ac-activity-card" aria-labelledby={titleId} aria-busy={loading}>
      <header className="ac-activity-toolbar">
        <h2 id={titleId}>
          {t('工具调用记录', 'Tool calls')}
          <span className="ac-activity-period">
            <History size={14} aria-hidden="true" />
            {t('近 30 天', 'Last 30 days')}
          </span>
        </h2>
        <label className="ac-activity-filter">
          <ListFilter size={15} aria-hidden="true" />
          <Select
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
        </label>
      </header>
      {error && (
        <ErrorBanner
          message={error}
          onRetry={() => {
            fail('');
            retry((n) => n + 1);
          }}
        />
      )}
      {!data && !error && <Skeleton rows={3} label={t('正在加载调用记录…', 'Loading call log…')} />}
      {data && !data.calls.length && (
        <EmptyState
          icon={<History size={21} />}
          title={t('暂无调用记录', 'No calls yet')}
          description={filter
            ? t('此密钥在近 30 天内没有调用记录。', 'No calls for this key in the last 30 days.')
            : t('客户端的 MCP 和 REST API 调用会显示在这里。', 'MCP and REST API calls appear here.')}
        />
      )}
      {!!data?.calls.length && (
        <table className="ac-activity-table" aria-labelledby={titleId}>
          <thead>
            <tr>
              <th scope="col">{t('调用时间', 'Time')}</th>
              <th scope="col">{t('密钥', 'Key')}</th>
              <th scope="col">{t('工具与主机', 'Tool and host')}</th>
              <th scope="col">{t('状态', 'Status')}</th>
              <th scope="col">{t('请求 ID', 'Request ID')}</th>
            </tr>
          </thead>
          <tbody>
            {data.calls.map((row) => (
              <tr className="ac-activity-call-row" key={row.id}>
                <td className="ac-activity-when"><Timestamp seconds={row.created} t={t} /></td>
                <td className="ac-activity-key">
                  <strong><bdi>{row.key_name}</bdi></strong>
                  <small>{row.protocol.toUpperCase()}</small>
                </td>
                <td className="ac-activity-tool">
                  <code dir="ltr">{row.tool}</code>
                  {row.host_id && <small><bdi>{host(row.host_id)}</bdi></small>}
                </td>
                <td className="ac-activity-outcome">
                  <Status state={row.status} t={t} />
                  <small>{row.duration_ms} ms</small>
                </td>
                <td className="ac-activity-request">
                  <span aria-hidden="true">{t('请求 ID', 'Request ID')}</span>
                  {row.request_id ? <code dir="ltr">{row.request_id}</code> : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {(history.length > 0 || data?.has_more) && (
        <footer className="ac-activity-foot ac-activity-pages">
          <Button
            size="sm"
            variant="secondary"
            icon={<ArrowLeft size={13} aria-hidden="true" />}
            disabled={loading || !history.length}
            onClick={() => go(history.slice(0, -1))}
          >
            {t('上一页', 'Previous')}
          </Button>
          <span aria-live="polite" aria-atomic="true">
            {t(`第 ${history.length + 1} 页`, `Page ${history.length + 1}`)}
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
            <ArrowRight size={13} aria-hidden="true" />
          </Button>
        </footer>
      )}
    </section>
  );
}
