import { useEffect, useRef, useState } from 'react';
import { Activity, ChevronDown, Pause, Play, Square } from 'lucide-react';
import { request } from '../lib/api';
import { ConfirmModal } from '../ui';
import { states } from './TaskAndRouting';
type Task = {
  id: string;
  status: string;
  revision: number;
  goal: string;
  reason?: string;
  rounds: number;
  calls: number;
  active: number;
  input: number;
  output: number;
  cost: number | null;
  usage: Array<{
    estimated: boolean;
    model: string;
    input: number;
    output: number;
    cost: number | null;
    ms: number;
    ok: boolean;
    meta?: {
      protocol?: string;
      mode?: string;
      receipt?: boolean;
      request_id?: string;
      cache_write_tokens?: number;
      cached_tokens?: number;
      reasoning_tokens?: number;
      tokens_per_second?: number;
      first_ms?: number;
      first_token_ms?: number;
      cost_source?: string;
      attempts?: Array<{ status: number; protocol: string }>;
      context?: {
        snapshot: number;
        window: number;
        estimate: number;
        schema: number;
        results: number;
        history: number;
        saved: number;
        system: number;
      };
    };
  }>;
  plan: string[];
  cancel_requested: boolean;
  limits: { rounds: number; calls: number; tokens: number; cost: number };
  verification?: { passed: boolean; check?: string };
  evidence: Array<{ id: string; tool: string; ok: boolean; time: number; result: unknown }>;
};
type Row = {
  id: number;
  event: string;
  time: number;
  info: { name?: string; ok?: boolean; model?: string; step?: number };
};
const finished = ['success', 'completed', 'failed', 'cancelled', 'partially_completed'];
const labels: Record<string, string> = {
  'approval.created': '生成审批',
  'approval.approved': '用户已批准',
  'approval.rejected': '用户已拒绝',
  'approval.expired': '审批已过期',
  'approval.cancelled': '撤销审批',
  'execution.queued': '执行已排队',
  'execution.started': '开始执行',
  'execution.failed': '执行失败',
  'execution.succeeded': '执行成功',
  'execution.unknown': '执行结果未知',
  'model.request': '模型请求',
  'tool.observed': '工具结果',
  'agent.resuming': '等待恢复',
  'agent.resumed': '已恢复',
  'agent.cancel_requested': '申请停止后续步骤',
};
export function eventLabel(name: string) {
  return labels[name] || states[name.replace(/^agent\./, '')] || name;
}
export function AgentPanel({
  session,
  refresh,
  onSync,
}: {
  session: string;
  refresh: string;
  onSync: () => void;
}) {
  const [task, setTask] = useState<Task>(),
    [rows, setRows] = useState<Row[]>([]),
    [open, expand] = useState(false),
    [error, note] = useState(''),
    [busy, wait] = useState(false),
    [tick, update] = useState(0);
  // Keep the confirmation bound to the task the operator actually reviewed.
  const [cancelTarget, setCancelTarget] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState(false);
  const sync = useRef(onSync);
  sync.current = onSync;
  useEffect(() => {
    let closed = false,
      version = '',
      timer = 0,
      source: EventSource | undefined,
      streamingTask = '',
      terminalStatus = false,
      last = 0,
      loading = false,
      dirty = false;
    const controller = new AbortController();
    setRows([]);
    setReconnecting(false);
    async function load() {
      if (closed) return;
      if (loading) {
        dirty = true;
        return;
      }
      loading = true;
      try {
        const [head] = await request<Task[]>('/ai/tasks?session=' + encodeURIComponent(session), {
          signal: controller.signal,
        });
        if (closed) return;
        if (!head) {
          source?.close();
          setTask(undefined);
          setRows([]);
          setCancelTarget(null);
          return;
        }
        const task = await request<Task>('/ai/tasks/' + encodeURIComponent(head.id), {
          signal: controller.signal,
        });
        if (closed) return;
        setTask(task);
        terminalStatus = finished.includes(task.status);
        if (terminalStatus && source?.readyState === EventSource.CONNECTING) source.close();
        const current = task.id + '-' + task.revision;
        if (current !== version) {
          version = current;
          sync.current();
        }
        if (streamingTask !== head.id) {
          source?.close();
          streamingTask = head.id;
          setCancelTarget((target) => target === head.id ? target : null);
          setRows([]);
          last = 0;
          const events = new EventSource('/api/v1/ai/tasks/' + encodeURIComponent(head.id) + '/events');
          source = events;
          events.onopen = () => {
            if (!closed && events === source) setReconnecting(false);
          };
          events.onerror = () => {
            if (closed || events !== source) return;
            if (terminalStatus) {
              events.close();
              return;
            }
            setReconnecting(true);
            // EventSource automatically replays from Last-Event-ID. Refresh the
            // durable snapshot as well, even when no more events are available.
            clearTimeout(timer);
            timer = window.setTimeout(load, 500);
          };
          events.onmessage = ({ data }) => {
            if (closed || source !== events) return;
            let row: Row;
            try {
              row = JSON.parse(data) as Row;
            } catch {
              return;
            }
            if (!row || !Number.isSafeInteger(row.id) || row.id <= last ||
              typeof row.event !== 'string' || !Number.isFinite(row.time)) return;
            last = row.id;
            setRows((prev) => [...prev.slice(-511), row]);
            if (
              [
                'agent.success',
                'agent.completed',
                'agent.failed',
                'agent.cancelled',
                'agent.partially_completed',
              ].includes(row.event)
            )
              events.close();
            clearTimeout(timer);
            timer = window.setTimeout(load, 160);
          };
        }
      } catch (e) {
        if (!closed) note(String(e));
      } finally {
        loading = false;
        if (dirty && !closed) {
          dirty = false;
          void load();
        }
      }
    }
    void load();
    return () => {
      closed = true;
      controller.abort();
      source?.close();
      clearTimeout(timer);
    };
  }, [session, refresh, tick]);
  if (!task) return null;
  const used = task.usage.reduce((n, u) => n + u.input + u.output, 0);
  const percent = (n: number, d: number) => (d > 0 ? ((100 * n) / d).toFixed(1) + '%' : '—');
  const ended = finished.includes(task.status);
  async function action(a: string, confirmed = false) {
    if (!task || busy) return;
    if (a === 'cancel' && !confirmed) {
      setCancelTarget(task.id);
      return;
    }
    if (a === 'cancel' && cancelTarget !== task.id) return;
    wait(true);
    note('');
    try {
      await request('/ai/tasks/' + task.id, { method: 'POST', body: JSON.stringify({ action: a }) });
      setCancelTarget(null);
      update((n) => n + 1);
      sync.current();
    } catch (e) {
      note(String(e));
    } finally {
      wait(false);
    }
  }
  return (
    <section className="agent-panel" aria-label="任务进度">
      <header>
        <button className="agent-toggle" onClick={() => expand(!open)} aria-expanded={open}>
          <Activity size={15} />
          <strong>{states[task.status] || task.status}</strong>
          <span>{task.goal}</span>
          <ChevronDown size={15} />
        </button>
        <small>
          {task.rounds} / {task.limits.rounds} 轮 · {task.calls} 次调用
        </small>
        {['planning', 'running', 'verifying', 'recovering'].includes(task.status) && (
          <button disabled={busy} onClick={() => action('pause')}>
            <Pause size={13} />
            暂停
          </button>
        )}
        {['paused', 'interrupted', 'budget_exceeded'].includes(task.status) && (
          <button disabled={busy} onClick={() => action('resume')}>
            <Play size={13} />
            继续
          </button>
        )}
        {!ended && (
          <button disabled={busy || task.cancel_requested} onClick={() => action('cancel')}>
            <Square size={13} />
            {task.cancel_requested ? '等待执行结果' : '结束'}
          </button>
        )}
      </header>
      {(used >= 0.8 * task.limits.tokens ||
        (task.limits.cost > 0 && (task.cost || 0) >= 0.8 * task.limits.cost)) && (
        <p role="alert">任务预算已使用 80% 以上，请核对剩余额度。</p>
      )}
      {reconnecting && !ended && <p role="status">任务事件流中断，正在重新连接…</p>}
      {(error || task.reason) && <p role="status">{error || task.reason}</p>}
      {task.verification && (
        <p>
          {task.verification.passed ? '已核对目标资源状态' : '尚未确认修复成功'}　
          {task.verification.check}
        </p>
      )}
      {open && (
        <div className="agent-body">
          <small>
            活动 {task.active} 秒　工具 {task.calls} / {task.limits.calls}　 供应商 Token{' '}
            {task.input + task.output ? '↑ ' + task.input + '　↓ ' + task.output : '未知'}
            {task.usage.some((u) => u.estimated) &&
              '　另估 ' +
                task.usage.reduce((total, u) => total + (u.estimated ? u.input + u.output : 0), 0)}
            　预算 {task.limits.tokens}　费用 {task.cost == null ? '未知' : '约 ' + task.cost.toFixed(6)}
          </small>
          {task.plan.length > 0 && (
            <ol>
              {task.plan.map((p, i) => (
                <li key={i}>
                  {i + 1}. {p}
                </li>
              ))}
            </ol>
          )}
          <div className="agent-path">
            {rows.map((r) => (
              <div key={r.id}>
                <time>{new Date(r.time * 1000).toLocaleTimeString()}</time>
                <b>{eventLabel(r.event)}</b>
                {typeof r.info?.name === 'string' ? r.info.name : typeof r.info?.model === 'string' ? r.info.model : ''}
                {r.info?.ok === false ? ' · 失败' : ''}
              </div>
            ))}
          </div>
          {task.usage.length > 0 && (
            <details>
              <summary>模型请求与用量 · {task.usage.length} 次</summary>
              {task.usage.map((u, i) => {
                const m = u.meta,
                  c = m?.context;
                return (
                  <div className="usage-call" key={i}>
                    <p>
                      {u.ok ? '✓' : '×'} {u.model} · {u.ms} ms · {u.estimated ? '估算' : '供应商报告'} ↑{' '}
                      {u.input} ↓ {u.output} · {u.cost == null ? '费用未知' : '约 ' + u.cost.toFixed(6)}
                    </p>
                    <small>
                      {m?.receipt ? 'Nexus 回执 · ' : ''}
                      {m?.mode} {m?.protocol}　{m?.request_id}　{m?.cost_source}
                    </small>
                    <p>
                      首 Token {m?.first_token_ms ?? m?.first_ms ?? '—'} ms　
                      {m?.tokens_per_second?.toFixed(1) ?? '—'} Token/s　输入占比{' '}
                      {percent(u.input, u.input + u.output)}　缓存读 / 写 {m?.cached_tokens ?? '—'} /{' '}
                      {m?.cache_write_tokens ?? '—'}　推理 {m?.reasoning_tokens ?? '—'}
                    </p>
                    {c && (
                      <>
                        <progress max={c.window} value={u.input} />
                        <p>
                          窗口 {percent(u.input, c.window)} · {u.input} / {c.window}　估算分布　系统{' '}
                          {c.system}　工具定义 {c.schema}　历史 {c.history}　工具结果{' '}
                          {percent(c.results, c.estimate)}　主机 {c.snapshot} Token (
                          {percent(c.snapshot, c.estimate)})　压缩节省 {c.saved}
                        </p>
                      </>
                    )}
                    {(m?.attempts?.length ?? 0) > 1 && (
                      <small>{m?.attempts?.map((a) => a.protocol + ' ' + a.status).join(' → ')}</small>
                    )}
                  </div>
                );
              })}
            </details>
          )}
          {task.evidence.map((e) => (
            <details key={e.id}>
              <summary>
                {e.ok ? '✓' : '×'} {e.tool} · {new Date(e.time * 1000).toLocaleTimeString()} ·{' '}
                {e.id.slice(0, 8)}
              </summary>
              <pre>{JSON.stringify(e.result, null, 2)}</pre>
            </details>
          ))}
        </div>
      )}
      <ConfirmModal
        open={cancelTarget === task.id && !ended}
        danger
        busy={busy}
        title="终止当前 AI 后台任务"
        impacts={[
          '将撤销尚未消费的待审批步骤并停止后续自动轮次',
          '已经下发执行的远端主机命令可能会继续完成，不会自动回滚',
        ]}
        confirmLabel="确认终止"
        onCancel={() => {
          if (!busy) setCancelTarget(null);
        }}
        onConfirm={() => void action('cancel', true)}
      />
    </section>
  );
}
export function Countdown({ expires }: { expires: number }) {
  const [now, set] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => set(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const sec = Math.max(0, expires - Math.floor(now / 1000));
  return (
    <small className="mr-auto">
      {sec ? Math.floor(sec / 60) + ' 分 ' + (sec % 60) + ' 秒后过期' : '审批已过期'}
    </small>
  );
}
