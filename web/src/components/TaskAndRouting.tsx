import { useEffect, useState } from 'react';
import { ListChecks, Route, ArrowUp, ArrowDown } from 'lucide-react';
import type { AiProviderDto } from '../types';
import { request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { ConfirmModal, EmptyState, ErrorBanner, Modal, Button } from '../ui';
export type Routing = {
  policy: { strategy: string; providers: string[]; inspection: boolean };
  stats: { id: string; ok: number; errors: number; ms: number; input: number; output: number }[];
};
export function RouteManager({ providers }: { providers: AiProviderDto[] }) {
  const [v, set] = useState<Routing>(),
    [msg, note] = useState(''),
    [busy, wait] = useState(false);
  useEffect(() => {
    request<Routing>('/ai/routes')
      .then(set)
      .catch((e) => note(String(e)));
  }, []);
  const list = v?.policy.providers ?? [];
  function change(next: Partial<Routing['policy']>) {
    note('');
    if (v) set({ ...v, policy: { ...v.policy, ...next } });
  }
  function move(i: number, delta: number) {
    const ids = list.slice();
    [ids[i], ids[i + delta]] = [ids[i + delta], ids[i]];
    change({ providers: ids });
  }
  async function save() {
    if (!v) return;
    note('');
    wait(true);
    try {
      await request('/ai/routes', { method: 'PUT', body: JSON.stringify(v.policy) });
      note('已保存，返回对话后在模型服务列表中选择「自动路由」。');
    } catch (e) {
      note(String(e));
    } finally {
      wait(false);
    }
  }
  return (
    <section className="nova route-panel">
      <h2>
        <Route size={20} />
        多模型路由
      </h2>
      <p>
        仅勾选允许接收完整上下文和附件的服务。主备模式按顺序尝试，轮询模式依次切换首选服务。输出内容或开始调用工具后停止切换。
      </p>
      {v && (
        <>
          <div className="nova-row">
            {[
              ['off', '关闭'],
              ['fallback', '主备切换'],
              ['balance', '轮询分配'],
            ].map(([k, l]) => (
              <button
                key={k}
                aria-pressed={(v.policy.strategy || 'off') === k}
                onClick={() => change({ strategy: k })}
              >
                {l}
              </button>
            ))}
          </div>
          <div className="nova-list">
            {[...list, ...providers.filter((p) => !list.includes(p.id)).map((p) => p.id)].map(
              (id, i) => {
                const p = providers.find((p) => p.id === id),
                  stat = v.stats.find((r) => r.id === id),
                  checked = list.includes(id);
                return (
                  <div key={id} className="nova-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!checked && list.length >= 8}
                        onChange={() =>
                          change({ providers: checked ? list.filter((t) => t !== id) : [...list, id] })
                        }
                      />
                      <span>
                        {checked && i + 1 + ' · '}
                        {p?.name ?? '服务已删除，请移除'}
                        <small>{p?.model}</small>
                      </span>
                    </label>
                    <div>
                      {stat ? (
                        <>
                          {stat.ok} 成功 · {stat.errors} 失败 · {stat.ms} ms
                          <small>
                            Tokens　↑ {stat.input}　↓ {stat.output}
                          </small>
                        </>
                      ) : (
                        '暂无请求'
                      )}
                    </div>
                    {checked && (
                      <>
                        <button aria-label="上移" disabled={i === 0} onClick={() => move(i, -1)}>
                          <ArrowUp size={14} />
                        </button>
                        <button
                          aria-label="下移"
                          disabled={i === list.length - 1}
                          onClick={() => move(i, 1)}
                        >
                          <ArrowDown size={14} />
                        </button>
                      </>
                    )}
                  </div>
                );
              },
            )}
            {!providers.length && <p>请先在模型服务中添加模型。</p>}
          </div>
          <p>统计仅累计上游返回的用量。未上报的 token 不计入总数。</p>
          <div className="nova-row">
            <label>
              <input
                type="checkbox"
                checked={v.policy.inspection}
                onChange={() => change({ inspection: !v.policy.inspection })}
              />
              解锁期间的 AI 巡检也使用此组
            </label>
            <button
              className="nova-primary"
              disabled={busy || !!(v.policy.strategy && v.policy.strategy !== 'off' && !list.length)}
              onClick={() => void save()}
            >
              保存路由
            </button>
          </div>
        </>
      )}
      {msg && <p role="status">{msg}</p>}
    </section>
  );
}
type Task = {
  id: string;
  session: string;
  title: string;
  model: string;
  status: string;
  attempts: number;
  time: number;
  tools: boolean;
  input: number;
  output: number;
};
export const states: Record<string, string> = {
  success: '已完成', pending:'等待调度',planning:'规划中',waiting_approval:'等待审批',executing:'执行中',recovering:'恢复中',verifying:'核验中',paused:'已暂停',execution_unknown:'需人工核实',completed:'已完成',partially_completed:'未确认解决',budget_exceeded:'预算已用尽',
  queued: '已入队',
  running: '进行中',
  interrupted: '中断待处理',
  failed: '失败',
  cancelled: '已结束',
};
export function TaskList({ onOpen }: { onOpen: (id: string) => Promise<void> }) {
  const [open, toggle] = useState(false),
    [tasks, set] = useState<Task[]>(),
    [err, fail] = useState(''),
    [busy, wait] = useState(false),
    [pendingDiscard, setPendingDiscard] = useState<Task | null>(null);
  const zh = useI18n().locale === 'zh';
  useEffect(() => {
    if (!open) return;
    let live = true;
    async function load() {
      try {
        const rows = await request<Task[]>('/ai/tasks');
        if (live) set(rows);
      } catch (e) {
        if (live) fail(String(e));
      }
    }
    void load();
    const interval = setInterval(load, 3000);
    return () => {
      live = false;
      clearInterval(interval);
    };
  }, [open]);
  async function action(t: Task, a?: string, confirmed = false) {
    if (a === 'discard' && !confirmed) {
      setPendingDiscard(t);
      return;
    }
    wait(true);
    fail('');
    try {
      if (a)
        await request('/ai/tasks/' + encodeURIComponent(t.id), {
          method: 'POST',
          body: JSON.stringify({ action: a }),
        });
      setPendingDiscard(null);
      await onOpen(t.session);
      toggle(false);
    } catch (e) {
      fail(String(e));
    } finally {
      wait(false);
    }
  }
  return (
    <>
      <Button
        size="sm"
        variant="secondary"
        icon={<ListChecks size={13} />}
        onClick={() => {
          toggle(true);
          fail('');
        }}
      >
        {zh ? '任务' : 'Tasks'}
      </Button>
      <Modal open={open} title={zh ? 'AI 后台任务' : 'AI Tasks'} size="lg" onClose={() => toggle(false)}>
        <div className="nova task-panel-body">
          <p>
            关闭页面后后台任务继续。审批仅授权本次变更。执行结果未知时，请先人工核实。
          </p>
          {err && <ErrorBanner message={err} onDismiss={() => fail('')} />}
          <div className="nova-list">
            {tasks?.map((t) => (
              <div className="nova-row" key={t.id}>
                <button className="task-title" onClick={() => void action(t)}>
                  <strong>{t.title || '新对话'}</strong>
                  <small>
                    {new Date(t.time * 1000).toLocaleString()} · {t.model} · 第 {t.attempts} 次
                  </small>
                </button>
                <div>
                  {states[t.status] || t.status}
                  <small>
                    ↑ {t.input}　↓ {t.output}
                  </small>
                </div>
                {['queued', 'paused', 'budget_exceeded', 'interrupted'].includes(t.status) && (
                  <>
                    {(t.status !== 'interrupted' || !t.tools) && (
                      <Button size="sm" variant="secondary" disabled={busy} onClick={() => void action(t, 'resume')}>
                        继续
                      </Button>
                    )}
                    <Button size="sm" variant="danger" disabled={busy} onClick={() => void action(t, 'discard')}>
                      结束
                    </Button>
                  </>
                )}
              </div>
            ))}
            {tasks?.length === 0 && (
              <EmptyState
                title={zh ? '暂无 AI 后台任务' : 'No AI tasks yet'}
                description={zh ? '发送第一条消息后可在此查看执行进度与恢复中断任务。' : 'Send a message to track background task progress here.'}
              />
            )}
          </div>
        </div>
      </Modal>
      <ConfirmModal
        open={Boolean(pendingDiscard)}
        danger
        busy={busy}
        title={zh ? `结束任务「${pendingDiscard?.title || '新对话'}」` : `End task "${pendingDiscard?.title || 'New chat'}"`}
        impacts={[
          zh ? '将保留当前会话中已生成的回复内容，并永久结束该后台任务' : 'Keeps existing replies in the session and permanently ends this task',
          zh ? '尚未执行的后续步骤将不再继续运行' : 'Pending steps will not execute',
        ]}
        confirmLabel={zh ? '确认结束' : 'End task'}
        onCancel={() => {
          if (!busy) setPendingDiscard(null);
        }}
        onConfirm={() => {
          if (pendingDiscard) void action(pendingDiscard, 'discard', true);
        }}
      />
    </>
  );
}
