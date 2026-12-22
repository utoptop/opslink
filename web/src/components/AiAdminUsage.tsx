import { useState } from 'react';
import { ChevronRight, Plus } from 'lucide-react';
import { api, request } from '../lib/api';
import { Back, Data, Editor, Modal, useZh, count, money, value, type Toast } from './AiAdminUi';
import type { BudgetPolicyDto } from '../types';

export type UsageTab = 'usage' | 'logs' | 'budgets';
type Totals = {
  requests: number;
  input: number;
  output: number;
  estimated_tokens: number;
  cost: number | null;
  unpriced: number;
};
const totals = () => request<Record<string, Totals[]>>('/ai/usage');
const logs = () => api.listAiRequestLogs(100);
const fields = [
  'max_total_tokens',
  'max_cost',
  'max_input_tokens',
  'max_output_tokens',
  'max_rounds',
  'max_tool_calls',
  'max_active_secs',
] as const;
const names = ['总 Token', '费用', '输入 Token', '输出 Token', '最大轮数', '工具次数', '活动秒数'];
export function Usage({
  page,
  select,
  onToast,
}: {
  page: UsageTab;
  select: (key: UsageTab) => void;
  onToast: Toast;
}) {
  const zh = useZh();
  const [edit, set] = useState<BudgetPolicyDto | 'new'>();
  const back = () => select('usage');
  if (page === 'logs')
    return (
      <>
        <Back title={zh ? '最近 100 次请求' : 'Last 100 requests'} onBack={back} />
        <Data load={logs}>
          {({ logs }) => (
            <section className="aia-list">
              {!logs.length && <p>{zh ? '暂无请求' : 'No requests'}</p>}
              {logs.map((l) => (
                <details key={l.id}>
                  <summary>
                    {l.model_id} · {l.status} · {new Date(l.created_at).toLocaleString()}
                  </summary>
                  <p>
                    {l.provider_type} · {l.operation} · {count(l.duration_ms)} ms · ↑{' '}
                    {count(l.input_tokens)}　↓ {count(l.output_tokens)} · {money(l.cost, l.currency)}
                  </p>
                  <p>
                    {l.error_code} {l.trace_id}
                  </p>
                </details>
              ))}
            </section>
          )}
        </Data>
      </>
    );
  if (page === 'budgets')
    return (
      <>
        <Back title={zh ? '预算限制' : 'Budgets'} onBack={back} />
        <Data load={api.listBudgetPolicies}>
          {({ policies }, reload) => (
            <>
              <button className="aia-primary" onClick={() => set('new')}>
                <Plus />
                {zh ? '添加预算' : 'Add budget'}
              </button>
              <section className="aia-list">
                {policies.map((p) => (
                  <button key={p.id} className="aia-nav" onClick={() => set(p)}>
                    <strong>
                      {p.scope} · {p.scope_id}
                    </strong>
                    <small>
                      {p.enabled
                        ? count(p.max_total_tokens) + ' tokens · ' + money(p.max_cost, p.currency)
                        : zh
                          ? '停用'
                          : 'Disabled'}
                    </small>
                    <ChevronRight />
                  </button>
                ))}
              </section>
              {edit && (
                <Modal title={zh ? '预算限制' : 'Budget'} close={() => set(undefined)}>
                  <Editor
                    save={async (data) => {
                      const v = edit === 'new' ? undefined : edit;
                      const scope = v?.scope || value(data, 'scope');
                      const opts = Object.fromEntries(
                        fields.map((k) => [k, value(data, k) ? Number(data.get(k)) : null]),
                      );
                      const id = v?.scope_id || value(data, 'target') || '*';
                      if (!v && policies.some((p) => p.scope === scope && p.scope_id === id))
                        throw Error(zh ? '该范围已有预算，请直接编辑' : 'Edit the existing budget');
                      await api.upsertBudgetPolicy({
                        scope,
                        scope_id: id,
                        ...opts,
                        enabled: data.has('enabled'),
                        currency: v?.currency || 'USD',
                        warn_thresholds: v?.warn_thresholds,
                      });
                      set(undefined);
                      reload();
                      onToast(zh ? '预算已保存' : 'Budget saved');
                    }}
                  >
                    {edit === 'new' ? (
                      <div className="aia-grid">
                        <label>
                          {zh ? '范围' : 'Scope'}
                          <select name="scope">
                            {['daily', 'monthly', 'task', 'session', 'user', 'model', 'provider'].map(
                              (k) => (
                                <option key={k}>{k}</option>
                              ),
                            )}
                          </select>
                        </label>
                        <label>
                          {zh ? '对象 ID · 默认全部' : 'ID or *'}
                          <input name="target" defaultValue="*" />
                        </label>
                      </div>
                    ) : (
                      <strong>
                        {edit.scope} · {edit.scope_id}
                      </strong>
                    )}
                    <p>
                      {zh
                        ? '留空取消对应限制。轮次、工具与活动时长仅用于任务预算。'
                        : 'Blank removes a limit. Rounds, tools and time are task limits.'}
                    </p>
                    <div className="aia-grid">
                      {fields.map((k, i) => (
                        <label key={k}>
                          {zh ? names[i] : k.replaceAll('_', ' ')}{' '}
                          {i === 1 ? (edit === 'new' ? 'USD' : edit.currency) : ''}
                          <input
                            type="number"
                            name={k}
                            min={i === 1 ? 0 : 1}
                            step={i === 1 ? 'any' : 1}
                            defaultValue={edit === 'new' ? '' : (edit[k] ?? '')}
                          />
                        </label>
                      ))}
                    </div>
                    <label>
                      <input
                        type="checkbox"
                        name="enabled"
                        defaultChecked={edit === 'new' || edit.enabled}
                      />
                      {zh ? '启用' : 'Enabled'}
                    </label>
                  </Editor>
                </Modal>
              )}
            </>
          )}
        </Data>
      </>
    );
  return (
    <>
      <div className="aia-heading">
        <h2>{zh ? '我的对话用量' : 'My chat usage'} · UTC</h2>
        <div className="aia-actions">
          <button onClick={() => select('budgets')}>{zh ? '预算' : 'Budgets'}</button>
          <button onClick={() => select('logs')}>{zh ? '请求记录' : 'Requests'}</button>
        </div>
      </div>
      <Data load={totals}>
        {(d) => (
          <div className="aia-totals">
            {['today', 'week', 'month'].map((k, i) => {
              const v = d[k]?.[0];
              return (
                <section key={k}>
                  <small>
                    {zh ? ['今天', '近 7 天', '本月'][i] : k} · {count(v?.requests ?? 0)}{' '}
                    {zh ? '次请求' : 'requests'}
                  </small>
                  <strong>{count((v?.input || 0) + (v?.output || 0))} Token</strong>
                  <p>
                    ↑ {count(v?.input)}　↓ {count(v?.output)}　{money(v?.cost)}
                  </p>
                  {!!v?.estimated_tokens && (
                    <small>
                      + {count(v.estimated_tokens)} {zh ? '估算 Token' : 'estimated tokens'}
                    </small>
                  )}
                  {!!v?.unpriced && (
                    <small>
                      {' '}
                      · {count(v.unpriced)} {zh ? '次未计价' : 'unpriced'}
                    </small>
                  )}
                </section>
              );
            })}
          </div>
        )}
      </Data>
    </>
  );
}
