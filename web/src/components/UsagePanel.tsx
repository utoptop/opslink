import { useEffect, useState } from 'react';
import { Activity, ChevronDown, RefreshCw } from 'lucide-react';
import { request } from '../lib/api';
import type { DiscoveredModel, PersistedToolTrace } from '../types';
import { useI18n } from '../lib/i18n';

type NumberOrUnknown = number | null | undefined;
type Total = {
  key: string;
  requests: number;
  input: NumberOrUnknown;
  output: NumberOrUnknown;
  estimated_tokens: number;
  cost: NumberOrUnknown;
  unpriced: number;
  cached: NumberOrUnknown;
  cache_input: NumberOrUnknown;
  reasoning: NumberOrUnknown;
};
type Dashboard = Record<string, Total[]>;
type Quota = {
  remaining: Record<string, NumberOrUnknown>;
  limits: Record<string, number>;
  reset_at: number;
  reserved_tokens: number;
  reserved_micros: number;
};
type Usage = {
  requests: number;
  reported: number;
  total_tokens: number | null;
  cost_micros: number | null;
  priced: number;
};
type Gateway = { quota?: Quota; month?: Usage; today?: Usage; cache?: { hit_rate: number | null } };
const number = (n: unknown) => (typeof n === 'number' ? n.toLocaleString() : '—');
const money = (n: unknown) => (typeof n === 'number' ? '$' + Number(n.toFixed(6)) : '—');
const usd = (n: NumberOrUnknown) => (typeof n === 'number' ? money(n / 1e6) : '—');
const ratio = (a: NumberOrUnknown, b: NumberOrUnknown) =>
  a != null && b ? ((100 * a) / b).toFixed(1) + '%' : '—';
const features = [
  ['function_calling', '工具调用', 'Tools'],
  ['parallel_tool_calls', '并行工具', 'Parallel'],
  ['streaming', '流式输出', 'Streaming'],
  ['vision', '图像理解', 'Vision'],
  ['file_input', '文件输入', 'Files'],
  ['prompt_caching', '提示缓存', 'Caching'],
  ['structured_output', '结构化输出', 'Structured'],
  ['reasoning_effort', '推理强度', 'Reasoning'],
  ['thinking_budget', '思考预算', 'Thinking'],
  ['native_web_search', '原生搜索', 'Web search'],
  ['image_generation', '图像生成', 'Images'],
  ['audio', '音频', 'Audio'],
];
export function ModelProfile({ model }: { model?: DiscoveredModel }) {
  const zh = useI18n().locale === 'zh';
  const n = model?.nexus;
  if (!n) return null;
  const p = n.pricing,
    routes = Object.keys(n.native_routes || {}),
    capabilities = n.capabilities;
  return (
    <div className="model-profile">
      <div className="usage-line">
        <strong>{n.display_name || model?.id}</strong>
        <span>
          {routes.length
            ? (zh ? '原生' : 'Native') + ' · ' + n.native_protocol
            : zh
              ? '兼容接口'
              : 'Compatible'}
        </span>
      </div>
      <small>
        {zh ? '上下文' : 'Context'} {number(model?.input_token_limit)} · {zh ? '最大输出' : 'Max output'}{' '}
        {number(model?.output_token_limit)} ·{' '}
        {routes.length ? routes.join(' / ') : n.unified_routes?.join(' / ') || '—'}
      </small>
      <div className="model-features">
        {features.map(([key, label, en]) => {
          const value = capabilities?.[key];
          return (
            <span
              key={key}
              className={value === true ? 'supported' : value === false ? 'unsupported' : ''}
            >
              {value === true ? '✓' : value === false ? '×' : '?'} {zh ? label : en}
            </span>
          );
        })}
      </div>
      <small>
        {zh
          ? '每百万 Token · 输入 / 输出 / 缓存读 / 写'
          : 'Per 1M tokens · Input / output / cache read / write'}
        　{[p?.input, p?.output, p?.cache_read, p?.cache_write].map(money).join(' / ')}
      </small>
      <small>
        {zh
          ? '问号与破折号表示网关未报告。能力来自模型注册表。'
          : '? and — indicate unspecified registry data.'}
      </small>
    </div>
  );
}
export function useUsage(
  session: string,
  provider: string,
  visible: boolean,
  streaming: boolean,
  refresh: string,
) {
  const [data, set] = useState<{ session: string; provider: string; local?: Dashboard; nx?: Gateway }>();
  const [tick, reload] = useState(0);
  useEffect(() => {
    if (!visible || streaming) return;
    const c = new AbortController(),
      get = <T,>(path: string) => request<T>(path, { signal: c.signal }).catch(() => undefined);
    let busy = false;
    const update = async () => {
      if (document.hidden || busy) return;
      busy = true;
      const nx = <T,>(view: string) =>
        provider
          ? get<T>(
              '/ai/providers/' +
                encodeURIComponent(provider) +
                '/nexus?view=' +
                encodeURIComponent(view),
            )
          : undefined;
      const [local, quota, today, month, cache] = await Promise.all([
        get<Dashboard>('/ai/usage?session=' + encodeURIComponent(session)),
        nx<Quota>('quota'),
        nx<Usage>('usage/today'),
        nx<Usage>('usage/month'),
        nx<Gateway['cache']>('cache/stats'),
      ]);
      if (!c.signal.aborted) set({ session, provider, local, nx: { quota, today, month, cache } });
      busy = false;
    };
    const first = setTimeout(update, 220);
    const timer = setInterval(update, 60000);
    document.addEventListener('visibilitychange', update);
    return () => {
      c.abort();
      clearTimeout(first);
      clearInterval(timer);
      document.removeEventListener('visibilitychange', update);
    };
  }, [session, provider, visible, streaming, refresh, tick]);
  const same = data?.session === session && data.provider === provider;
  return {
    local: same ? data.local : undefined,
    nx: same && provider ? data.nx : undefined,
    refresh: () => reload((n) => n + 1),
    provider,
  };
}
export function MessageUsage({ row }: { row?: Total }) {
  if (!row) return null;
  return (
    <div className="message-cost">
      ↑ {number(row.input)}　↓ {number(row.output)}{' '}
      {row.estimated_tokens > 0 ? ' + ≈' + number(row.estimated_tokens) : ''} Token　·　{row.requests}{' '}
      API　·　{row.cost == null ? '—' : '≈' + money(row.cost)}
      {row.unpriced > 0 ? ' *' : ''}
    </div>
  );
}
export function UsagePanel({
  stats,
  model,
}: {
  stats: ReturnType<typeof useUsage>;
  model?: DiscoveredModel;
}) {
  const [open, show] = useState(false);
  const zh = useI18n().locale === 'zh',
    { local, nx, provider } = stats,
    q = nx?.quota;
  const left = (k: string) =>
    q?.remaining?.[k] === null
      ? zh
        ? '不限'
        : 'Unlimited'
      : k === 'cost_micros'
        ? usd(q?.remaining?.[k])
        : number(q?.remaining?.[k]);
  const current = local?.session?.[0];
  const totals = [
    ...(local?.today || []),
    ...(local?.week || []),
    ...(local?.month || []),
    ...(local?.models || []),
  ];
  const labels: Record<string, string> = {
    today: zh ? '今日' : 'Today',
    week: zh ? '近 7 天' : '7 days',
    month: zh ? '本月' : 'Month',
  };
  const protocol = model?.nexus?.native_protocol;
  return (
    <div className="usage-panel">
      <div className="usage-line">
        <button type="button" aria-expanded={open} onClick={() => show(!open)}>
          <Activity size={14} />
          {zh ? '用量与能力' : 'Usage & capabilities'}
          <ChevronDown size={13} />
        </button>
        {provider && (
          <span>
            Nexus AI {protocol && ' · ' + protocol}　{zh ? '剩余' : 'Left'} {left('tokens')} Token ·{' '}
            {left('cost_micros')}
          </span>
        )}
        {current && (
          <span>
            {zh ? '本会话' : 'Session'}　
            {current.input == null ? '' : number(current.input + (current.output || 0))}
            {current.estimated_tokens > 0
              ? (current.input == null ? '≈' : ' + ≈') + number(current.estimated_tokens)
              : current.input == null
                ? '—'
                : ''}{' '}
            Token · {current.cost == null ? '—' : '≈' + money(current.cost)}
            {current.unpriced ? ' *' : ''}
          </span>
        )}
        {open && (
          <button type="button" onClick={stats.refresh} aria-label={zh ? '刷新用量' : 'Refresh usage'}>
            <RefreshCw size={13} />
          </button>
        )}
      </div>
      {open && (
        <div className="usage-content">
          {provider && (
            <>
              <ModelProfile model={model} />
              <strong>
                {zh ? 'Nexus AI · 应用令牌剩余额度' : 'Nexus AI · remaining application quota'}
              </strong>
              {q?.remaining ? (
                <div className="quota-cells">
                  {[
                    ['tokens', 'Token', 'Token', 'token_budget'],
                    ['cost_micros', '费用', 'Cost', 'cost_budget_micros'],
                    ['daily', '今日请求', 'Daily', 'daily'],
                    ['quota', '总请求', 'Requests', 'quota'],
                    ['rpm', '每分钟', 'RPM', 'rpm'],
                    ['concurrency', '并发', 'Concurrent', 'concurrency'],
                  ].map(([k, title, en, limit]) => {
                    const max = q.limits?.[limit],
                      n = q.remaining[k];
                    return (
                      <div key={k}>
                        <small>{zh ? title : en}</small>
                        <b>{left(k)}</b>
                        {max > 0 && n != null && (
                          <progress className={n / max < 0.15 ? 'warn' : ''} max={max} value={n} />
                        )}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p>
                  {zh
                    ? '额度不可用，请检查令牌用量权限与连接。'
                    : 'Quota unavailable. Check usage permissions and connectivity.'}
                </p>
              )}
              {q?.reset_at && (
                <small>
                  {zh ? '日额度重置' : 'Daily reset'} {new Date(q.reset_at * 1000).toLocaleString()}　
                  {zh ? '已预留' : 'Reserved'} {number(q.reserved_tokens)} Token ·{' '}
                  {usd(q.reserved_micros)}
                </small>
              )}
              <div className="usage-line">
                {[nx?.today, nx?.month].map((v, i) => (
                  <span key={i}>
                    {i ? labels.month : labels.today} · {number(v?.total_tokens)} Token ·{' '}
                    {v?.cost_micros == null ? '—' : '≈' + usd(v.cost_micros)}
                    {v && v.priced < v.requests ? ' *' : ''}
                  </span>
                ))}
                <span>
                  {zh ? '月缓存命中' : 'Cache hit'} {ratio(nx?.cache?.hit_rate, 1)}
                </span>
              </div>
            </>
          )}
          <strong>{zh ? '我的 OpsLink 模型用量 · UTC' : 'My OpsLink usage · UTC'}</strong>
          {!totals.length ? (
            <p>{zh ? '暂无可用的请求记录' : 'No recorded requests'}</p>
          ) : (
            <div className="usage-table">
              <table>
                <thead>
                  <tr>
                    {(zh
                      ? [
                          '周期 / 本月模型',
                          '请求',
                          '输入',
                          '输出',
                          '估算 Token',
                          '推理',
                          '缓存命中',
                          '估算费用',
                        ]
                      : [
                          'Period / model',
                          'API',
                          'In',
                          'Out',
                          'Est. tokens',
                          'Reasoning',
                          'Cache hit',
                          'Est. cost',
                        ]
                    ).map((x) => (
                      <th key={x}>{x}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {totals.map((r, i) => (
                    <tr key={i}>
                      <td>{i < totals.length - (local?.models?.length || 0) ? labels[r.key] : r.key}</td>
                      <td>{r.requests}</td>
                      <td>{number(r.input)}</td>
                      <td>{number(r.output)}</td>
                      <td>{number(r.estimated_tokens)}</td>
                      <td>{number(r.reasoning)}</td>
                      <td>{ratio(r.cached, r.cache_input)}</td>
                      <td>
                        {money(r.cost)}
                        {r.unpriced ? ' *' : ''}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <small>
            {zh
              ? '* 部分请求未计价。缓存与推理为子项，费用按已知价格估算，最终以供应商账单为准。'
              : '* Some requests are unpriced. Cache and reasoning are subsets. Costs are estimates.'}
          </small>
        </div>
      )}
    </div>
  );
}

type Evidence = {
  id: string;
  tool: string;
  ok: boolean;
  host?: string;
  time: number;
  hash: string;
  result: {
    source_type?: string;
    observed_at?: string;
    age_seconds?: number;
    retrieved_at?: string;
    code?: string;
    admin_hint?: string;
    settings_path?: string;
  };
};
export function SourceCards({
  task,
  traces,
  onOpenAiAdmin,
}: {
  task: string;
  traces: PersistedToolTrace[];
  onOpenAiAdmin?: (tab?: string) => void;
}) {
  const [selected, select] = useState('');
  const [data, set] = useState<Evidence[]>();
  const [error, note] = useState(false);
  const zh = useI18n().locale === 'zh';
  const evidence = traces.filter(
    (t) => t.evidence_id && t.status !== 'pending' && t.status !== 'running',
  );
  const active = data?.find((v) => v.id === selected);
  useEffect(() => {
    if (!selected || data) return;
    const c = new AbortController();
    request<{ evidence: Evidence[] }>('/ai/tasks/' + encodeURIComponent(task), { signal: c.signal })
      .then((x) => set(x.evidence))
      .catch(() => {
        if (!c.signal.aborted) note(true);
      });
    return () => c.abort();
  }, [task, selected, data]);
  if (!evidence.length) return null;
  return (
    <div className="source-cards">
      {evidence.map((t) => (
        <button
          id={'ev-' + t.evidence_id}
          type="button"
          key={t.evidence_id}
          aria-pressed={selected === t.evidence_id}
          onClick={() => select(selected === t.evidence_id ? '' : t.evidence_id!)}
        >
          {t.status === 'ok' ? '✓' : '×'} {t.name} · {t.evidence_id!.slice(0, 8)}
        </button>
      ))}
      {selected &&
        (active ? (
          <div className="proof-card">
            <b>
              {active.tool} · {active.ok ? (zh ? '记录成功' : 'Recorded') : zh ? '失败' : 'Failed'} ·{' '}
              {active.result.source_type}
            </b>
            <p>
              {active.host}　
              {active.result.observed_at ||
                active.result.retrieved_at ||
                new Date(active.time * 1000).toLocaleString()}{' '}
              {active.result.age_seconds != null ? ' · ' + active.result.age_seconds + ' s' : ''}
            </p>
            <small>BLAKE3　{active.hash}</small>
            {!active.ok && active.result.admin_hint && (
              <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200">
                <span>{active.result.admin_hint}</span>
                {onOpenAiAdmin && (
                  <button
                    type="button"
                    onClick={() => {
                      const sp = active.result.settings_path ?? '';
                      const targetTab = sp.includes('routing')
                        ? 'routing'
                        : sp.includes('models')
                          ? 'models'
                          : sp.includes('providers')
                            ? 'providers'
                            : 'routing';
                      onOpenAiAdmin(targetTab);
                    }}
                    className="shrink-0 rounded-md border border-amber-400/40 bg-amber-500/20 px-2 py-0.5 text-[10.5px] font-semibold text-amber-100 hover:bg-amber-500/35"
                  >
                    {zh ? '前往模型路由配置' : 'Configure Routing'}
                  </button>
                )}
              </div>
            )}
            <pre>{JSON.stringify(active.result, null, 2)}</pre>
          </div>
        ) : (
          <small>{error || data ? (zh ? '证据不可用' : 'Evidence unavailable') : '…'}</small>
        ))}
    </div>
  );
}
