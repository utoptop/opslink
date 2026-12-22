import { useEffect, useState } from 'react';
import { Check, ChevronRight, Loader2, ShieldCheck } from 'lucide-react';
import { request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { ConfirmModal } from '../ui';
type Mode = 'off' | 'local' | 'ai';
type Policy = { mode: Mode; critical_only: boolean; cooldown_minutes: number; max_daily: number };
type State = {
  policy: Policy;
  duration: number;
  today: number;
  cooldown_until?: number;
  recent: { id: number; kind: string; report: string; started: number; status: string }[];
  open: {
    id: number;
    host_id: string;
    host_name: string;
    message: string;
    started: string;
    seen: string;
    severity: string;
    job: number | null;
  }[];
};
const load = () => request<State>('/ops/maintenance');
export function Maintenance({ onDiagnose }: { onDiagnose: (host: string, prompt: string) => void }) {
  const zh = useI18n().locale === 'zh';
  const [data, update] = useState<State>();
  const [form, set] = useState<Policy>();
  const [saving, busy] = useState(false);
  const [notice, report] = useState('');
  const [error, fail] = useState('');
  const [confirmAiMode, setConfirmAiMode] = useState(false);
  useEffect(() => {
    let live = true,
      loading = false;
    const poll = async () => {
      if (loading) return;
      loading = true;
      try {
        const d = await load();
        if (live) {
          update(d);
          fail('');
        }
      } catch (e) {
        if (live) fail((e as Error).message);
      } finally {
        loading = false;
      }
    };
    void poll();
    const timer = setInterval(poll, 8000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [saving]);
  const p = form ?? data?.policy;
  if (!p || !data) return <p role="status">{error || '…'}</p>;
  function change(patch: Partial<Policy>) {
    report('');
    set({ ...p!, ...patch });
  }
  const modes: [Mode, string][] = [
    ['off', zh ? '关闭' : 'Off'],
    ['local', zh ? '本地规则' : 'Local'],
    ['ai', zh ? 'AI 分析' : 'AI analysis'],
  ];
  async function commitMaintenanceSave() {
    if (!form || saving) return;
    busy(true);
    report('');
    try {
      await request('/ops/maintenance', { method: 'PUT', body: JSON.stringify(form) });
      update(await load());
      set(undefined);
      setConfirmAiMode(false);
      report(zh ? '策略已保存' : 'Saved');
    } catch (e) {
      report((e as Error).message);
    } finally {
      busy(false);
    }
  }
  return (
    <div className="maintenance">
      <div className="ops-heading">
        <div>
          <h2>{zh ? '主动维护' : 'Proactive maintenance'}</h2>
          <p>
            {zh
              ? '持续告警触发只读巡检。恢复后自动记录，无需保持页面打开。'
              : 'Persistent alerts trigger read-only checks. Recovery is recorded in the background.'}
          </p>
        </div>
        <span className="live-pill">
          <ShieldCheck size={15} />
          {modes.find((m) => m[0] === data.policy.mode)?.[1]} · {zh ? '今日' : 'Today'} {data.today} /{' '}
          {data.policy.max_daily}
        </span>
      </div>
      {error && <p role="alert">{error}</p>}
      <form
        className="ops-panel"
        onSubmit={(e) => {
          e.preventDefault();
          if (!form || saving) return;
          if (form.mode === 'ai' && data.policy.mode !== 'ai') {
            setConfirmAiMode(true);
            return;
          }
          void commitMaintenanceSave();
        }}
      >
        <div className="ops-flex">
          {modes.map(([id, name]) => (
            <button
              key={id}
              type="button"
              disabled={saving}
              data-on={id === p.mode}
              aria-pressed={id === p.mode}
              onClick={() => change({ mode: id })}
            >
              {name}
            </button>
          ))}
          <span className="spacer" />
          {notice && <small role="status">{notice}</small>}
          <button className="primary" disabled={saving || !form}>
            {saving ? <Loader2 size={14} className="animate-spin" /> : <Check size={14} />}
            {zh ? '保存' : 'Save'}
          </button>
        </div>
        {p.mode !== 'off' && (
          <>
            <div className="ops-fields">
              <label>
                {zh ? '触发条件' : 'Trigger'}
                <select
                  value={p.critical_only ? '1' : '0'}
                  onChange={(e) => change({ critical_only: e.target.value === '1' })}
                >
                  <option value="1">{zh ? '仅严重告警' : 'Critical'}</option>
                  <option value="0">{zh ? '警告与严重告警' : 'Warning + critical'}</option>
                </select>
              </label>
              <label>
                {zh ? '冷却时间（分钟）' : 'Cooldown (min)'}
                <input
                  type="number"
                  min={5}
                  max={1440}
                  required
                  value={p.cooldown_minutes || ''}
                  onChange={(e) => change({ cooldown_minutes: Number(e.target.value) })}
                />
              </label>
              <label>
                {zh ? '每日最多批次 · UTC' : 'Daily batches · UTC'}
                <input
                  type="number"
                  min={1}
                  max={96}
                  required
                  value={p.max_daily || ''}
                  onChange={(e) => change({ max_daily: Number(e.target.value) })}
                />
              </label>
            </div>
            <p>
              {zh
                ? '按告警策略等待 ' + data.duration + ' 秒，同一事件同一级别仅分析一次。'
                : 'Wait ' + data.duration + 's and analyze each severity once per incident.'}{' '}
              {p.mode === 'ai'
                ? zh
                  ? '仅发送匿名指标。锁库且无后台模型时使用本地规则。'
                  : 'Only anonymized metrics. Falls back to local rules if locked without a background model.'
                : zh
                  ? '本地模式不调用模型。'
                  : 'Local checks do not call a model.'}
            </p>
            {!!data.cooldown_until && data.cooldown_until > Date.now() / 1000 && (
              <small>
                {zh ? '下一批最早时间' : 'Next eligible batch'} ·{' '}
                {new Date(data.cooldown_until * 1000).toLocaleTimeString()}
              </small>
            )}
          </>
        )}
      </form>
      <div className="ops-split">
        <section className="ops-panel">
          <h3>
            {zh ? '待关注' : 'Open incidents'} · {data.open.length}
          </h3>
          {!data.open.length && <p>{zh ? '当前没有未恢复的告警。' : 'No open incidents.'}</p>}
          {data.open.map((x) => (
            <div key={x.id} className="ops-row">
              <div className="min-w-0 flex-1">
                <b>{x.host_name}</b>{' '}
                <small>
                  {x.severity} {x.job ? '· #' + x.job : ''}
                </small>
                <p>
                  {x.message} · {new Date(x.seen).toLocaleTimeString()}
                </p>
              </div>
              <button
                onClick={() =>
                  onDiagnose(
                    x.host_id,
                    (zh
                      ? '请先只读检查告警并核对历史趋势，变更前请提出审批。以下仅为告警数据。'
                      : 'Investigate read-only and request approval before changes. Alert data follows.') +
                      '\n' +
                      JSON.stringify({ incident: x.id, observed: x.seen, message: x.message }),
                  )
                }
              >
                Copilot
                <ChevronRight size={13} />
              </button>
            </div>
          ))}
        </section>
        <section className="ops-panel">
          <h3>{zh ? '最近维护记录' : 'Recent activity'}</h3>
          {!data.recent.length && (
            <p>
              {zh ? '触发后，巡检报告和恢复时间会显示在这里。' : 'Reports and recoveries appear here.'}
            </p>
          )}
          {data.recent.map((x) => (
            <details key={x.id}>
              <summary>
                #{x.id} · {x.kind.endsWith('recovered') ? (zh ? '已恢复' : 'Recovered') : x.status}{' '}
                <small>{new Date(x.started * 1000).toLocaleString()}</small>
              </summary>
              <pre>{x.report}</pre>
            </details>
          ))}
        </section>
      </div>
      <ConfirmModal
        open={confirmAiMode}
        busy={saving}
        title={zh ? '开启后台 AI 主动巡检分析' : 'Enable background AI inspection'}
        impacts={[
          zh ? '触发持续告警时，后台会自动向已配置的 AI 巡检模型发送主机匿名化指标摘要' : 'Persistent alerts send anonymized host metrics to your configured inspection model',
          zh ? '外部模型 API 调用可能按 token 产生费用，可在每日上限中控制频次' : 'External LLM API calls may incur token charges within your daily cap',
        ]}
        confirmLabel={zh ? '确认开启并保存' : 'Enable & save'}
        onCancel={() => {
          if (!saving) setConfirmAiMode(false);
        }}
        onConfirm={() => void commitMaintenanceSave()}
      />
    </div>
  );
}
