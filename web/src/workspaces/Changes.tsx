import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Download, Plus, Settings2 } from 'lucide-react';
import {
  Form,
  Status,
  Empty,
  Notice,
  value,
  list,
  date,
  post,
  useRead,
  useGet,
  useWorkspace,
  useText,
} from './shared';
import type { Inventory } from './Assets';

type Config = Record<string, string | boolean | number>;
type Diff = {
  id: string;
  name: string;
  environment: string;
  version: number;
  kind: string;
  cloud?: {
    provider: string;
    account_name: string;
    region: string;
    operation: string;
    source: string;
    before: Config | null;
    after: Config | null;
  };
  before?: Config;
  after?: Config;
};
type Impact = { target: string; shared: boolean; dependents: { name: string; id: string }[] };
type Plan = {
  id: string;
  request_id: string;
  actor: string;
  action: string;
  status: string;
  plan: { targets: string[]; config: Config; diff: Diff[]; impact: Impact[] };
  version: string;
  required: number;
  approvals: number;
  created: number;
  expires: number;
  result?: {
    steps?: { id: string; status: string; elapsed_ms: number; result: unknown }[];
    verified?: boolean;
    paused?: boolean;
    code?: string;
  };
};
type Item = { id: string; actor: string; action: string; resource: string; result: string; at: number };
function Detail({ plan }: { plan: Plan }) {
  const t = useText();
  const ssh = plan.action === 'diagnose';
  const labels: Record<string, string> = {
    replicas: t('副本', 'Replicas'),
    image: t('镜像', 'Image'),
    enabled: t('启用', 'Enabled'),
    cpu: 'CPU %',
    ram: 'RAM %',
    disk: t('磁盘 %', 'Disk %'),
  };
  return (
    <div className="ws-stack">
      <p>
        {plan.action === 'cloud' ? t(
          '将向云服务商提交真实变更，可能影响 DNS 解析、主机可用性或费用。最后一票需由已解锁的平台及工作空间管理员确认。',
          'This changes a live cloud resource. Check DNS, availability and billing impact. An unlocked platform and workspace administrator must cast the final vote.',
        ) : ssh
          ? t(
              '执行只读 SSH 诊断，输出内容不可信。',
              'Runs a read-only SSH diagnostic. Treat output as untrusted.',
            )
          : t('仅更新期望配置，不会修改远程资源。', 'Desired state only. Remote resources stay unchanged.')}
      </p>
      {plan.plan.diff.map((row) => {
        const impact = plan.plan.impact.find((x) => x.target === row.id);
        const step = plan.result?.steps?.find((x) => x.id === row.id);
        const changed = Object.keys({ ...row.before, ...row.after }).filter(
          (k) => row.before?.[k] !== row.after?.[k],
        );
        return (
          <div className="ws-diff" key={row.id}>
            <div className="ws-head">
              <h3>
                {row.name}
                <code>{row.kind}</code>
              </h3>
              <small>
                {row.environment} · v{row.version}
              </small>
            </div>
            <p>
              {t('受影响的依赖方', 'Dependents')} ·{' '}
              {impact?.dependents.map((x) => x.name).join(', ') || t('无', 'None')}
            </p>
            {row.cloud ? (
              <div className="ws-stack">
                <strong>{row.cloud.provider} · {row.cloud.account_name} · {row.cloud.operation}</strong>
                <small>{row.cloud.region} {row.cloud.source}</small>
                <div className="ws-two">
                  <div>
                    {t('当前', 'Before')}
                    <pre>{JSON.stringify(row.cloud.before, null, 2) ?? '—'}</pre>
                  </div>
                  <div>
                    {t('变更后', 'After')}
                    <pre>{JSON.stringify(row.cloud.after, null, 2) ?? '—'}</pre>
                  </div>
                </div>
              </div>
            ) : ssh ? (
              <div className="ws-row">
                {String(plan.plan.config.check)}
                {step && (
                  <>
                    <Status value={step.status} />
                    {step.elapsed_ms} ms
                  </>
                )}
              </div>
            ) : changed.length ? (
              changed.map((k) => (
                <div className="ws-delta" key={k}>
                  <span>{labels[k] || k}</span>
                  <code>{String(row.before?.[k] ?? '—')}</code>
                  <span>→</span>
                  <code>{String(row.after?.[k] ?? '—')}</code>
                </div>
              ))
            ) : (
              <small>{t('配置无变化', 'No configuration changes')}</small>
            )}
            {step && (
              <details>
                <summary>{t('诊断输出', 'Diagnostic output')}</summary>
                <pre>{JSON.stringify(step.result, null, 2)}</pre>
              </details>
            )}
          </div>
        );
      })}
      {plan.result?.verified && <Status value="verified" />}
      {plan.result?.paused && (
        <p role="alert">
          {t('执行已暂停，请核对实际结果。', 'Paused. Check actual results.')} {plan.result.code}
        </p>
      )}
      <small>
        {plan.request_id} · {plan.version}
      </small>
    </div>
  );
}
function Expand({ plan }: { plan: Plan }) {
  const t = useText();
  const [open, show] = useState(false);
  return (
    <details onToggle={(e) => show(e.currentTarget.open)}>
      <summary>{t('影响范围、配置对比与结果', 'Impact, diff and result')}</summary>
      {open && <Detail plan={plan} />}
    </details>
  );
}
function CreatePlan({ close, workflow = false }: { close: () => void; workflow?: boolean }) {
  const { url, space } = useWorkspace();
  const t = useText();
  const [action, select] = useState(workflow ? 'diagnose' : 'desired');
  const [history, pages] = useState([0]);
  const resources = useRead<Inventory>('/resources?limit=100&cursor=' + history[history.length - 1]);
  const targets = resources?.data?.items.filter(
    (x) => !x.deleted && (action !== 'diagnose' || x.kind === 'host'),
  );
  const key = useRef({ id: '', payload: '' });
  function submit(f: FormData) {
    if (workflow)
      return post(url + '/workflows', {
        action: 'create',
        name: value(f, 'name'),
        targets: list(f, 'targets'),
        check: value(f, 'check'),
        condition: value(f, 'condition'),
        interval_secs: Number(f.get('interval_secs')),
      });
    const config: Record<string, unknown> = {};
    if (action === 'desired') {
      for (const field of ['replicas', 'cpu', 'ram', 'disk'])
        if (value(f, field)) config[field] = Number(value(f, field));
      if (value(f, 'image')) config.image = value(f, 'image');
      if (value(f, 'enabled')) config.enabled = value(f, 'enabled') === 'yes';
    } else if (action === 'diagnose') config.check = value(f, 'check');
    const params = { action, targets: list(f, 'targets'), config, priority: Number(f.get('priority')) };
    const payload = JSON.stringify(params);
    if (payload !== key.current.payload)
      key.current = {
        payload,
        id:
          'web-' +
          Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => x.toString(16).padStart(2, '0')).join(
            '',
          ),
      };
    return post(url + '/plans', { ...params, request_id: key.current.id });
  }
  return (
    <Form
      title={
        workflow ? t('新建诊断工作流', 'New diagnostic workflow') : t('提交变更计划', 'Submit change plan')
      }
      close={close}
      submit={submit}
      button={workflow ? t('启用工作流', 'Enable workflow') : t('提交计划', 'Submit plan')}
    >
      {workflow ? (
        <>
          <label>
            {t('工作流名称', 'Workflow name')}
            <input name="name" required maxLength={64} />
          </label>
          <div className="ws-two">
            <label>
              {t('触发条件', 'Trigger')}
              <select name="condition">
                <option value="timer">{t('定时', 'Schedule')}</option>
                <option value="incident">{t('新告警', 'New incident')}</option>
              </select>
            </label>
            <label>
              {t('检查间隔（秒）', 'Interval, seconds')}
              <input type="number" name="interval_secs" min={300} max={604800} required defaultValue={3600} />
            </label>
          </div>
          <p>
            {t(
              '请先在资源清单关联主机诊断授权。条件满足时只提交待审计划。上一次未成功时工作流会暂停。',
              'Bind a diagnostic grant in Inventory first. Each trigger submits a plan for review. An unsuccessful run pauses the workflow.',
            )}
          </p>
        </>
      ) : (
        <label>
          {t('操作', 'Operation')}
          <select value={action} onChange={(e) => select(e.target.value)}>
            <option value="desired">{t('更新期望配置', 'Set desired state')}</option>
            <option value="rollback">{t('回滚上一次配置', 'Restore previous configuration')}</option>
            <option value="diagnose">{t('SSH 只读诊断', 'Read-only SSH diagnostics')}</option>
          </select>
        </label>
      )}
      <p>
        {action === 'diagnose'
          ? t('审批后将通过已授权主机实际执行诊断。', 'After approval, run diagnostics on authorized hosts.')
          : t(
              '仅更改工作空间中的期望配置记录。不会直接部署到远程主机。',
              'Changes the desired state record only. No remote deployment.',
            )}
      </p>
      <Notice snapshot={resources} />
      <fieldset data-select key={history.length + action}>
        <legend>
          {t('本页目标 · 批量上限', 'Targets on this page · batch limit')} {space.policy.max_batch}
        </legend>
        {!targets?.length && <p>{t('本页无可选资源', 'No eligible resources on this page')}</p>}
        <div className="ws-checks">
          {targets?.map((x) => (
            <label key={x.id}>
              <input type="checkbox" name="targets" value={x.id} />
              <span>
                {x.name}
                <small>
                  {x.kind} · {space.groups.find((g) => g.id === x.group_id)?.environment}
                </small>
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      {(resources?.data?.more || history.length > 1) && (
        <div className="ws-row">
          <button type="button" disabled={history.length === 1} onClick={() => pages(history.slice(0, -1))}>
            {t('上一页', 'Previous')}
          </button>
          <button
            type="button"
            disabled={!resources?.data?.more}
            onClick={() => resources?.data && pages([...history, resources.data.cursor])}
          >
            {t('下一页', 'Next')}
          </button>
        </div>
      )}
      {action === 'desired' && (
        <>
          <label>
            {t('目标镜像', 'Desired image')}
            <input name="image" placeholder="registry/team/app:3.0.0" />
          </label>
          <div className="ws-two">
            <label>
              {t('启用', 'Enabled')}
              <select name="enabled">
                <option value="">{t('保持不变', 'No change')}</option>
                <option value="yes">{t('启用', 'Enable')}</option>
                <option value="no">{t('停用', 'Disable')}</option>
              </select>
            </label>
            <label>
              {t('副本数', 'Replicas')}
              <input name="replicas" type="number" min={0} />
            </label>
            {['cpu', 'ram', 'disk'].map((k) => (
              <label key={k}>
                {k.toUpperCase()} %<input type="number" min={1} max={100} name={k} />
              </label>
            ))}
          </div>
        </>
      )}
      {action === 'diagnose' && (
        <label>
          {t('检查项', 'Check')}
          <select name="check">
            {['overview', 'cpu', 'memory', 'storage', 'services', 'docker'].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
        </label>
      )}
      {!workflow && (
        <label>
          {t('优先级', 'Priority')}
          <select name="priority" defaultValue="1">
            <option value="0">{t('低', 'Low')}</option>
            <option value="1">{t('普通', 'Normal')}</option>
            <option value="2">{t('高', 'High')}</option>
          </select>
        </label>
      )}
    </Form>
  );
}
type Workflow = {
  id: string;
  name: string;
  actor: string;
  targets: string[];
  condition: 'timer' | 'incident';
  check: string;
  interval_secs: number;
  enabled: boolean;
  last_status: string;
  next_run: number;
  previous: string;
};
function Workflows() {
  const { auth, can, url } = useWorkspace();
  const t = useText();
  const snapshot = useRead<{ items: Workflow[] }>('/workflows');
  const [dialog, show] = useState<'create' | { flow: Workflow; action: 'run' | 'disable' }>();
  const [feedback, set] = useState('');
  const close = () => show(undefined);
  return (
    <>
      <Notice snapshot={snapshot} />
      <div className="ws-head">
        <p>{t('每次诊断均需审批。', 'Each diagnostic requires approval.')}</p>
        <button onClick={() => show('create')}>
          <Plus size={15} />
          {t('新建诊断工作流', 'New diagnostic workflow')}
        </button>
      </div>
      {feedback && <p role="status">{feedback}</p>}
      {snapshot?.data?.items.map((x) => (
        <div key={x.id} className="ws-line">
          <div className="ws-grow">
            <h3>
              {x.name}
              <Status value={x.enabled ? 'active' : 'disabled'} />
            </h3>
            <p>
              {x.actor} · {x.condition === 'timer' ? t('定时', 'Schedule') : t('新告警', 'New incident')} ·{' '}
              {x.interval_secs} s · {x.check} · {x.targets.length} {t('台主机', 'hosts')}
            </p>
            {x.enabled && (
              <small>
                {t('下次检查', 'Next check')} {date(x.next_run)}
              </small>
            )}
            {x.last_status && (
              <small>
                {t('上次计划', 'Last plan')} <Status value={x.last_status} /> {x.previous}
              </small>
            )}
          </div>
          {x.enabled && auth.username === x.actor && (
            <button
              disabled={['pending_approval', 'queued', 'running'].includes(x.last_status)}
              onClick={() => show({ action: 'run', flow: x })}
            >
              {t('检查并提案', 'Check trigger')}
            </button>
          )}
          {x.enabled && (auth.username === x.actor || can('plan.approve')) && (
            <button onClick={() => show({ action: 'disable', flow: x })}>{t('停用', 'Disable')}</button>
          )}
        </div>
      ))}
      {dialog === 'create' && <CreatePlan workflow close={close} />}
      {typeof dialog === 'object' && (
        <Form
          title={dialog.flow.name}
          danger={dialog.action === 'disable'}
          close={close}
          submit={async () => {
            const result = await post(url + '/workflows', { action: dialog.action, id: dialog.flow.id });
            set(
              result.status === 'no_new_incident'
                ? t('没有新告警。', 'No new incidents.')
                : result.status === 'paused'
                  ? t('已暂停。', 'Paused.')
                  : result.status === 'pending_approval'
                    ? t('诊断计划已提交，等待审批。', 'Diagnostic plan awaiting approval.')
                    : '',
            );
            return result;
          }}
        >
          <p>
            {dialog.action === 'disable'
              ? t('停用会取消关联的待审批或排队计划。', 'Disabling cancels linked pending or queued plans.')
              : t(
                  '检查触发条件，满足时提交只读诊断审批。',
                  'Evaluate the trigger and propose a read-only diagnostic if applicable.',
                )}
          </p>
          <small>
            {dialog.flow.check} · {dialog.flow.targets.join(' · ')}
          </small>
        </Form>
      )}
    </>
  );
}
export function Plans() {
  const { url, space, can, auth, revision, onOpenApprovals } = useWorkspace();
  const t = useText();
  const [modal, show] = useState<'create' | 'policy' | { plan: Plan; action: string }>();
  const [tick, poll] = useState(0);
  const snapshot = useGet<{ items: Plan[] }>(url + '/plans', revision + tick);
  const tracking = !!snapshot?.data?.items.some((p) => ['running', 'queued'].includes(p.status));
  useEffect(() => {
    if (!tracking) return;
    const timer = window.setTimeout(() => {
      if (!document.hidden) poll((n) => n + 1);
    }, 3500);
    return () => clearTimeout(timer);
  }, [tracking, snapshot]);
  const verbs: Record<string, string> = {
    cloud: t('云资源变更', 'Cloud change'),
    desired: t('更新期望配置', 'Desired state'),
    diagnose: t('只读诊断', 'Diagnostics'),
    rollback: t('配置回滚', 'Configuration rollback'),
  };
  const [workflows, open] = useState(false);
  const [filter, choose] = useState('');
  const policy = space.policy;
  const close = () => show(undefined);
  const plans = snapshot?.data?.items.filter((x) => !filter || x.status === filter);
  const labels: Record<string, string> = {
    approvals: t('标准审批人数', 'Approvals'),
    production_approvals: t('生产审批人数', 'Production approvals'),
    window_start: t('开始时间 UTC', 'Start UTC'),
    window_end: t('结束时间 UTC', 'End UTC'),
    max_batch: t('批量上限', 'Batch limit'),
  };
  return (
    <>
      <section className="ws-card">
        <div className="ws-head">
          <h2>{t('执行策略', 'Policy')}</h2>
          {can('policy.manage') && (
            <button onClick={() => show('policy')}>
              <Settings2 size={15} />
              {t('调整策略', 'Edit policy')}
            </button>
          )}
        </div>
        <div className="ws-facts">
          <div>
            {labels.approvals}
            <strong>{policy.approvals}</strong>
          </div>
          <div>
            {labels.production_approvals}
            <strong>{policy.production_approvals}</strong>
          </div>
          <div>
            {labels.max_batch}
            <strong>{policy.max_batch}</strong>
          </div>
          <div>
            {t('变更窗口', 'Window')}
            <strong>
              {policy.window_start}:00 – {policy.window_end}:00 UTC
            </strong>
          </div>
        </div>
        {can('inventory.read') && can('monitor.read') && can('plan.create') && (
          <details onToggle={(e) => open(e.currentTarget.open)}>
            <summary>{t('诊断工作流', 'Diagnostic workflows')}</summary>
            {workflows && <Workflows />}
          </details>
        )}
      </section>
      <div className="ws-head">
        <select
          aria-label={t('按状态筛选', 'Filter by status')}
          value={filter}
          onChange={(e) => choose(e.target.value)}
        >
          <option value="">{t('全部状态', 'All states')}</option>
          {[
            ...new Set([...(snapshot?.data?.items.map((x) => x.status) || []), ...(filter ? [filter] : [])]),
          ].map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
        <div className="ws-row">
          {onOpenApprovals && (
            <button type="button" onClick={onOpenApprovals}>
              <ArrowUpRight size={15} />
              {t('查看全部审批', 'All approvals')}
            </button>
          )}
          {can('plan.create') && can('inventory.read') && (
            <button className="ws-primary" onClick={() => show('create')}>
              <Plus size={16} />
              {t('新建计划', 'New plan')}
            </button>
          )}
        </div>
      </div>
      <Notice snapshot={snapshot} />
      {plans && !plans.length && <Empty>{t('暂无匹配的变更计划。', 'No matching plans.')}</Empty>}
      {plans?.map((p) => {
        const pending = ['pending', 'pending_approval'].includes(p.status);
        const own = p.actor === auth.username || p.actor === 'user:' + auth.username;
        return (
          <article className="ws-card" key={p.id}>
            <div className="ws-head">
              <div>
                <h2>
                  {verbs[p.action] || p.action}
                  <Status value={p.status} />
                </h2>
                <p>
                  {p.actor} · {date(p.created)}
                </p>
              </div>
              <div>
                <p>
                  {t('审批进度', 'Approvals')} {p.approvals} / {p.required}
                </p>
                <small>
                  {t('到期', 'Expires')} {date(p.expires)}
                </small>
              </div>
            </div>
            <Expand plan={p} />
            {pending && (
              <div className="ws-actions">
                {own && <small>{t('请由其他获授权成员审批。', 'Another member must approve.')}</small>}
                {(own || can('plan.approve')) && (
                  <button onClick={() => show({ plan: p, action: 'cancel' })}>
                    {t('取消计划', 'Cancel plan')}
                  </button>
                )}
                {!own && can('plan.approve') && (
                  <button className="ws-primary" onClick={() => show({ plan: p, action: 'approve' })}>
                    {t('审核计划', 'Review plan')}
                  </button>
                )}
              </div>
            )}
          </article>
        );
      })}
      {modal === 'create' && <CreatePlan close={close} />}
      {modal === 'policy' && (
        <Form
          close={close}
          title={t('调整执行策略', 'Edit policy')}
          danger
          submit={(f) =>
            post(url + '/policy', Object.fromEntries(Object.keys(labels).map((k) => [k, Number(f.get(k))])))
          }
        >
          <p>
            {t(
              '更新策略将取消此空间内待审批与排队计划。0 到 24 代表全天。生产审批人数不能低于标准。',
              'Cancels pending and queued plans. 0 to 24 means all day. Production must require at least as many approvals.',
            )}
          </p>
          <div className="ws-two">
            {Object.entries(labels).map(([k, label]) => (
              <label key={k}>
                {label}
                <input
                  name={k}
                  type="number"
                  min={k === 'window_start' ? 0 : 1}
                  max={k === 'window_start' ? 23 : k === 'window_end' ? 24 : k === 'max_batch' ? 25 : 5}
                  defaultValue={policy[k as keyof typeof policy]}
                  required
                />
              </label>
            ))}
          </div>
        </Form>
      )}
      {typeof modal === 'object' && (
        <Form
          close={close}
          title={
            modal.action === 'approve'
              ? t('批准并允许执行', 'Approve and allow execution')
              : t('确认取消计划', 'Cancel plan')
          }
          danger
          submit={() =>
            post(url + '/plans/' + encodeURIComponent(modal.plan.id), {
              action: modal.action,
              version: modal.plan.version,
              ...(modal.plan.action === 'cloud' && modal.action === 'approve' ? { confirm_external: true } : {}),
            })
          }
        >
          <p>
            {modal.plan.actor} · {modal.plan.action} · {modal.plan.approvals}/{modal.plan.required}
          </p>
          <Detail plan={modal.plan} />
          {modal.plan.action === 'cloud' && modal.action === 'approve' && (
            <label className="ws-check">
              <input required type="checkbox" />
              {t('我同意执行以上云端写操作及其费用影响。','I authorize this provider write and any associated costs.')}
            </label>
          )}
          <label className="ws-check">
            <input required type="checkbox" />
            {t('我已核对目标、变更范围及执行影响。', 'I reviewed the targets, changes and impact.')}
          </label>
        </Form>
      )}
    </>
  );
}
export function Ledger({ audit }: { audit: boolean }) {
  const { url } = useWorkspace();
  const t = useText();
  const [history, pages] = useState([0]);
  const result = useRead<{ items: Item[]; cursor?: number; more?: boolean }>(
    audit ? '/audit?cursor=' + history[history.length - 1] : '/events',
  );
  const [filter, set] = useState(''),
    [count, more] = useState(50);
  const rows = result?.data?.items.filter((x) =>
    [x.actor, x.action, x.resource, x.result].join(' ').toLowerCase().includes(filter.toLowerCase()),
  );
  return (
    <section className="ws-card">
      <div className="ws-head">
        <input
          type="search"
          placeholder={t('搜索操作者、资源、结果…', 'Actor, resource, result…')}
          value={filter}
          onChange={(e) => {
            set(e.target.value);
            more(50);
          }}
        />
        {audit && (
          <a download="opslink-audit.json" href={'/api/v1' + url + '/audit?export=true&limit=500'}>
            <Download size={15} />
            {t('导出前 500 条', 'Export first 500')}
          </a>
        )}
      </div>
      <Notice snapshot={result} />
      {rows && !rows.length && <Empty>{t('暂无匹配记录。', 'No matching events.')}</Empty>}
      {rows?.slice(0, count).map((x) => (
        <div key={x.id} className="ws-line">
          <div className="ws-grow">
            <h3>
              {x.action}
              <Status value={x.result} />
            </h3>
            <p>
              {x.actor} · {x.resource}
            </p>
          </div>
          <small>{date(x.at)}</small>
        </div>
      ))}
      {audit && (
        <div className="ws-actions">
          <button disabled={history.length === 1} onClick={() => pages(history.slice(0, -1))}>
            {t('上一页', 'Previous')}
          </button>
          <button
            disabled={!result?.data?.more}
            onClick={() => result?.data?.cursor && pages([...history, result.data.cursor])}
          >
            {t('下一页', 'Next')}
          </button>
        </div>
      )}
      {rows && rows.length > count && (
        <button onClick={() => more(count + 50)}>{t('加载更多', 'Load more')}</button>
      )}
    </section>
  );
}
