import type { Translate } from './clientTemplates';

export type ClientPolicy = {
  host_tags?: string[];
  tools?: string[];
  actions?: Record<string, string[]>;
  priority?: number;
  version?: number;
  previous_until?: number;
  previous_hint?: string;
  disabled?: boolean;
};
export type Draft = { tags: string; tools: string[]; restricted: boolean; actions: Record<string, string[]> };
const catalog: Record<string, string[]> = {
  monitor: [
    'fleet_status',
    'host_metrics',
    'metrics_history',
    'incidents_list',
    'containers_list',
    'jobs_list',
  ],
  diagnose: ['server_diagnose', 'compose_list'],
  projects: ['projects_list', 'releases_list'],
  terminal: ['terminal_list', 'terminal_tail', 'terminal_send'],
  network: ['network_probe'],
  logs: ['container_logs', 'service_logs', 'task_logs', 'job_logs'],
  'cloud.read': ['cloud_accounts_list', 'cloud_api_call'],
  'cloud.write': ['cloud_api_call'],
  shell: ['server_exec'],
  files: ['file_read', 'file_list'],
  containers: ['container_action'],
  compose: ['compose_action'],
  deploy: ['service_preview', 'service_deploy'],
  database: ['postgres_action'],
};
const options: Record<string, string[]> = {
  server_diagnose: ['overview', 'cpu', 'memory', 'storage', 'services', 'docker'],
  container_action: ['start', 'stop', 'restart'],
  compose_action: ['start', 'stop', 'restart', 'pull', 'update', 'restore-images'],
  postgres_action: ['check', 'start', 'stop', 'backup'],
  network_probe: ['ping', 'traceroute', 'mtr', 'dns', 'tcp', 'tls', 'http', 'https'],
};
function granted(scopes: string[]) {
  const active = new Set(scopes);
  if (active.has('operate')) {
    for (const s of ['files', 'shell', 'containers', 'compose']) active.add(s);
    if (active.has('projects')) {
      active.add('database');
      active.add('deploy');
    }
  }
  const tools = [...new Set(Array.from(active).flatMap((s) => catalog[s] || []))];
  const cloudOnly = active.size > 0 && Array.from(active).every((s) => s === 'cloud.read' || s === 'cloud.write');
  return cloudOnly ? tools : ['hosts_list', ...tools];
}
export function draft(key?: ClientPolicy): Draft {
  return {
    tags: key?.host_tags?.join(', ') || '',
    tools: key?.tools || [],
    restricted: !!key?.tools?.length,
    actions: key?.actions || {},
  };
}
export function policy(form: Draft, scopes: string[]) {
  const host_tags = scopes.includes('monitor')
    ? [
        ...new Set(
          form.tags
            .split(/[,，]/)
            .map((s) => s.trim())
            .filter(Boolean),
        ),
      ]
    : [];
  const permitted = granted(scopes);
  const tools = form.restricted ? form.tools.filter((tool) => permitted.includes(tool)) : [];
  const actions = Object.fromEntries(
    Object.entries(form.actions).filter(([tool]) => (form.restricted ? tools : permitted).includes(tool)),
  );
  const valid = (!form.restricted || tools.length > 0) && Object.values(actions).every((x) => x.length);
  return { host_tags, tools, actions, valid };
}
const toggle = (items: string[], s: string) =>
  items.includes(s) ? items.filter((x) => x !== s) : [...items, s];
export function PolicyFields({
  form,
  change,
  scopes,
  t,
  priority,
}: {
  form: Draft;
  change: (x: Draft) => void;
  scopes: string[];
  t: Translate;
  priority?: number;
}) {
  const permitted = granted(scopes);
  const selected = form.restricted ? form.tools.filter((x) => permitted.includes(x)) : permitted;
  return (
    <>
      <div className="ca-two">
        {scopes.includes('monitor') && (
          <label>
            {t('动态主机标签（逗号分隔）', 'Dynamic host tags, comma separated')}
            <input
              name="host_tags"
              value={form.tags}
              onChange={(e) => change({ ...form, tags: e.target.value })}
              placeholder="staging, edge"
            />
          </label>
        )}
        <label>
          {t('队列优先级', 'Queue priority')}
          <select name="priority" defaultValue={priority ?? 1}>
            <option value="0">{t('低', 'Low')}</option>
            <option value="1">{t('普通', 'Normal')}</option>
            <option value="2">{t('高', 'High')}</option>
          </select>
        </label>
      </div>
      {scopes.includes('monitor') && (
        <p>
          {t(
            '匹配任一标签的新主机自动加入缓存监控。SSH 和所有变更仍需逐台授权。',
            'A matching tag grants cached monitoring only. SSH and changes require explicitly selected hosts.',
          )}
        </p>
      )}
      <details className="ca-policy" open={form.restricted || !!Object.keys(form.actions).length}>
        <summary>
          {t('工具与操作限制', 'Tool and action restrictions')} ·{' '}
          {form.restricted ? selected.length : t('权限内全部工具', 'All in scope')}
        </summary>
        <div className="ca-choices">
          <label>
            <input
              type="checkbox"
              checked={form.restricted}
              onChange={(e) => change({ ...form, restricted: e.target.checked })}
            />
            {t('仅允许选中的工具', 'Only selected tools')}
          </label>
        </div>
        {form.restricted && (
          <div className="ca-choices">
            {permitted.map((tool) => (
              <label key={tool}>
                <input
                  type="checkbox"
                  checked={form.tools.includes(tool)}
                  onChange={() => change({ ...form, tools: toggle(form.tools, tool) })}
                />
                {tool}
              </label>
            ))}
          </div>
        )}
        {selected
          .filter((k) => options[k])
          .map((k) => {
            const actions = form.actions[k];
            return (
              <fieldset key={k}>
                <legend>{k}</legend>
                <div className="ca-choices">
                  <label>
                    <input
                      type="checkbox"
                      checked={!actions}
                      onChange={() => {
                        const next = { ...form.actions };
                        if (actions) delete next[k];
                        else next[k] = [];
                        change({ ...form, actions: next });
                      }}
                    />
                    {t('允许全部操作', 'All actions')}
                  </label>
                  {actions &&
                    options[k].map((op) => (
                      <label key={op}>
                        <input
                          type="checkbox"
                          checked={actions.includes(op)}
                          onChange={() =>
                            change({ ...form, actions: { ...form.actions, [k]: toggle(actions, op) } })
                          }
                        />
                        {op}
                      </label>
                    ))}
                </div>
              </fieldset>
            );
          })}
        <p>
          {t(
            '启用限制后须至少选择一项。提交任务的客户端自动获准查询自身任务。',
            'Select at least one entry for each restriction. Task status is automatically included for submitters.',
          )}
        </p>
      </details>
    </>
  );
}
