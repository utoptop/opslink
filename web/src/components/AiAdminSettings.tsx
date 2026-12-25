import { useState } from 'react';
import { ChevronRight } from 'lucide-react';
import { api } from '../lib/api';
import { Action, Back, Data, Editor, Modal, useZh, value, type Toast } from './AiAdminUi';
import type { PromptTemplateDto } from '../types';
import { ConfirmModal } from '../ui';

export type AdvancedTab =
  'advanced' | 'routing' | 'security' | 'network' | 'tools' | 'memory' | 'prompts';
const routes = async () => ({
  ...(await api.listScenarioRoutes()),
  models: (await api.listRegisteredModels()).models,
});
const lines = (s: string) =>
  s
    .split(/\r?\n/)
    .map((v) => v.trim())
    .filter(Boolean);
export function Advanced({
  page,
  select,
  onToast,
}: {
  page: AdvancedTab;
  select: (key: AdvancedTab) => void;
  onToast: Toast;
}) {
  const zh = useZh();
  const [scenario, pick] = useState('image_gen');
  const [editing, edit] = useState<PromptTemplateDto | 'new'>();
  const [adding, add] = useState(false);
  const [confirmState, setConfirmState] = useState<{
    title: string;
    impacts: string[];
    danger?: boolean;
    confirmLabel: string;
    onConfirm: () => Promise<void>;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const menu = [
    [
      'routing',
      zh ? '场景路由' : 'Model routing',
      zh ? '指定生图、推理等场景使用的模型' : 'Models for images, reasoning and other tasks',
    ],
    [
      'network',
      zh ? '网络访问' : 'Network access',
      zh ? '维护可访问的本地服务地址' : 'Allowed local endpoints',
    ],
    [
      'tools',
      zh ? '外部工具' : 'External tools',
      zh ? '管理 MCP 连接与允许使用的工具' : 'MCP servers and approved tools',
    ],
    [
      'prompts',
      zh ? '提示词' : 'Prompts',
      zh ? '维护与还原自定义指令' : 'Manage and restore instructions',
    ],
    [
      'memory',
      zh ? '个人记忆' : 'Personal memory',
      zh ? '查看、移除已保存的内容' : 'View or remove saved entries',
    ],
  ] as const;
  if (page === 'advanced')
    return (
      <section className="aia-list">
        {menu.map(([key, title, hint]) => (
          <button className="aia-nav" key={key} onClick={() => select(key)}>
            <span className="aia-flex">
              <strong>{title}</strong>
              <small>{hint}</small>
            </span>
            <ChevronRight />
          </button>
        ))}
      </section>
    );
  const saved = () => onToast(zh ? '已保存' : 'Saved');
  return (
    <>
      <Back
        title={menu.find(([k]) => k === (page === 'security' ? 'network' : page))?.[1] || ''}
        onBack={() => select('advanced')}
      />
      {page === 'routing' && (
        <Data load={routes}>
          {(data, reload) => {
            const route = data.routes.find((d) => d.scenario === scenario);
            const selected = data.models.find(
              (m) =>
                m.provider_id === route?.primary_provider_id && m.model_id === route?.primary_model_id,
            );
            return (
              <section className="aia-list">
                <label>
                  {zh ? '场景' : 'Scenario'}
                  <select value={scenario} onChange={(e) => pick(e.target.value)}>
                    {data.scenarios.map((s) => (
                      <option key={s.id} value={s.id}>
                        {zh ? s.zh : s.en}
                      </option>
                    ))}
                  </select>
                </label>
                <Editor
                  key={scenario + route?.updated_at}
                  save={async (f) => {
                    const model = data.models.find((m) => m.id === value(f, 'model'));
                    await api.upsertScenarioRoute({
                      scenario,
                      strategy: value(f, 'strategy'),
                      primary_provider_id: model?.provider_id ?? null,
                      primary_model_id: model?.model_id ?? null,
                      allow_cross_provider: f.has('cross'),
                      sensitivity_max: route?.sensitivity_max,
                      fallbacks: route?.fallbacks,
                    });
                    reload();
                    saved();
                  }}
                >
                  <label>
                    {zh ? '指定模型' : 'Primary model'}
                    <select name="model" defaultValue={selected?.id ?? ''}>
                      <option value="">{zh ? '当前服务' : 'Current provider'}</option>
                      {data.models
                        .filter((m) => m.enabled || m.id === selected?.id)
                        .map((m) => (
                          <option value={m.id} key={m.id}>
                            {m.provider_name} / {m.model_id}
                          </option>
                        ))}
                    </select>
                  </label>
                  <label>
                    {zh ? '策略' : 'Strategy'}
                    <select name="strategy" defaultValue={route?.strategy}>
                      {data.strategies.map((s) => (
                        <option key={s}>{s}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <input type="checkbox" name="cross" defaultChecked={route?.allow_cross_provider} />
                    {zh ? '允许将此场景的请求委派给其他服务商' : 'Allow cross-provider delegation'}
                  </label>
                </Editor>
              </section>
            );
          }}
        </Data>
      )}
      {(page === 'network' || page === 'security') && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="aia-line" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div className="aia-flex">
              <strong>{zh ? '面板出站代理（GitHub / 云商 / SSO / AI 全局默认回退）' : 'Panel Outbound Proxy (GitHub / Cloud / SSO / AI fallback)'}</strong>
              <small>
                {zh
                  ? '可在左侧「设置 → 账号与安全 → 网络代理」中为整个面板配置 HTTP/HTTPS/SOCKS5/Shadowsocks 代理、No Proxy 白名单与连通性测试，无需重启且锁库后依然生效。'
                  : 'Configure panel-wide HTTP/HTTPS/SOCKS5/Shadowsocks proxy, No Proxy bypass, and connectivity tests under Settings → Identity → Panel Proxy.'}
              </small>
            </div>
          </div>
          <Data load={api.getLanAllowlist}>
            {({ policy }, reload) => (
              <Editor
                save={async (f) => {
                  await api.saveLanAllowlist(lines(value(f, 'addresses')));
                  saved();
                  reload();
                }}
              >
                <label>
                  {zh ? '内网白名单，每行一个地址' : 'LAN allowlist, one address per line'}
                  <textarea name="addresses" rows={6} defaultValue={policy.entries.join('\n')} />
                </label>
              </Editor>
            )}
          </Data>
        </div>
      )}
      {page === 'memory' && (
        <Data load={api.getUserPreferences}>
          {({ preferences: p }, reload) => (
            <Editor
              key={p.updated_at}
              save={async (f) => {
                await api.saveUserPreferences({
                  ...p,
                  preferred_model_id: p.preferred_model_id ?? undefined,
                  preferred_provider_id: p.preferred_provider_id ?? undefined,
                  memory_enabled: f.has('enabled'),
                  memory_items: p.memory_items.filter((m) => !f.has('remove-' + m.id)),
                });
                reload();
                saved();
              }}
            >
              <label>
                <input type="checkbox" name="enabled" defaultChecked={p.memory_enabled} />
                {zh ? '启用个人记忆' : 'Enable memory'}
              </label>
              {p.memory_items.map((m) => (
                <label key={m.id}>
                  <input type="checkbox" name={'remove-' + m.id} />
                  {zh ? '删除' : 'Remove'} · {m.key} — {m.value}
                </label>
              ))}
            </Editor>
          )}
        </Data>
      )}
      {page === 'prompts' && (
        <Data load={api.listPromptTemplates}>
          {({ prompts }, reload) => (
            <>
              <button className="aia-primary" onClick={() => edit('new')}>
                {zh ? '新建提示词' : 'New prompt'}
              </button>
              {prompts.map((p) => (
                <div key={p.id} className="aia-line">
                  <div className="aia-flex">
                    {p.name}
                    <small>
                      {p.category} · v{p.version}
                    </small>
                  </div>
                  {p.is_active ? (
                    <button onClick={() => edit(p)}>{zh ? '编辑' : 'Edit'}</button>
                  ) : (
                    <button
                      type="button"
                      onClick={() =>
                        setConfirmState({
                          title: zh ? `还原提示词「${p.name}」至 v${p.version}` : `Restore "${p.name}" to v${p.version}`,
                          impacts: [
                            zh ? `当前启用版本将被替换为 v${p.version}` : `Active prompt will be replaced with v${p.version}`,
                            zh ? '后续 AI 对话将立即采用还原后的指令' : 'Subsequent AI sessions will use the restored prompt',
                          ],
                          confirmLabel: zh ? '确认还原' : 'Restore',
                          onConfirm: async () => {
                            await api.restorePromptVersion(p.id);
                            reload();
                            saved();
                          },
                        })
                      }
                    >
                      {zh ? '还原' : 'Restore'}
                    </button>
                  )}
                </div>
              ))}
              {editing && (
                <Modal title={zh ? '自定义指令' : 'Instructions'} close={() => edit(undefined)}>
                  <Editor
                    save={async (f) => {
                      await api.upsertPromptTemplate({
                        slug: value(f, 'slug'),
                        name: value(f, 'name'),
                        category: value(f, 'category'),
                        content: value(f, 'content'),
                        enabled: f.has('enabled'),
                        variables: editing === 'new' ? [] : editing.variables,
                      });
                      edit(undefined);
                      saved();
                      reload();
                    }}
                  >
                    {(['slug', 'name', 'category', 'content'] as const).map((k, i) => (
                      <label key={k}>
                        {zh ? ['标识', '名称', '类别', '内容'][i] : k}
                        {k === 'content' ? (
                          <textarea
                            name={k}
                            required
                            rows={8}
                            defaultValue={editing === 'new' ? '' : editing[k]}
                          />
                        ) : (
                          <input
                            name={k}
                            required
                            defaultValue={
                              editing === 'new' ? (k === 'category' ? 'ops_agent' : '') : editing[k]
                            }
                          />
                        )}
                      </label>
                    ))}
                    <label>
                      <input
                        type="checkbox"
                        name="enabled"
                        defaultChecked={editing === 'new' || editing.enabled}
                      />
                      {zh ? '启用' : 'Enabled'}
                    </label>
                  </Editor>
                </Modal>
              )}
            </>
          )}
        </Data>
      )}
      {page === 'tools' && (
        <Data load={api.listMcpServers}>
          {({ servers }, reload) => (
            <>
              <button className="aia-primary" onClick={() => add(true)}>
                {zh ? '添加 MCP 服务' : 'Add MCP server'}
              </button>
              {servers.map((p) => (
                <div key={p.id} className="aia-line">
                  <span className="aia-flex">
                    {p.name}
                    <small>
                      {p.enabled ? 'ON' : 'OFF'} · {p.last_status || '—'}
                    </small>
                  </span>
                  <Action
                    run={async () => {
                      const r = await api.testMcpServer(p.id);
                      onToast(r.ok ? 'OK' : r.error || 'Failed');
                      reload();
                    }}
                  >
                    {zh ? '测试' : 'Test'}
                  </Action>
                  <button
                    type="button"
                    className="aia-danger"
                    onClick={() =>
                      setConfirmState({
                        title: zh ? `删除 MCP 服务「${p.name}」` : `Delete MCP server "${p.name}"`,
                        impacts: [
                          zh ? '将移除该外部 MCP 服务连接及其工具白名单配置' : 'Removes this external MCP server and tool allowlist',
                          zh ? '正在进行的对话将无法继续调用此 MCP 工具' : 'AI sessions will no longer invoke tools from this server',
                        ],
                        danger: true,
                        confirmLabel: zh ? '确认删除' : 'Delete',
                        onConfirm: async () => {
                          await api.deleteMcpServer(p.id);
                          reload();
                        },
                      })
                    }
                  >
                    {zh ? '删除' : 'Delete'}
                  </button>
                </div>
              ))}
              {adding && (
                <Modal title="MCP" close={() => add(false)}>
                  <Editor
                    save={async (f) => {
                      await api.createMcpServer({
                        name: value(f, 'name'),
                        base_url: value(f, 'url'),
                        allowlisted_tools: lines(value(f, 'tools')),
                        enabled: f.has('enabled'),
                      });
                      add(false);
                      reload();
                      saved();
                    }}
                  >
                    <label>
                      {zh ? '名称' : 'Name'}
                      <input name="name" required />
                    </label>
                    <label>
                      URL
                      <input name="url" type="url" required />
                    </label>
                    <label>
                      {zh ? '允许的工具，每行一个' : 'Allowed tools'}
                      <textarea name="tools" required />
                    </label>
                    <label>
                      <input type="checkbox" name="enabled" />
                      {zh ? '启用' : 'Enabled'}
                    </label>
                  </Editor>
                </Modal>
              )}
            </>
          )}
        </Data>
      )}
      <ConfirmModal
        open={Boolean(confirmState)}
        title={confirmState?.title || ''}
        impacts={confirmState?.impacts || []}
        danger={confirmState?.danger}
        confirmLabel={confirmState?.confirmLabel}
        busy={confirmBusy}
        onCancel={() => {
          if (!confirmBusy) setConfirmState(null);
        }}
        onConfirm={async () => {
          if (!confirmState) return;
          setConfirmBusy(true);
          try {
            await confirmState.onConfirm();
            setConfirmState(null);
          } catch (e) {
            onToast(e instanceof Error ? e.message : String(e));
          } finally {
            setConfirmBusy(false);
          }
        }}
      />
    </>
  );
}
