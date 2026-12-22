import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Cpu,
  Loader2,
  Pencil,
  PlugZap,
  Plus,
  RefreshCw,
  Search,
  Settings2,
  Star,
  Trash2,
  Unplug,
  X,
} from 'lucide-react';
import { api, ApiError, request } from '../lib/api';
import type {
  AiProviderDto,
  CapabilityState,
  ConnectivityTestResult,
  DiscoveredModel,
  ProxyMode,
  RegisteredModelDto,
  VendorCatalogItem,
} from '../types';
import { formatContextWindow } from './ModelSwitcher';
import { Action, Data, Editor, Modal, useZh, value, type Toast } from './AiAdminUi';
import { ConfirmModal } from '../ui';
import { Advanced, type AdvancedTab } from './AiAdminSettings';
import { Usage, type UsageTab } from './AiAdminUsage';
import './aiAdmin.css';

export type AiAdminTab = 'overview' | 'providers' | 'models' | UsageTab | AdvancedTab;
const usagePages = ['usage', 'budgets', 'logs'];
const advancedPages = ['advanced', 'tools', 'prompts', 'security', 'routing', 'network', 'memory'];
function resolvePage(id?: string): AiAdminTab {
  if (id && [...usagePages, ...advancedPages, 'models'].includes(id)) return id as AiAdminTab;
  return 'providers';
}

export function AiAdminCenter({ initialTab, onToast }: { initialTab?: string; onToast: Toast }) {
  const zh = useZh();
  const [tab, select] = useState(() => resolvePage(initialTab));
  const container = useRef<HTMLDivElement>(null);
  useEffect(() => select(resolvePage(initialTab)), [initialTab]);
  useEffect(() => {
    container.current?.scrollTo(0, 0);
  }, [tab]);
  const current = usagePages.includes(tab)
    ? 'usage'
    : advancedPages.includes(tab)
      ? 'advanced'
      : 'providers';
  const nav = [
    ['providers', Cpu, zh ? '模型服务' : 'Providers'],
    ['usage', Activity, zh ? '用量' : 'Usage'],
    ['advanced', Settings2, zh ? '高级设置' : 'Advanced'],
  ] as const;
  return (
    <div className="ai-center" ref={container}>
      <nav aria-label={zh ? 'AI 管理' : 'AI management'}>
        {nav.map(([id, Icon, label]) => (
          <button
            type="button"
            key={id}
            onClick={() => select(id)}
            aria-current={current === id ? 'page' : undefined}
          >
            <Icon />
            {label}
          </button>
        ))}
      </nav>
      <div className="aia-main">
        {current === 'providers' ? (
          <Services modelsOpen={tab === 'models'} onToast={onToast} />
        ) : current === 'usage' ? (
          <Usage page={tab as UsageTab} select={select} onToast={onToast} />
        ) : (
          <Advanced page={tab as AdvancedTab} select={select} onToast={onToast} />
        )}
      </div>
    </div>
  );
}

const fetchProviders = async () => {
  const [providers, registered] = await Promise.all([api.listAiProviders(), api.listRegisteredModels()]);
  return { providers: Array.isArray(providers) ? providers : [], models: registered?.models ?? [] };
};

function Services({ modelsOpen, onToast }: { modelsOpen: boolean; onToast: Toast }) {
  const zh = useZh();
  const [search, filter] = useState('');
  const [open, expand] = useState<string>();
  const [editing, edit] = useState<AiProviderDto | 'new'>();
  const [model, inspect] = useState<RegisteredModelDto>();
  const [adding, add] = useState<AiProviderDto>();
  const query = search.trim().toLowerCase();
  return (
    <Data load={fetchProviders}>
      {({ providers, models }, reload) => {
        const close = () => {
          edit(undefined);
          inspect(undefined);
          add(undefined);
        };
        function saved(message: string, providerId?: string) {
          close();
          if (providerId) {
            expand(providerId);
            filter('');
          }
          reload();
          onToast(message);
        }
        const matches = (s: string) => s.toLowerCase().includes(query);
        const rows = providers.flatMap((p) => {
          const found = matches([p.name, p.model, p.provider_type].join(' '));
          const items = models.filter(
            (m) => m.provider_id === p.id && (found || matches(m.model_id + ' ' + m.display_name)),
          );
          if (!found && !items.length) return [];
          const expanded = query
            ? true
            : open === undefined
              ? modelsOpen || p.is_default || providers.length === 1
              : p.id === open;
          return [
            <Service
              key={p.id}
              provider={p}
              models={items}
              open={expanded}
              toggle={() => expand(expanded ? '' : p.id)}
              searching={!!query}
              onEdit={() => edit(p)}
              onAdd={() => add(p)}
              onModel={inspect}
              reload={reload}
              onToast={onToast}
            />,
          ];
        });
        return (
          <>
            <div className="aia-heading">
              <div className="aia-title">
                <h2>{zh ? '已接入的服务' : 'Connected providers'}</h2>
                <small>{providers.length}</small>
              </div>
              <div className="aia-actions">
                {!!providers.length && (
                  <label className="aia-search">
                    <Search />
                    <input
                      type="search"
                      value={search}
                      onChange={(e) => filter(e.target.value)}
                      aria-label={zh ? '搜索服务或模型' : 'Search providers or models'}
                      placeholder={zh ? '搜索服务或模型' : 'Search'}
                    />
                  </label>
                )}
                <button className="aia-primary" onClick={() => edit('new')}>
                  <Plus />
                  {zh ? '添加服务' : 'Add provider'}
                </button>
              </div>
            </div>
            {rows.length ? (
              <section className="aia-list">{rows}</section>
            ) : (
              <div className="aia-blank">
                <Unplug />
                {query
                  ? zh
                    ? '没有符合条件的服务或模型'
                    : 'No matching provider or model'
                  : zh
                    ? '接入一个模型服务，即可在对话和终端中使用 AI。'
                    : 'Connect a provider to use AI in chats and terminals.'}
                {query && (
                  <button onClick={() => filter('')}>
                    <X />
                    {zh ? '清除搜索' : 'Clear search'}
                  </button>
                )}
              </div>
            )}
            {editing && (
              <Modal
                title={
                  editing === 'new'
                    ? zh
                      ? '添加服务'
                      : 'Add provider'
                    : zh
                      ? '编辑服务'
                      : 'Edit provider'
                }
                close={close}
              >
                <Data load={api.getAiCatalog}>
                  {(catalog) => (
                    <ProviderEditor
                      provider={editing === 'new' ? undefined : editing}
                      vendors={catalog.providers}
                      first={!providers.length}
                      onDone={saved}
                    />
                  )}
                </Data>
              </Modal>
            )}
            {model && (
              <Modal title={model.model_id} close={close}>
                <ModelEditor model={model} onDone={saved} />
              </Modal>
            )}
            {adding && (
              <Modal title={zh ? '添加模型' : 'Add model'} close={close}>
                <Editor
                  save={async (fields) => {
                    const id = value(fields, 'model_id');
                    if (models.some((m) => m.provider_id === adding.id && m.model_id === id))
                      throw new Error(zh ? '该模型已存在' : 'This model already exists');
                    await api.upsertModel({
                      provider_id: adding.id,
                      model_id: id,
                      display_name: id,
                      context_window: Number(fields.get('context_window')) || undefined,
                      enabled: true,
                    });
                    saved(zh ? '已添加模型' : 'Model added', adding.id);
                  }}
                >
                  <p>{adding.name}</p>
                  <label>
                    {zh ? '模型 ID' : 'Model ID'}
                    <input name="model_id" required pattern=".*\S.*" />
                  </label>
                  <label>
                    {zh ? '上下文窗口（可选）' : 'Context window (optional)'}
                    <input name="context_window" type="number" min={1} />
                  </label>
                </Editor>
              </Modal>
            )}
          </>
        );
      }}
    </Data>
  );
}

const labels: Record<string, string> = {
  text: '文本',
  streaming: '流式输出',
  vision: '视觉',
  image_input: '图像输入',
  image_generation: '图片生成',
  image_edit: '图片编辑',
  file_input: '文件',
  pdf_input: 'PDF',
  audio_input: '音频输入',
  audio_output: '音频输出',
  video_input: '视频输入',
  video_generation: '视频生成',
  function_calling: '工具调用',
  parallel_tool_calls: '并行调用',
  structured_output: '结构化输出',
  json_mode: 'JSON',
  reasoning: '推理',
  web_search: '联网搜索',
  grounding: '检索增强',
  code_execution: '执行代码',
  context_caching: '上下文缓存',
  embeddings: '向量',
  rerank: '重排',
  mcp: 'MCP',
};
const capName = (k: string, zh: boolean) => (zh && labels[k] ? labels[k] : k.replaceAll('_', ' '));
const prominent = ['image_generation', 'vision', 'function_calling', 'reasoning', 'file_input'];

function Service({
  provider: p,
  models,
  open,
  toggle,
  searching,
  onEdit,
  onAdd,
  onModel,
  reload,
  onToast,
}: {
  provider: AiProviderDto;
  models: RegisteredModelDto[];
  open: boolean;
  toggle: () => void;
  searching: boolean;
  onEdit: () => void;
  onAdd: () => void;
  onModel: (m: RegisteredModelDto) => void;
  reload: () => void;
  onToast: Toast;
}) {
  const zh = useZh();
  const [test, result] = useState<ConnectivityTestResult>();
  const [limit, show] = useState(20);
  useEffect(() => result(undefined), [p.updated_at]);
  useEffect(() => show(20), [open, searching]);
  return (
    <article className="aia-provider">
      <div className="aia-line">
        <button className="aia-name" aria-expanded={open} onClick={toggle} disabled={searching}>
          {open ? <ChevronDown /> : <ChevronRight />}
          <span className="aia-monogram">{p.provider_type.charAt(0).toUpperCase()}</span>
          <span className="aia-flex">
            <strong>
              {p.name}
              {p.is_default && <em>{zh ? '默认' : 'Default'}</em>}
              {p.enabled === false && <em>{zh ? '已停用' : 'Disabled'}</em>}
            </strong>
            <small>
              {p.provider_type} · {p.model}
            </small>
          </span>
        </button>
        <div className="aia-actions">
          {test && (
            <span className={test.ok ? 'aia-ok' : 'aia-danger'} title={test.message}>
              {test.ok ? test.latency_ms + ' ms' : zh ? '连接失败' : 'Failed'}
            </span>
          )}
          <Action
            label={(zh ? '测试连接 ' : 'Test ') + p.name}
            run={async () => {
              result(undefined);
              result(await api.testAiProvider(p.id));
            }}
          >
            <PlugZap />
            <span>{zh ? '测试' : 'Test'}</span>
          </Action>
          <button
            title={zh ? '编辑服务' : 'Edit provider'}
            aria-label={(zh ? '编辑 ' : 'Edit ') + p.name}
            onClick={onEdit}
          >
            <Pencil />
          </button>
        </div>
      </div>
      {test && !test.ok && <p role="alert">{test.message}</p>}
      {open && (
        <div className="aia-catalog">
          <div className="aia-heading">
            <h3>
              {zh ? '模型' : 'Models'} · {models.length}
            </h3>
            <div className="aia-actions">
              <Action
                run={async () => {
                  const res = await api.syncProviderModels(p.id);
                  reload();
                  onToast(
                    zh ? `已同步 ${res.synced_count} 个模型` : `Synced ${res.synced_count} models`,
                  );
                }}
              >
                <RefreshCw />
                {zh ? '同步模型' : 'Sync'}
              </Action>
              <button onClick={onAdd}>
                <Plus />
                {zh ? '手动添加' : 'Add manually'}
              </button>
            </div>
          </div>
          {!models.length && (
            <p>{zh ? '同步服务列表或手动添加模型。' : 'Sync this provider or add a model.'}</p>
          )}
          {models.slice(0, limit).map((m) => (
            <div key={m.id} className="aia-model">
              <Action
                label={m.starred ? (zh ? '取消收藏' : 'Unstar') : zh ? '收藏' : 'Star'}
                run={async () => {
                  await request('/ai/models/' + encodeURIComponent(m.id), {
                    method: 'PUT',
                    body: JSON.stringify({ starred: !m.starred }),
                  });
                  reload();
                }}
              >
                <Star className={m.starred ? 'aia-star' : ''} />
              </Action>
              <button onClick={() => onModel(m)} className="aia-name" aria-label={m.model_id}>
                <span className="aia-flex">
                  <strong>
                    {m.display_name || m.model_id}
                    {!m.enabled && <em>{zh ? '已停用' : 'Disabled'}</em>}
                  </strong>
                  {m.display_name && m.display_name !== m.model_id && <small>{m.model_id}</small>}
                </span>
                <small className="aia-caps">
                  {prominent
                    .filter((k) => m.capabilities[k]?.state === 'supported')
                    .slice(0, 3)
                    .map((k) => capName(k, zh))
                    .join(' · ')}
                </small>
                <small>{formatContextWindow(m.context_window)}</small>
                <ChevronRight />
              </button>
            </div>
          ))}
          {models.length > limit && (
            <button onClick={() => show(limit + 20)}>{zh ? '显示更多' : 'Show more'}</button>
          )}
        </div>
      )}
    </article>
  );
}

type Done = (message: string, providerId?: string) => void;
function ProviderEditor({
  provider: p,
  vendors,
  first,
  onDone,
}: {
  provider?: AiProviderDto;
  vendors: VendorCatalogItem[];
  first: boolean;
  onDone: Done;
}) {
  const zh = useZh();
  const [type, choose] = useState(p?.provider_type || vendors[0]?.id);
  const vendor = vendors.find((v) => v.id === type);
  return (
    <>
      <label>
        {zh ? '服务类型' : 'Provider type'}
        <select value={type} onChange={(e) => choose(e.target.value as typeof type)} disabled={!!p}>
          {vendors.map((v) => (
            <option key={v.id} value={v.id}>
              {zh ? v.name_zh : v.name}
            </option>
          ))}
        </select>
      </label>
      {vendor && <ProviderForm key={type} vendor={vendor} provider={p} first={first} onDone={onDone} />}
    </>
  );
}

function ProviderForm({
  vendor,
  provider: p,
  first,
  onDone,
}: {
  vendor: VendorCatalogItem;
  provider?: AiProviderDto;
  first: boolean;
  onDone: Done;
}) {
  const zh = useZh();
  const nexus = vendor.id === 'nexus';
  const [url, address] = useState(p?.base_url || vendor.default_base_url);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [key, setKey] = useState('');
  const [proxy, setProxy] = useState<ProxyMode>(p?.proxy_mode || 'direct');
  const [customProxy, setCustomProxy] = useState('');
  const [model, select] = useState(p?.model || vendor.sample_models[0] || '');
  const [options, found] = useState<DiscoveredModel[]>([]);
  const [reading, busy] = useState(false);
  const [error, report] = useState('');
  const [clearHeaders, clear] = useState(false);
  const api_key = nexus
    ? key
        .replace(/[\u00ad\u200b-\u200f\u2060\u2066-\u2069\ufeff]/g, '')
        .trim()
        .replace(/^(?:authorization\s*:\s*)?bearer\s+/i, '')
    : key.trim();
  const invalid = nexus && !!key && !/^sk-nx-[a-zA-Z0-9_-]{43}$/.test(api_key);
  const credentials = {
    provider_type: vendor.id,
    base_url: url.trim(),
    api_key: api_key || undefined,
    proxy_mode: proxy,
    custom_proxy_url: proxy === 'custom' ? customProxy.trim() || undefined : undefined,
  };
  const reset = () => {
    found([]);
    report('');
  };
  const discovery = async () => {
    reset();
    busy(true);
    try {
      const res = await api.discoverModels({ ...credentials, provider_id: p?.id });
      if (!res.models.length) {
        report(zh ? '服务没有返回可用模型。' : 'No available models returned.');
        return;
      }
      found(res.models);
      if (!model || (nexus && !res.models.some((m) => m.id === model)))
        select(res.recommended || res.models[0].id);
    } catch (err) {
      report(err instanceof ApiError ? err.message : zh ? '读取模型失败' : 'Could not read models');
    } finally {
      busy(false);
    }
  };
  const changedTarget = !!p && url.trim().replace(/\/+$/, '') !== p.base_url.replace(/\/+$/, '');
  const mustRead =
    nexus && (!p || !!key || changedTarget || model !== p.model) && !options.some((m) => m.id === model);
  return (
    <Editor
      disabled={reading || invalid || mustRead}
      save={async (fields) => {
        const headers: Record<string, string> = {};
        if (!clearHeaders)
          for (const line of value(fields, 'headers').split(/\r?\n/)) {
            if (!line.trim()) continue;
            const colon = line.indexOf(':');
            const k = line.slice(0, colon).trim(),
              v = line.slice(colon + 1).trim();
            if (colon < 1 || !/^[a-zA-Z0-9_-]+$/.test(k) || !v)
              throw new Error(zh ? '请检查自定义请求头的格式。' : 'Invalid custom header.');
            headers[k] = v;
          }
        if (changedTarget && p?.has_custom_headers && !clearHeaders && !Object.keys(headers).length)
          throw new Error(
            zh
              ? '更换服务地址时，请重新输入或清除自定义请求头。'
              : 'Re-enter or remove headers before changing the endpoint.',
          );
        const payload = {
          ...credentials,
          model: model.trim(),
          name: value(fields, 'name'),
          enabled: fields.has('enabled'),
          is_default: fields.has('is_default') || first,
          custom_headers: Object.keys(headers).length ? headers : undefined,
          clear_custom_headers: clearHeaders,
          api_version: value(fields, 'api_version'),
          organization_id: value(fields, 'organization_id'),
          project_id: value(fields, 'project_id'),
          region: value(fields, 'region'),
          timeout_secs: Number(fields.get('timeout_secs')),
          max_retries: Number(fields.get('max_retries')),
          concurrency_limit: Number(fields.get('concurrency_limit')),
          rate_limit_rpm: Number(fields.get('rate_limit_rpm')),
        };
        const saved = p
          ? await api.updateAiProvider(p.id, payload)
          : await api.createAiProvider(payload);
        onDone(zh ? '服务已保存' : 'Provider saved', saved.id);
      }}
      footer={
        p && (
          <>
            <button
              type="button"
              className="aia-danger"
              disabled={reading || deleting}
              onClick={() => setConfirmDelete(true)}
            >
              <Trash2 />
              {zh ? '删除服务' : 'Delete'}
            </button>
            <ConfirmModal
              open={confirmDelete}
              danger
              busy={deleting}
              title={zh ? `删除 AI 服务「${p.name}」` : `Delete AI provider "${p.name}"`}
              impacts={[
                zh ? '将永久删除该 AI 服务配置及其全部已注册模型记录' : 'Permanently removes this provider and all registered models',
                zh ? '依赖该服务的默认路由和历史对话将无法继续调用此模型' : 'Routes and sessions using this provider will fail until switched',
              ]}
              confirmLabel={zh ? '确认删除' : 'Delete'}
              onCancel={() => {
                if (!deleting) setConfirmDelete(false);
              }}
              onConfirm={async () => {
                setDeleting(true);
                try {
                  await api.deleteAiProvider(p.id);
                  setConfirmDelete(false);
                  onDone(zh ? '服务已删除' : 'Provider removed');
                } finally {
                  setDeleting(false);
                }
              }}
            />
          </>
        )
      }
    >
      <fieldset disabled={reading}>
        <label>
          {zh ? '服务名称' : 'Name'}
          <input name="name" required pattern=".*\S.*" defaultValue={p?.name || vendor.name} />
        </label>
        <label>
          API Base URL
          <input
            type="url"
            value={url}
            required
            onChange={(e) => {
              address(e.target.value);
              reset();
            }}
          />
        </label>
        <label>
          {nexus ? 'Nexus Token' : 'API Key'}
          <input
            type="password"
            autoComplete="new-password"
            value={key}
            required={vendor.requires_api_key && !p?.has_api_key}
            placeholder={
              p?.has_api_key
                ? zh
                  ? '已保存，留空保留'
                  : 'Saved · leave blank to keep'
                : vendor.requires_api_key
                  ? ''
                  : zh
                    ? '可选'
                    : 'Optional'
            }
            onChange={(e) => {
              setKey(e.target.value);
              reset();
            }}
          />
        </label>
        {invalid && (
          <p role="alert">
            {zh ? '请粘贴签发时的完整 49 位令牌。' : 'Paste the full 49-character token.'}
          </p>
        )}
        <label>
          {zh ? '连接方式' : 'Connection'}
          <select
            value={proxy}
            onChange={(e) => {
              setProxy(e.target.value as ProxyMode);
              reset();
            }}
          >
            <option value="direct">{zh ? '直连' : 'Direct'}</option>
            <option value="global">{zh ? '全局代理' : 'Global proxy'}</option>
            <option value="custom">{zh ? '自定义代理' : 'Custom proxy'}</option>
          </select>
        </label>
        {proxy === 'custom' && (
          <label>
            Proxy URL
            <input
              required={!p?.has_custom_proxy}
              type="password"
              autoComplete="new-password"
              value={customProxy}
              placeholder={p?.custom_proxy_masked || 'https://'}
              onChange={(e) => {
                setCustomProxy(e.target.value);
                reset();
              }}
            />
          </label>
        )}
        <div className="aia-pair">
          <label>
            {zh ? '默认模型' : 'Default model'}
            {nexus && options.length ? (
              <select value={model} onChange={(e) => select(e.target.value)}>
                {options.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.id}
                  </option>
                ))}
              </select>
            ) : (
              <input
                value={model}
                list="aia-discovered"
                onChange={(e) => select(e.target.value)}
                required
                readOnly={nexus}
                placeholder={nexus ? (zh ? '请先读取模型' : 'Read models first') : 'Model ID'}
              />
            )}
          </label>
          {!nexus && (
            <datalist id="aia-discovered">
              {(options.length ? options.map((m) => m.id) : vendor.sample_models).map((m) => (
                <option key={m}>{m}</option>
              ))}
            </datalist>
          )}
          {['openai', 'gemini', 'nexus', 'openai_compatible'].includes(vendor.id) && (
            <button
              type="button"
              disabled={invalid || (!api_key && !p?.has_api_key) || !url.trim()}
              onClick={discovery}
            >
              {reading ? <Loader2 className="animate-spin" /> : <RefreshCw />}
              {zh ? '读取模型' : 'Read models'}
            </button>
          )}
        </div>
        {error && <p role="alert">{error}</p>}
        {!!options.length && (
          <p>{zh ? `已读取 ${options.length} 个模型` : `${options.length} models available`}</p>
        )}
        <div className="aia-actions">
          <label>
            <input type="checkbox" name="enabled" defaultChecked={p?.enabled !== false} />
            {zh ? '启用' : 'Enabled'}
          </label>
          <label>
            <input
              type="checkbox"
              name="is_default"
              defaultChecked={first || p?.is_default}
              disabled={first}
            />
            {zh ? '设为默认服务' : 'Default provider'}
          </label>
        </div>
      </fieldset>
      <details>
        <summary>{zh ? '请求头与连接限制' : 'Headers & limits'}</summary>
        <label>
          {zh ? '自定义请求头（每行一条）' : 'Headers (one per line)'}
          <textarea
            name="headers"
            spellCheck={false}
            disabled={clearHeaders}
            placeholder={
              p?.has_custom_headers
                ? zh
                  ? '已保存，留空保留'
                  : 'Saved · leave blank to keep'
                : 'X-Project: ops'
            }
          />
        </label>
        {p?.has_custom_headers && (
          <label>
            <input type="checkbox" checked={clearHeaders} onChange={(e) => clear(e.target.checked)} />
            {zh ? '清除已保存的请求头' : 'Remove saved headers'}
          </label>
        )}
        <div className="aia-grid">
          <label>
            API Version
            <input name="api_version" defaultValue={p?.api_version || ''} />
          </label>
          <label>
            {zh ? '组织 ID' : 'Organization ID'}
            <input name="organization_id" defaultValue={p?.organization_id || ''} />
          </label>
          <label>
            {zh ? '项目 ID' : 'Project ID'}
            <input name="project_id" defaultValue={p?.project_id || ''} />
          </label>
          <label>
            {zh ? '区域' : 'Region'}
            <input name="region" defaultValue={p?.region || ''} />
          </label>
          <label>
            {zh ? '超时（秒）' : 'Timeout (s)'}
            <input
              type="number"
              name="timeout_secs"
              min={5}
              max={600}
              required
              defaultValue={p?.timeout_secs ?? 120}
            />
          </label>
          <label>
            {zh ? '重试次数' : 'Retries'}
            <input
              type="number"
              name="max_retries"
              min={0}
              max={6}
              required
              defaultValue={p?.max_retries ?? 2}
            />
          </label>
          <label>
            {zh ? '并发数' : 'Concurrency'}
            <input
              type="number"
              name="concurrency_limit"
              min={1}
              max={32}
              required
              defaultValue={p?.concurrency_limit ?? 4}
            />
          </label>
          <label>
            {zh ? '每分钟请求数' : 'Requests per minute'}
            <input
              type="number"
              name="rate_limit_rpm"
              min={0}
              max={10000}
              required
              defaultValue={p?.rate_limit_rpm ?? 0}
            />
          </label>
        </div>
      </details>
    </Editor>
  );
}

function ModelEditor({ model: m, onDone }: { model: RegisteredModelDto; onDone: Done }) {
  const zh = useZh();
  const [draft, change] = useState<Record<string, CapabilityState>>({});
  const changed = Object.fromEntries(
    Object.entries(draft).filter(([k, v]) => m.capabilities[k]?.state !== v),
  );
  const sources: Record<string, string> = {
    manual_override: '手动',
    provider_metadata: '服务',
    verified_probe: '实测',
    builtin_catalog: '预设',
  };
  const entries = Object.entries(m.capabilities).sort(
    ([a], [b]) => Number(prominent.includes(b)) - Number(prominent.includes(a)),
  );
  const price = m.price;
  return (
    <>
      <p>
        {m.provider_name} · {zh ? '上下文' : 'Context'} {formatContextWindow(m.context_window) || '—'}
      </p>
      <Editor
        disabled={!Object.keys(changed).length}
        submit={zh ? '保存能力' : 'Save capabilities'}
        save={async () => {
          await api.overrideModelCapabilities(m.id, changed);
          onDone(zh ? '能力已更新' : 'Capabilities updated');
        }}
      >
        <p>
          {zh
            ? '只覆盖修改过的能力，请先向服务商确认支持情况。'
            : 'Only changed capabilities will be overridden. Verify support with your provider first.'}
        </p>
        <div className="aia-grid">
          {entries.map(([k, c]) => (
            <label key={k}>
              {capName(k, zh)} · {zh ? sources[c.source] : c.source.replaceAll('_', ' ')}
              <select
                aria-label={capName(k, zh)}
                value={draft[k] ?? c.state}
                onChange={(e) => change({ ...draft, [k]: e.target.value as CapabilityState })}
              >
                <option value="supported">{zh ? '支持' : 'Supported'}</option>
                <option value="unsupported">{zh ? '不支持' : 'Unsupported'}</option>
                <option value="unknown">{zh ? '未知' : 'Unknown'}</option>
              </select>
            </label>
          ))}
        </div>
      </Editor>
      <details>
        <summary>{zh ? '价格设置' : 'Pricing'}</summary>
        <Editor
          save={async (fields) => {
            const optional = (key: string) => (value(fields, key) ? Number(fields.get(key)) : undefined);
            await api.setModelPrice(m.id, {
              currency: value(fields, 'currency'),
              input_price: Number(fields.get('in')),
              output_price: Number(fields.get('out')),
              cached_input_price: optional('cache'),
              image_price: optional('image'),
              audio_price: price?.audio_price ?? undefined,
              video_price: price?.video_price ?? undefined,
            });
            onDone(zh ? '价格已更新' : 'Pricing updated');
          }}
        >
          <label>
            {zh ? '币种' : 'Currency'}
            <select name="currency" defaultValue={price?.currency || 'USD'}>
              <option>USD</option>
              <option>CNY</option>
            </select>
          </label>
          <div className="aia-grid">
            <label>
              {zh ? '输入 / 百万 Token' : 'Input / 1M tokens'}
              <input
                type="number"
                min={0}
                step="any"
                name="in"
                required
                defaultValue={price?.input_price}
              />
            </label>
            <label>
              {zh ? '输出 / 百万 Token' : 'Output / 1M tokens'}
              <input
                type="number"
                min={0}
                step="any"
                name="out"
                required
                defaultValue={price?.output_price}
              />
            </label>
            <label>
              {zh ? '缓存输入 / 百万 Token' : 'Cached / 1M tokens'}
              <input
                type="number"
                min={0}
                step="any"
                name="cache"
                defaultValue={price?.cached_input_price ?? ''}
              />
            </label>
            <label>
              {zh ? '单张图片' : 'Per image'}
              <input
                type="number"
                min={0}
                step="any"
                name="image"
                defaultValue={price?.image_price ?? ''}
              />
            </label>
          </div>
        </Editor>
      </details>
    </>
  );
}
