import { ModelProfile } from './UsagePanel';
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  DownloadCloud,
  Globe,
  Info,
  Link2,
  Pencil,
  PlugZap,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { RouteManager } from './TaskAndRouting';
import { request as probe } from '../lib/api';
import type { DiscoverModelsResponse } from '../types';
import { Route } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import type {
  AiProviderDto,
  AiSettingsResponse,
  ConnectivityTestResult,
  DiscoveredModel,
  ParsedSubscription,
  ParsedSubscriptionNode,
  ProviderType,
  ProxyMode,
} from '../types';

interface AiSettingsModalProps {
  settings: AiSettingsResponse;
  providers: AiProviderDto[];
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onSelect: (p: AiProviderDto) => void;
}

const DEFAULT_BASE_URLS: Record<ProviderType, string> = {
  gemini: 'https://generativelanguage.googleapis.com',
  openai: 'https://api.openai.com/v1',
  anthropic: 'https://api.anthropic.com',
  deepseek: 'https://api.deepseek.com/v1',
  openai_compatible: 'https://api.openai.com/v1',
  nexus: 'http://127.0.0.1:8787/v1',
  ollama: 'http://127.0.0.1:11434',
  qwen: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
  glm: 'https://open.bigmodel.cn/api/paas/v4',
  moonshot: 'https://api.moonshot.cn/v1',
  volcengine: 'https://ark.cn-beijing.volces.com/api/v3',
  xai: 'https://api.x.ai/v1',
  mistral: 'https://api.mistral.ai/v1',
  openrouter: 'https://openrouter.ai/api/v1',
  azure_openai: 'https://YOUR-RESOURCE.openai.azure.com',
  aws_bedrock: 'https://bedrock-runtime.us-east-1.amazonaws.com',
  lm_studio: 'http://127.0.0.1:1234/v1',
  vllm: 'http://127.0.0.1:8000/v1',
  siliconflow: 'https://api.siliconflow.cn/v1',
  new_api: 'http://127.0.0.1:3000/v1',
  one_api: 'http://127.0.0.1:3000/v1',
};

const QUICK_PRESETS: Record<ProviderType, string[]> = {
  gemini: ['gemini-2.5-pro', 'gemini-2.5-flash', 'gemini-2.5-flash-lite', 'gemini-2.0-flash'],
  openai: ['gpt-4.1', 'gpt-4.1-mini', 'o4-mini', 'gpt-4o', 'gpt-image-1'],
  anthropic: ['claude-sonnet-4-20250514', 'claude-opus-4-20250514', 'claude-3-7-sonnet-20250219'],
  deepseek: ['deepseek-chat', 'deepseek-reasoner'],
  openai_compatible: ['gpt-4o-mini'],
  nexus: [],
  ollama: ['qwen2.5:14b', 'llama3.3:70b', 'deepseek-r1:14b'],
  qwen: ['qwen-max', 'qwen-plus', 'qwen-vl-max'],
  glm: ['glm-4-plus', 'glm-4-air', 'glm-4v-plus'],
  moonshot: ['moonshot-v1-128k', 'kimi-latest'],
  volcengine: ['doubao-1-5-pro-32k', 'deepseek-r1'],
  xai: ['grok-3', 'grok-3-mini'],
  mistral: ['mistral-large-latest', 'codestral-latest'],
  openrouter: ['anthropic/claude-sonnet-4', 'openai/gpt-4.1', 'google/gemini-2.5-pro'],
  azure_openai: ['gpt-4.1', 'gpt-4o'],
  aws_bedrock: ['anthropic.claude-3-7-sonnet-20250219-v1:0'],
  lm_studio: ['local-model'],
  vllm: ['local-model'],
  siliconflow: ['deepseek-ai/DeepSeek-V3', 'deepseek-ai/DeepSeek-R1'],
  new_api: ['gpt-4.1', 'claude-sonnet-4-20250514'],
  one_api: ['gpt-4.1', 'gpt-4o'],
};

const DEFAULT_PROBE_URL = 'https://www.gstatic.com/generate_204';

// Match the gateway's sk-nx- + 32-byte unpadded base64url format.
// Never send a list preview or a partial credential to the server.
function nexusInput(raw: string, zh: boolean) {
  const key = raw
    .replace(/[\u00ad\u200b-\u200f\u2060\u2066-\u2069\ufeff]/g, '')
    .trim()
    .replace(/^authorization[ \t]*:[ \t]*/i, '')
    .replace(/^bearer[ \t]+/i, '')
    .replace(/^(["'`])(.*)\1$/, '$2')
    .trim();
  let error = '';
  if (raw) {
    if (/[⋯…•*]|\.\.\./.test(key))
      error = zh
        ? '这是脱敏文本。请使用签发时保存的完整令牌，或为 OpsLink 单独签发新令牌。'
        : 'This token is masked. Use the original token or issue a new one for OpsLink.';
    else if (!key.startsWith('sk-nx-'))
      error = zh
        ? '请填写以 sk-nx- 开头的 Nexus AI 访问令牌。'
        : 'Enter a Nexus AI token starting with sk-nx-.';
    else if (/[^a-zA-Z0-9_-]/.test(key))
      error = zh
        ? '令牌含空格、控制字符或非英文符号。请使用签发窗口的复制按钮重新复制。'
        : 'Unexpected character. Use Copy in the token dialog.';
    else if (key.length !== 49)
      error = zh
        ? `已输入 ${key.length} / 49 个字符，请检查是否漏选或重复粘贴。`
        : `${key.length} / 49 characters. Check for missing or duplicated text.`;
  }
  return { key, error, cleaned: key !== raw };
}

function formatCtx(tokens?: number): string | null {
  if (!tokens) return null;
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(1)}M ctx`;
  if (tokens >= 1_000) return `${Math.round(tokens / 1_000)}K ctx`;
  return `${tokens} ctx`;
}

export function AiSettingsModal({
  settings,
  providers,
  onClose,
  onRefresh,
  onSelect,
}: AiSettingsModalProps) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh';
  const [tab, selectTab] = useState<'models' | 'proxy' | 'routes'>('models');
  const pane = useRef<HTMLDivElement>(null);

  // Global proxy state
  const [globalProxyInput, setGlobalProxyInput] = useState('');
  const [proxyTargetUrl, setProxyTargetUrl] = useState(DEFAULT_PROBE_URL);
  const [savingGlobal, setSavingGlobal] = useState(false);
  const [testingGlobal, setTestingGlobal] = useState(false);
  const [globalTestResult, setGlobalTestResult] = useState<ConnectivityTestResult | null>(null);
  const [globalError, setGlobalError] = useState<string | null>(null);

  // Shadowsocks subscription importer state
  const [subOpen, setSubOpen] = useState(false);
  const [subInput, setSubInput] = useState('');
  const [subFetchMode, setSubFetchMode] = useState<ProxyMode>('direct');
  const [parsingSub, setParsingSub] = useState(false);
  const [subError, setSubError] = useState<string | null>(null);
  const [parsedSub, setParsedSub] = useState<ParsedSubscription | null>(null);
  const [testingNodeUri, setTestingNodeUri] = useState<string | null>(null);
  const [testingAllNodes, setTestingAllNodes] = useState(false);
  const [nodeTests, setNodeTests] = useState<Record<string, ConnectivityTestResult>>({});

  // Provider form state
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<AiProviderDto | null>(null);
  const [name, setName] = useState('');
  const [providerType, setProviderType] = useState<ProviderType>('gemini');
  const nexus = providerType === 'nexus';
  const [baseUrl, setBaseUrl] = useState(DEFAULT_BASE_URLS.gemini);
  const [model, setModel] = useState(QUICK_PRESETS.gemini[1]);
  const [apiKey, setApiKey] = useState('');
  const token = nexus ? nexusInput(apiKey, zh) : null;
  const formKey = token?.key ?? apiKey.trim();
  const [proxyMode, setProxyMode] = useState<ProxyMode>('global');
  const [customProxyUrl, setCustomProxyUrl] = useState('');
  const [clearCustomProxy, setClearCustomProxy] = useState(false);
  const [isDefault, setIsDefault] = useState(false);
  const [savingProvider, setSavingProvider] = useState(false);
  const [providerError, setProviderError] = useState<string | null>(null);

  // Inline provider proxy test state
  const [testingFormProxy, setTestingFormProxy] = useState(false);
  const [formProxyResult, setFormProxyResult] = useState<ConnectivityTestResult | null>(null);

  // Auto-discover models state
  const [discovering, setDiscovering] = useState(false);
  const [discoveredModels, setDiscoveredModels] = useState<DiscoveredModel[]>([]);
  const [discoverInfo, setDiscoverInfo] = useState<{ count: number; ms: number } | null>(null);
  const [discoverError, setDiscoverError] = useState<string | null>(null);
  const [modelSearch, setModelSearch] = useState('');
  const [showModelDetails, setShowModelDetails] = useState(false);
  const [protocol, detected] = useState('');
  const detectBusy = useRef(false);
  async function identify() {
    if (token?.error) return;
    const seq = ++discoverSeqRef.current;
    if (nexus) {
      setDiscoveredModels([]);
      setDiscoverInfo(null);
    }
    detectBusy.current = true;
    setDiscovering(true);
    setDiscoverError(null);
    detected('');
    try {
      const r = await probe<{
        provider_type: ProviderType;
        base_url: string;
        protocol: string;
        anonymous: boolean;
        result: DiscoverModelsResponse;
      }>('/ai/models/detect', {
        method: 'POST',
        body: JSON.stringify({
          provider_id: editing?.id,
          provider_type: providerType,
          base_url: baseUrl.trim(),
          api_key: formKey || undefined,
          proxy_mode: proxyMode,
          custom_proxy_url: proxyMode === 'custom' ? customProxyUrl.trim() || undefined : undefined,
        }),
      });
      if (seq !== discoverSeqRef.current) return;
      setProviderType(r.provider_type);
      setBaseUrl(r.base_url);
      detected(r.protocol + (r.anonymous ? ' · 未使用密钥，已填占位值' : ''));
      if (r.anonymous) setApiKey('ollama');
      const found = r.result;
      if (nexus) {
        if (!found.models.length)
          setDiscoverError(
            zh
              ? '没有可用的授权模型，请在 Nexus AI 检查此令牌的授权。'
              : 'No models authorized by this token.',
          );
        if (!found.models.some((m) => m.id === model))
          setModel(found.recommended || found.models[0]?.id || '');
        setProviderError(null);
      }
      setDiscoveredModels(found.models);
      setDiscoverInfo({ count: found.models.length, ms: found.latency_ms });
      if (!model || (!editing && !found.models.some((m) => m.id === model)))
        setModel(found.recommended || found.models[0]?.id || '');
      setName((n) => n || r.protocol);
    } catch (e) {
      if (seq === discoverSeqRef.current) setDiscoverError(e instanceof Error ? e.message : String(e));
    } finally {
      detectBusy.current = false;
      if (seq === discoverSeqRef.current) setDiscovering(false);
    }
  }
  const discoverSeqRef = useRef(0);
  const userPickedModelRef = useRef(false);

  const [testingProviderId, setTestingProviderId] = useState<string | null>(null);
  const [providerTests, setProviderTests] = useState<Record<string, ConnectivityTestResult>>({});

  useEffect(() => {
    pane.current?.scrollTo(0, 0);
  }, [tab, showForm, editing]);
  const changedTarget = useMemo(() => {
    if (!editing) return false;
    if (nexus && baseUrl.trim().replace(/\/+$/, '') !== editing.base_url.replace(/\/+$/, ''))
      return true;
    try {
      return (
        providerType !== editing.provider_type ||
        new URL(baseUrl).origin !== new URL(editing.base_url).origin
      );
    } catch {
      return true;
    }
  }, [providerType, baseUrl, editing, nexus]);
  function openNexus() {
    openNewProvider();
    setProviderType('nexus');
    setBaseUrl(DEFAULT_BASE_URLS.nexus);
    setModel('');
    setName('Nexus AI');
    setProxyMode('direct');
  }
  function gateway() {
    openNewProvider();
    setProviderType('openai');
    setName(zh ? '本地模型网关' : 'Local gateway');
    setBaseUrl('http://127.0.0.1:36885/v1');
    setModel('');
    setProxyMode('direct');
  }
  function resetDiscovery() {
    detected('');
    setDiscovering(false);
    discoverSeqRef.current += 1;
    setDiscoveredModels([]);
    setDiscoverInfo(null);
    setDiscoverError(null);
    setModelSearch('');
    setShowModelDetails(false);
    setFormProxyResult(null);
    userPickedModelRef.current = false;
  }

  function openNewProvider() {
    setEditing(null);
    setName('');
    setProviderType('gemini');
    setBaseUrl(DEFAULT_BASE_URLS.gemini);
    setModel(QUICK_PRESETS.gemini[1]);
    setApiKey('');
    setProxyMode('global');
    setCustomProxyUrl('');
    setClearCustomProxy(false);
    setIsDefault(providers.length === 0);
    setProviderError(null);
    resetDiscovery();
    selectTab('models');
    setShowForm(true);
  }

  function openEditProvider(p: AiProviderDto) {
    setEditing(p);
    setName(p.name);
    setProviderType(p.provider_type);
    setBaseUrl(p.base_url);
    setModel(p.model);
    setApiKey('');
    setProxyMode(p.proxy_mode);
    setCustomProxyUrl('');
    setClearCustomProxy(false);
    setIsDefault(p.is_default);
    setProviderError(null);
    resetDiscovery();
    userPickedModelRef.current = true;
    selectTab('models');
    setShowForm(true);
  }

  function handleTypeSwitch(next: ProviderType) {
    setApiKey('');
    setProviderType(next);
    resetDiscovery();
    if (next === 'nexus') {
      setName('Nexus AI');
      setProxyMode('direct');
    }
    if (!editing || next === 'nexus' || nexus) {
      setBaseUrl(DEFAULT_BASE_URLS[next]);
      setModel(QUICK_PRESETS[next][0] ?? '');
    }
  }

  const runDiscoverModels = useCallback(
    async (opts: {
      providerId?: string;
      pType: ProviderType;
      bUrl: string;
      key: string;
      pMode: ProxyMode;
      cProxy: string;
      isEditing: boolean;
      silentOnError?: boolean;
    }) => {
      const seq = ++discoverSeqRef.current;
      setDiscovering(true);
      setDiscoverError(null);
      try {
        const res = await api.discoverModels({
          provider_id: opts.providerId,
          provider_type: opts.pType,
          base_url: opts.bUrl.trim() || undefined,
          api_key: opts.key.trim() || undefined,
          proxy_mode: opts.pMode,
          custom_proxy_url:
            opts.pMode === 'custom' && opts.cProxy.trim() ? opts.cProxy.trim() : undefined,
        });
        if (seq !== discoverSeqRef.current) return;
        if (opts.pType === 'nexus' && res.models.length === 0)
          setDiscoverError(
            zh
              ? '此令牌没有可用模型，请检查 Nexus AI 的模型授权。'
              : 'No authorized models for this token.',
          );
        setDiscoveredModels(res.models);
        setDiscoverInfo({ count: res.models.length, ms: res.latency_ms });
        if (res.recommended && !userPickedModelRef.current && !opts.isEditing) {
          setModel(res.recommended);
        }
        setName((curr) => (!curr.trim() && res.recommended ? res.recommended : curr));
      } catch (err) {
        if (seq !== discoverSeqRef.current) return;
        const msg = err instanceof ApiError ? err.message : 'Failed to fetch model list.';
        if (opts.pType === 'nexus' || !opts.silentOnError || opts.key.trim().length >= 20) {
          setDiscoverError(msg);
        }
      } finally {
        if (seq === discoverSeqRef.current) {
          setDiscovering(false);
        }
      }
    },
    [],
  );

  // Auto-detect models whenever API key is entered (or when editing an existing provider)
  // and whenever proxy/baseUrl changes while credentials are ready.
  useEffect(() => {
    if (
      (nexus && (!editing || apiKey)) ||
      !showForm ||
      tab !== 'models' ||
      changedTarget ||
      (editing && editing.base_url !== baseUrl)
    )
      return;
    const hasKey = apiKey.trim().length >= 16 || Boolean(editing?.has_api_key);
    if (!hasKey) return;
    if (proxyMode === 'custom' && !customProxyUrl.trim() && !editing?.has_custom_proxy) {
      return;
    }

    const timer = window.setTimeout(() => {
      if (detectBusy.current) return;
      void runDiscoverModels({
        providerId: editing?.id,
        pType: providerType,
        bUrl: baseUrl,
        key: apiKey,
        pMode: proxyMode,
        cProxy: customProxyUrl,
        isEditing: Boolean(editing),
        silentOnError: true,
      });
    }, 550);

    return () => window.clearTimeout(timer);
  }, [
    showForm,
    tab,
    changedTarget,
    editing,
    providerType,
    baseUrl,
    apiKey,
    proxyMode,
    customProxyUrl,
    runDiscoverModels,
  ]);

  const filteredDiscovered = useMemo(() => {
    const q = modelSearch.trim().toLowerCase();
    if (!q) return discoveredModels;
    return discoveredModels.filter(
      (m) =>
        m.id.toLowerCase().includes(q) ||
        (m.raw_name ?? '').toLowerCase().includes(q) ||
        m.display_name.toLowerCase().includes(q) ||
        (m.description ?? '').toLowerCase().includes(q),
    );
  }, [discoveredModels, modelSearch]);

  async function handleSaveGlobalProxy(e: FormEvent) {
    e.preventDefault();
    setGlobalError(null);
    setSavingGlobal(true);
    try {
      await api.updateAiSettings({ global_proxy_url: globalProxyInput.trim() });
      setGlobalProxyInput('');
      await onRefresh();
    } catch (err) {
      setGlobalError(err instanceof ApiError ? err.message : 'Failed to save global proxy.');
    } finally {
      setSavingGlobal(false);
    }
  }

  async function handleClearGlobalProxy() {
    setGlobalError(null);
    setSavingGlobal(true);
    try {
      await api.updateAiSettings({ clear_global_proxy: true });
      setGlobalProxyInput('');
      setGlobalTestResult(null);
      await onRefresh();
    } catch (err) {
      setGlobalError(err instanceof ApiError ? err.message : 'Failed to clear global proxy.');
    } finally {
      setSavingGlobal(false);
    }
  }

  async function handleTestGlobalProxy() {
    setTestingGlobal(true);
    setGlobalError(null);
    try {
      const res = await api.testProxy({
        proxy_mode: globalProxyInput.trim() ? 'custom' : 'global',
        custom_proxy_url: globalProxyInput.trim() || undefined,
        target_url: proxyTargetUrl.trim() || DEFAULT_PROBE_URL,
      });
      setGlobalTestResult(res);
    } catch (err) {
      setGlobalError(err instanceof ApiError ? err.message : 'Proxy connectivity test failed.');
    } finally {
      setTestingGlobal(false);
    }
  }

  const formProbe = nexus
    ? baseUrl
        .trim()
        .replace(/\/+$/, '')
        .replace(/\/(?:chat\/completions|responses|models|healthz)$/, '')
        .replace(/\/v1$/, '') + '/healthz'
    : proxyTargetUrl.trim() || DEFAULT_PROBE_URL;
  async function handleTestFormProxy() {
    setTestingFormProxy(true);
    setFormProxyResult(null);
    setProviderError(null);
    try {
      const res = await api.testProxy({
        proxy_mode: proxyMode,
        custom_proxy_url:
          proxyMode === 'custom' && customProxyUrl.trim() ? customProxyUrl.trim() : undefined,
        provider_id: proxyMode === 'custom' && !customProxyUrl.trim() ? editing?.id : undefined,
        target_url: formProbe,
      });
      setFormProxyResult(res);
    } catch (err) {
      setFormProxyResult({
        ok: false,
        latency_ms: 0,
        status_code: null,
        target_url: formProbe,
        proxy_mode: proxyMode,
        masked_proxy: null,
        message: err instanceof ApiError ? err.message : 'Proxy connectivity test failed.',
      });
    } finally {
      setTestingFormProxy(false);
    }
  }

  async function handleParseSubscription() {
    if (!subInput.trim()) return;
    setParsingSub(true);
    setSubError(null);
    setParsedSub(null);
    setNodeTests({});
    try {
      const res = await api.parseProxySubscription({
        input: subInput.trim(),
        fetch_proxy_mode: subFetchMode,
      });
      setParsedSub(res);
    } catch (err) {
      setSubError(err instanceof ApiError ? err.message : 'Failed to parse Shadowsocks subscription.');
    } finally {
      setParsingSub(false);
    }
  }

  async function handleTestSubNode(node: ParsedSubscriptionNode) {
    setTestingNodeUri(node.ss_uri);
    try {
      const res = await api.testProxy({
        proxy_mode: 'custom',
        custom_proxy_url: node.ss_uri,
        target_url: proxyTargetUrl.trim() || DEFAULT_PROBE_URL,
      });
      setNodeTests((prev) => ({ ...prev, [node.ss_uri]: res }));
    } catch (err) {
      setNodeTests((prev) => ({
        ...prev,
        [node.ss_uri]: {
          ok: false,
          latency_ms: 0,
          status_code: null,
          target_url: proxyTargetUrl.trim() || DEFAULT_PROBE_URL,
          proxy_mode: 'custom',
          masked_proxy: node.masked_uri,
          message: err instanceof ApiError ? err.message : 'Test failed',
        },
      }));
    } finally {
      setTestingNodeUri(null);
    }
  }

  async function handleTestAllSubNodes() {
    if (!parsedSub || testingAllNodes) return;
    const supported = parsedSub.nodes.filter((n) => n.supported).slice(0, 20);
    setTestingAllNodes(true);
    try {
      for (const node of supported) {
        await handleTestSubNode(node);
      }
    } finally {
      setTestingAllNodes(false);
    }
  }

  function applyNodeToGlobal(node: ParsedSubscriptionNode) {
    setGlobalProxyInput(node.ss_uri);
    setGlobalTestResult(nodeTests[node.ss_uri] ?? null);
    setGlobalError(null);
  }

  function applyNodeToModel(node: ParsedSubscriptionNode) {
    selectTab('models');
    if (!showForm) {
      openNewProvider();
    }
    setProxyMode('custom');
    setClearCustomProxy(false);
    setCustomProxyUrl(node.ss_uri);
    setFormProxyResult(nodeTests[node.ss_uri] ?? null);
  }

  async function handleSaveProvider(e: FormEvent) {
    e.preventDefault();
    setProviderError(null);
    if (token?.error) return;
    if (nexus && !discoveredModels.some((m) => m.id === model)) {
      setProviderError(zh ? '请先读取并选择授权模型。' : 'Choose an authorized model first.');
      return;
    }
    setSavingProvider(true);
    try {
      const payload = {
        name: name.trim(),
        provider_type: providerType,
        base_url: baseUrl.trim() || undefined,
        model: model.trim(),
        api_key: formKey || undefined,
        proxy_mode: proxyMode,
        custom_proxy_url:
          proxyMode === 'custom' && !clearCustomProxy && customProxyUrl.trim()
            ? customProxyUrl.trim()
            : undefined,
        clear_custom_proxy: editing ? clearCustomProxy : undefined,
        is_default: isDefault,
      };
      const saved = editing
        ? await api.updateAiProvider(editing.id, payload)
        : await api.createAiProvider(payload);
      setShowForm(false);
      setApiKey('');
      await onRefresh();
      if (nexus) {
        onSelect(saved);
        onClose();
      }
    } catch (err) {
      setProviderError(err instanceof ApiError ? err.message : 'Failed to save provider.');
    } finally {
      setSavingProvider(false);
    }
  }

  async function handleDeleteProvider(p: AiProviderDto) {
    if (!window.confirm(t('aiSet.confirmDeleteProvider', { name: p.name }))) return;
    await api.deleteAiProvider(p.id);
    await onRefresh();
  }

  async function handleTestProvider(p: AiProviderDto) {
    setTestingProviderId(p.id);
    try {
      const res = await api.testAiProvider(p.id);
      setProviderTests((prev) => ({ ...prev, [p.id]: res }));
    } catch (err) {
      setProviderTests((prev) => ({
        ...prev,
        [p.id]: {
          ok: false,
          latency_ms: 0,
          status_code: null,
          target_url: p.base_url,
          proxy_mode: p.proxy_mode,
          masked_proxy: p.custom_proxy_masked,
          message: err instanceof ApiError ? err.message : 'Connectivity test failed',
        },
      }));
    } finally {
      setTestingProviderId(null);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={t('aiSet.title')}
        className="model-hub surface-modal flex w-full flex-col rounded-2xl"
      >
        <div className="flex items-center justify-between border-b border-subtle px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="badge-accent flex h-9 w-9 items-center justify-center rounded-xl">
              <Sparkles className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-primary">{t('aiSet.title')}</h2>
              <p className="text-[11px] text-muted">{t('aiSet.subtitle')}</p>
            </div>
          </div>
          <button
            aria-label={zh ? '关闭设置' : 'Close settings'}
            onClick={onClose}
            className="hover-elevated rounded-lg p-1.5 text-muted hover:text-primary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="hub-body">
          <aside>
            <button
              aria-pressed={tab === 'models' && !showForm}
              onClick={() => {
                selectTab('models');
                setShowForm(false);
              }}
            >
              <Sparkles />
              {zh ? '模型服务' : 'Providers'}
              <b>{providers.length}</b>
            </button>
            <button aria-pressed={tab === 'proxy'} onClick={() => selectTab('proxy')}>
              <Globe />
              {zh ? '网络代理' : 'Network proxy'}
              <i className={settings.has_global_proxy ? 'enabled' : ''} />
            </button>
            <button aria-pressed={tab === 'routes'} onClick={() => selectTab('routes')}>
              <Route />
              {zh ? '多模型路由' : 'Routing'}
            </button>
            <h4>{zh ? '快速编辑' : 'Quick edit'}</h4>
            <div className="hub-shortcuts">
              {providers.map((p) => (
                <button
                  key={p.id}
                  aria-pressed={tab === 'models' && showForm && editing?.id === p.id}
                  onClick={() => openEditProvider(p)}
                >
                  <span className="hub-monogram">
                    {p.provider_type === 'nexus' ? 'N' : p.provider_type === 'gemini' ? 'G' : 'O'}
                  </span>
                  <span className="truncate">
                    {p.name}
                    <small>{p.model}</small>
                  </span>
                </button>
              ))}
              <button onClick={openNewProvider}>
                <Plus />
                {zh ? '添加服务' : 'Add service'}
              </button>
            </div>
            <footer>
              <CheckCircle2 />
              {zh ? '密钥由凭据库加密保存' : 'Encrypted in vault'}
            </footer>
          </aside>
          <div className="hub-pane" ref={pane}>
            {tab === 'routes' && <RouteManager providers={providers} />}
            <section hidden={tab !== 'proxy'}>
              <div className="hub-title">
                <div>
                  <h3>{zh ? '网络代理' : 'Network proxy'}</h3>
                  <p>
                    {zh
                      ? '由 OpsLink 后端发起请求。可为不同模型单独指定代理。'
                      : 'Requests originate on the backend. Each model can override the default.'}
                  </p>
                </div>
              </div>
              <div className="hub-note">
                <Globe />
                <div>
                  <strong>
                    {zh
                      ? 'HTTP、SOCKS5 或 Shadowsocks 转发代理'
                      : 'HTTP, SOCKS5 or Shadowsocks forward proxy'}
                  </strong>
                  <p>
                    {zh
                      ? '如果服务提供 /v1/models 等模型接口，请把地址填在模型服务中，连接方式选直连。'
                      : 'For an API serving /v1/models, use a provider with a direct connection.'}
                  </p>
                </div>
              </div>
              <div className="rounded-2xl border border-subtle bg-panel p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-primary">
                    <Globe className="h-4 w-4 text-accent" />
                    {t('aiSet.globalProxyTitle')}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {settings.has_global_proxy ? (
                      <span className="font-mono-code rounded-lg bg-emerald-500/15 px-2.5 py-0.5 text-[11px] text-emerald-400">
                        {settings.global_proxy_masked}
                      </span>
                    ) : (
                      <span className="text-[11px] text-muted">{t('aiSet.noGlobalProxy')}</span>
                    )}
                    <button
                      type="button"
                      onClick={() => setSubOpen((v) => !v)}
                      className={`flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                        subOpen
                          ? 'badge-accent border-transparent'
                          : 'hover-elevated border-subtle bg-card text-secondary'
                      }`}
                    >
                      <DownloadCloud className="h-3.5 w-3.5" />
                      {t('aiSet.importSsSub')}
                      {subOpen ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
                    </button>
                  </div>
                </div>

                <form onSubmit={handleSaveGlobalProxy} className="space-y-3">
                  <div className="flex flex-wrap gap-2">
                    <input
                      value={globalProxyInput}
                      onChange={(e) => {
                        setGlobalTestResult(null);
                        setGlobalProxyInput(e.target.value);
                      }}
                      aria-label="Proxy URL"
                      placeholder={t('aiSet.proxyPlaceholder')}
                      className="input-themed font-mono-code min-w-[260px] flex-1 rounded-xl px-3 py-2"
                    />
                    <button
                      type="submit"
                      disabled={savingGlobal || !globalProxyInput.trim()}
                      className="btn-accent rounded-xl px-3.5 py-2 font-semibold disabled:opacity-45"
                    >
                      {savingGlobal ? t('common.saving') : t('aiSet.saveProxy')}
                    </button>
                    {settings.has_global_proxy && (
                      <button
                        type="button"
                        onClick={handleClearGlobalProxy}
                        disabled={savingGlobal}
                        className="hover-elevated rounded-xl border border-subtle px-3 py-2 text-secondary hover:border-rose-500/50 hover:text-rose-400"
                      >
                        {t('common.clear')}
                      </button>
                    )}
                  </div>

                  <div className="flex items-start gap-1.5 text-[11px] text-muted">
                    <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                    <span>{t('aiSet.dockerLocalProxyHint')}</span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      value={proxyTargetUrl}
                      onChange={(e) => {
                        setGlobalTestResult(null);
                        setProxyTargetUrl(e.target.value);
                      }}
                      aria-label="Test URL"
                      placeholder={t('aiSet.probePlaceholder')}
                      className="input-themed font-mono-code min-w-[240px] flex-1 rounded-xl px-3 py-1.5 text-[11px]"
                    />
                    <button
                      type="button"
                      onClick={handleTestGlobalProxy}
                      disabled={testingGlobal}
                      className="hover-elevated flex items-center gap-1.5 rounded-xl border border-subtle bg-card px-3 py-1.5 font-medium text-secondary"
                    >
                      {testingGlobal ? (
                        <Activity className="h-3.5 w-3.5 animate-spin text-accent" />
                      ) : (
                        <PlugZap className="h-3.5 w-3.5 text-accent" />
                      )}
                      {t('aiSet.testConn')}
                    </button>
                  </div>

                  {globalError && (
                    <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-400">
                      {globalError}
                    </div>
                  )}

                  {globalTestResult && (
                    <div
                      className={`rounded-xl border px-3 py-2 text-[11px] ${
                        globalTestResult.ok
                          ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-400'
                          : 'border-rose-500/35 bg-rose-500/10 text-rose-400'
                      }`}
                    >
                      <strong>{globalTestResult.latency_ms}ms</strong> · {globalTestResult.message}
                      {globalTestResult.masked_proxy && (
                        <span className="font-mono-code ml-2 text-muted">
                          via {globalTestResult.masked_proxy}
                        </span>
                      )}
                    </div>
                  )}
                </form>

                {/* Collapsible Shadowsocks ss:// Subscription Importer */}
                {subOpen && (
                  <div className="mt-4 space-y-3 rounded-xl border border-[var(--accent-ring)] bg-card p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 font-semibold text-accent">
                        <Link2 className="h-3.5 w-3.5" />
                        {t('aiSet.importSsSub')}
                      </div>
                      <select
                        value={subFetchMode}
                        onChange={(e) => setSubFetchMode(e.target.value as ProxyMode)}
                        className="input-themed rounded-lg px-2 py-1 text-[11px]"
                      >
                        <option value="direct">{t('aiSet.subFetchDirect')}</option>
                        <option value="global">{t('aiSet.subFetchGlobal')}</option>
                      </select>
                    </div>

                    <textarea
                      rows={2}
                      value={subInput}
                      onChange={(e) => setSubInput(e.target.value)}
                      placeholder={t('aiSet.subPlaceholder')}
                      className="input-themed font-mono-code w-full resize-y rounded-xl px-3 py-2 text-[11px]"
                    />

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => void handleParseSubscription()}
                        disabled={parsingSub || !subInput.trim()}
                        className="btn-accent flex items-center gap-1.5 rounded-xl px-3 py-1.5 font-semibold disabled:opacity-45"
                      >
                        <DownloadCloud className={`h-3.5 w-3.5 ${parsingSub ? 'animate-pulse' : ''}`} />
                        {parsingSub ? t('aiSet.parsingSub') : t('aiSet.parseSub')}
                      </button>

                      {parsedSub && parsedSub.nodes.some((n) => n.supported) && (
                        <button
                          type="button"
                          onClick={() => void handleTestAllSubNodes()}
                          disabled={testingAllNodes}
                          className="hover-elevated flex items-center gap-1.5 rounded-xl border border-subtle bg-panel px-3 py-1.5 text-[11px] font-medium text-secondary disabled:opacity-50"
                        >
                          <Zap
                            className={`h-3.5 w-3.5 text-amber-400 ${testingAllNodes ? 'animate-spin' : ''}`}
                          />
                          {testingAllNodes ? t('aiSet.testingNode') : t('aiSet.testAllNodes')}
                        </button>
                      )}
                    </div>

                    {subError && (
                      <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-400">
                        {subError}
                      </div>
                    )}

                    {parsedSub && (
                      <div className="space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-emerald-400">
                          <span>
                            {t('aiSet.subParsedSummary', {
                              n: parsedSub.nodes.length,
                              fmt: parsedSub.format,
                            })}
                          </span>
                          {parsedSub.skipped_non_ss > 0 && (
                            <span className="text-muted">
                              {t('aiSet.subSkipped', { n: parsedSub.skipped_non_ss })}
                            </span>
                          )}
                        </div>

                        <div className="max-h-56 space-y-1.5 overflow-y-auto rounded-xl border border-subtle bg-panel p-2">
                          {parsedSub.nodes.map((node) => {
                            const res = nodeTests[node.ss_uri];
                            const isTesting = testingNodeUri === node.ss_uri;
                            return (
                              <div
                                key={`${node.ss_uri}-${node.name}`}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-subtle bg-card px-2.5 py-2"
                              >
                                <div className="min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="truncate font-semibold text-primary">
                                      {node.name}
                                    </span>
                                    <span className="font-mono-code rounded bg-elevated px-1.5 py-0.5 text-[10px] text-secondary">
                                      {node.method}
                                    </span>
                                    {!node.supported && (
                                      <span
                                        title={node.unsupported_reason}
                                        className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-400"
                                      >
                                        {t('aiSet.unsupportedNode')}
                                      </span>
                                    )}
                                    {res && (
                                      <span
                                        title={res.message}
                                        className={`font-mono-code rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                                          res.ok
                                            ? 'bg-emerald-500/15 text-emerald-400'
                                            : 'bg-rose-500/15 text-rose-400'
                                        }`}
                                      >
                                        {res.ok ? `${res.latency_ms}ms` : 'ERR'}
                                      </span>
                                    )}
                                  </div>
                                  <div className="font-mono-code truncate text-[10px] text-muted">
                                    {node.host}:{node.port}
                                    {node.unsupported_reason && (
                                      <span className="ml-1.5 text-rose-400">
                                        · {node.unsupported_reason}
                                      </span>
                                    )}
                                  </div>
                                </div>

                                {node.supported && (
                                  <div className="flex shrink-0 items-center gap-1">
                                    <button
                                      type="button"
                                      onClick={() => void handleTestSubNode(node)}
                                      disabled={isTesting}
                                      className="hover-elevated rounded-lg border border-subtle bg-panel px-2 py-1 text-[10px] text-accent disabled:opacity-50"
                                    >
                                      {isTesting ? '...' : t('common.test')}
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => applyNodeToGlobal(node)}
                                      className="hover-elevated rounded-lg border border-subtle bg-panel px-2 py-1 text-[10px] text-secondary hover:text-primary"
                                    >
                                      {t('aiSet.useAsGlobal')}
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => applyNodeToModel(node)}
                                      className="badge-accent rounded-lg px-2 py-1 text-[10px] font-semibold"
                                    >
                                      {t('aiSet.useForModel')}
                                    </button>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </section>
            <section hidden={tab !== 'models'}>
              {!showForm && (
                <>
                  <div className="hub-title">
                    <div>
                      <h3>{zh ? '模型服务' : 'Providers'}</h3>
                      <p>
                        {zh
                          ? '管理聊天与巡检使用的模型，测试接口和访问权限。'
                          : 'Choose endpoints for chat and inspections and check access.'}
                      </p>
                    </div>
                    <button onClick={openNewProvider} className="btn-accent">
                      <Plus size={15} />
                      {t('aiSet.addProvider')}
                    </button>
                  </div>
                  <div className="nx-connect">
                    <span className="nx-mark">
                      <Route size={21} />
                    </span>
                    <div>
                      <b>Nexus AI</b>
                      <p>
                        {zh
                          ? '使用专属令牌，在对话中切换已授权的上游模型。'
                          : 'Connect a scoped token and switch authorized upstream models in chat.'}
                      </p>
                    </div>
                    <button onClick={openNexus}>
                      <Plus size={15} />
                      {zh ? '接入 Nexus AI' : 'Connect Nexus AI'}
                    </button>
                  </div>
                  <div className="hub-stats">
                    <div>
                      <small>{zh ? '默认模型' : 'Default model'}</small>
                      <strong>{providers.find((p) => p.is_default)?.model ?? '—'}</strong>
                    </div>
                    <button onClick={() => selectTab('proxy')}>
                      <small>{zh ? '全局网络' : 'Default route'}</small>
                      <strong>{settings.global_proxy_masked || (zh ? '直连' : 'Direct')}</strong>
                    </button>
                  </div>
                </>
              )}
              {showForm && (
                <form onSubmit={handleSaveProvider} className="hub-form space-y-4">
                  <div className="hub-title">
                    <h3>
                      {editing
                        ? t('aiSet.editProviderTitle', { name: editing.name })
                        : t('aiSet.newProviderTitle')}
                    </h3>
                    {!editing && !nexus && (
                      <button type="button" className="badge-accent" onClick={gateway}>
                        {zh ? '填入本地网关示例' : 'Local gateway preset'}
                      </button>
                    )}
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="mb-1 block font-medium text-secondary">
                        {t('aiSet.providerType')} *
                      </label>
                      <select
                        value={providerType}
                        onChange={(e) => handleTypeSwitch(e.target.value as ProviderType)}
                        className="input-themed w-full rounded-xl px-3 py-2"
                      >
                        <option value="gemini">{t('aiSet.geminiNative')}</option>
                        <option value="nexus">Nexus AI</option>
                        <option value="openai">{t('aiSet.openaiCompat')}</option>
                      </select>
                    </div>
                    <div>
                      <label className="mb-1 block font-medium text-secondary">
                        {t('aiSet.displayName')} *
                      </label>
                      <input
                        required
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        placeholder={providerType === 'gemini' ? 'Gemini 2.5 Pro' : 'GPT-4.1'}
                        className="input-themed w-full rounded-xl px-3 py-2"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="mb-1 block font-medium text-secondary">
                        {t('aiSet.baseUrl')}
                      </label>
                      <input
                        required
                        type="url"
                        value={baseUrl}
                        onChange={(e) => {
                          resetDiscovery();
                          if (apiKey) setApiKey('');
                          setBaseUrl(e.target.value);
                        }}
                        aria-label="API Base URL"
                        placeholder={DEFAULT_BASE_URLS[providerType]}
                        className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
                      />
                    </div>
                    <div>
                      <label className="mb-1 flex items-center justify-between font-medium text-secondary">
                        <span>
                          {nexus ? (zh ? 'Nexus 访问令牌' : 'Nexus access token') : t('aiSet.apiKey')}{' '}
                          {!editing && '*'}
                        </span>
                        {editing && (
                          <span className="text-[10px] font-normal text-emerald-400">Vault</span>
                        )}
                      </label>
                      <input
                        type="password"
                        required={!editing || changedTarget}
                        value={apiKey}
                        autoComplete="new-password"
                        aria-label={nexus ? 'Nexus Token' : 'API Key'}
                        aria-invalid={!!token?.error}
                        aria-describedby={nexus ? 'nexus-token-status' : undefined}
                        autoCapitalize="none"
                        spellCheck={false}
                        onChange={(e) => {
                          if (nexus) {
                            resetDiscovery();
                            setModel('');
                          }
                          setApiKey(e.target.value);
                        }}
                        placeholder={
                          editing && !changedTarget
                            ? t('hostModal.passwordKeepPlaceholder')
                            : nexus
                              ? 'sk-nx-…'
                              : 'AIza... / sk-...'
                        }
                        className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
                      />
                    </div>
                  </div>

                  {nexus && (
                    <section className="nx-authorized">
                      <div className="nx-head">
                        <Route size={18} />
                        <b>{zh ? '上游模型' : 'Upstream models'}</b>
                        <button
                          type="button"
                          onClick={() => void identify()}
                          disabled={
                            discovering ||
                            !baseUrl ||
                            !!token?.error ||
                            (!formKey && (!editing || changedTarget))
                          }
                        >
                          <RefreshCw size={14} className={discovering ? 'animate-spin' : ''} />
                          {zh ? '读取授权模型' : 'Fetch authorized models'}
                        </button>
                      </div>
                      <div id="nexus-token-status" aria-live="polite">
                        {token?.error ? (
                          <p role="alert">{token.error}</p>
                        ) : formKey ? (
                          <p className="nx-token-ready">
                            <CheckCircle2 size={14} />
                            {zh ? '格式校验通过 · 49 个字符' : 'Format OK · 49 characters'}
                            {token?.cleaned &&
                              (zh ? ' · 已移除粘贴时附带的格式字符' : ' · Paste formatting removed')}
                          </p>
                        ) : (
                          <p>
                            {editing && !changedTarget
                              ? zh
                                ? '留空将使用凭据库中的令牌。'
                                : 'Leave blank to use the saved token.'
                              : zh
                                ? '粘贴 Nexus AI 签发的完整令牌（49 个字符）。读取授权模型不消耗推理额度。'
                                : 'Paste the full 49-character Nexus AI token. Fetching models uses no inference quota.'}
                          </p>
                        )}
                      </div>
                      {discoverError && !token?.error && <p role="alert">{discoverError}</p>}
                      {discoverInfo && (
                        <small>
                          {discoverInfo.count} {zh ? '个授权模型' : 'authorized models'} ·{' '}
                          {discoverInfo.ms} ms
                        </small>
                      )}
                      {discoveredModels.length > 0 && (
                        <div className="nx-choices">
                          {discoveredModels.map((m) => (
                            <button
                              key={m.id}
                              type="button"
                              aria-pressed={m.id === model}
                              onClick={() => {
                                setModel(m.id);
                                userPickedModelRef.current = true;
                                setProviderError(null);
                              }}
                            >
                              <span>{m.id}</span>
                              <small>{m.display_name}</small>
                              {m.id === model && <Check size={15} />}
                            </button>
                          ))}
                        </div>
                      )}
                      <ModelProfile model={discoveredModels.find((m) => m.id === model)} />
                    </section>
                  )}
                  {changedTarget && (
                    <p className="text-amber-400">
                      {zh ? '目标已变更，请重新填写密钥。' : 'Destination changed. Enter the key again.'}
                    </p>
                  )}
                  {providerType === 'openai' && (
                    <div className="hub-note">
                      <Link2 />
                      <div>
                        <strong>{zh ? '模型发现地址' : 'Model discovery'}</strong>
                        <p>
                          {baseUrl
                            .trim()
                            .replace(/\/+$/, '')
                            .replace(/\/(responses|chat\/completions|models)$/, '')
                            .replace(/^https:\/\/api\.openai\.com$/i, 'https://api.openai.com/v1')}
                          /models
                        </p>
                        {/^https?:\/\/(127\.|localhost|\[::1\])/i.test(baseUrl) && (
                          <p>{t('aiSet.dockerLocalProxyHint')}</p>
                        )}
                      </div>
                    </div>
                  )}
                  {!nexus && (
                    <div className="nova nova-row">
                      <button
                        type="button"
                        onClick={() => void identify()}
                        disabled={discovering || !baseUrl}
                      >
                        <PlugZap size={15} />
                        {zh ? '自动识别网关' : 'Detect gateway'}
                      </button>
                      <small>
                        {protocol ||
                          (zh
                            ? '探测当前地址的模型接口，不发送对话。'
                            : 'Probe model endpoints without chat data.')}
                      </small>
                    </div>
                  )}
                  {/* Per-Model Proxy Policy + Inline Connectivity Check */}
                  <div className="space-y-2 rounded-xl border border-subtle bg-card p-3">
                    <div className="grid grid-cols-3 gap-3">
                      <div>
                        <label className="mb-1 block font-medium text-secondary">
                          {t('aiSet.proxyPolicy')} *
                        </label>
                        <select
                          value={proxyMode}
                          onChange={(e) => {
                            setProxyMode(e.target.value as ProxyMode);
                            if (nexus) resetDiscovery();
                            else setFormProxyResult(null);
                          }}
                          className="input-themed w-full rounded-xl px-3 py-2"
                        >
                          <option value="global">{t('aiSet.proxyGlobal')}</option>
                          <option value="direct">{t('aiSet.proxyDirect')}</option>
                          <option value="custom">{t('aiSet.proxyCustom')}</option>
                        </select>
                      </div>
                      <div className="col-span-2">
                        <label className="mb-1 flex items-center justify-between font-medium text-secondary">
                          <span>{t('aiSet.customProxyUrl')}</span>
                          {editing?.custom_proxy_masked && proxyMode === 'custom' && (
                            <span className="font-mono-code text-[10px] text-emerald-400">
                              {editing.custom_proxy_masked}
                            </span>
                          )}
                        </label>
                        <div className="flex items-center gap-1.5">
                          <input
                            disabled={proxyMode !== 'custom' || clearCustomProxy}
                            required={proxyMode === 'custom' && !editing?.has_custom_proxy}
                            value={customProxyUrl}
                            onChange={(e) => {
                              setCustomProxyUrl(e.target.value);
                              if (nexus) resetDiscovery();
                              else setFormProxyResult(null);
                            }}
                            placeholder="http://127.0.0.1:7890 / socks5h://... / ss://..."
                            className="input-themed font-mono-code w-full rounded-xl px-3 py-2 disabled:opacity-45"
                          />
                          <button
                            type="button"
                            onClick={() => void handleTestFormProxy()}
                            disabled={
                              testingFormProxy ||
                              (proxyMode === 'custom' &&
                                !customProxyUrl.trim() &&
                                !editing?.has_custom_proxy)
                            }
                            className="hover-elevated flex shrink-0 items-center gap-1 rounded-xl border border-subtle bg-panel px-2.5 py-2 text-[11px] font-medium text-accent disabled:opacity-45"
                          >
                            {testingFormProxy ? (
                              <Activity className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <PlugZap className="h-3.5 w-3.5" />
                            )}
                            {testingFormProxy
                              ? t('aiSet.verifyingProxy')
                              : proxyMode === 'direct'
                                ? zh
                                  ? '测试直连'
                                  : 'Test direct'
                                : t('aiSet.verifyProxy')}
                          </button>
                        </div>
                      </div>
                    </div>

                    {proxyMode === 'custom' && (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
                        <span>{t('aiSet.dockerLocalProxyHint')}</span>
                        <button
                          type="button"
                          onClick={() => setSubOpen(true)}
                          className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                        >
                          <DownloadCloud className="h-3 w-3" />
                          {t('aiSet.importSsSub')}
                        </button>
                      </div>
                    )}

                    <p className="text-[11px] text-muted">
                      {zh ? '网络探测目标' : 'Network probe'} · {formProbe}
                    </p>
                    {formProxyResult && (
                      <div
                        className={`rounded-lg border px-2.5 py-1.5 text-[11px] ${
                          formProxyResult.ok
                            ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-400'
                            : 'border-rose-500/35 bg-rose-500/10 text-rose-400'
                        }`}
                      >
                        <strong>{formProxyResult.latency_ms}ms</strong> · {formProxyResult.message}
                        {formProxyResult.masked_proxy && (
                          <span className="font-mono-code ml-2 text-muted">
                            via {formProxyResult.masked_proxy}
                          </span>
                        )}
                      </div>
                    )}
                  </div>

                  {!nexus && (
                    <>
                      {' '}
                      {/* Smart Auto-Detect Model Selector */}
                      <div className="space-y-2 rounded-xl border border-subtle bg-card p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <label className="font-medium text-secondary">{t('aiSet.modelName')} *</label>
                          <button
                            type="button"
                            onClick={() =>
                              void runDiscoverModels({
                                providerId: editing?.id,
                                pType: providerType,
                                bUrl: baseUrl,
                                key: apiKey,
                                pMode: proxyMode,
                                cProxy: customProxyUrl,
                                isEditing: Boolean(editing),
                                silentOnError: false,
                              })
                            }
                            disabled={discovering}
                            className="badge-accent flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-semibold transition hover:opacity-90 disabled:opacity-50"
                          >
                            <RefreshCw className={`h-3 w-3 ${discovering ? 'animate-spin' : ''}`} />
                            {discovering ? t('aiSet.fetchingModels') : t('aiSet.fetchModels')}
                          </button>
                        </div>

                        {/* Direct dropdown populated immediately after key detection */}
                        {discoveredModels.length > 0 && (
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between text-[11px] text-emerald-400">
                              <span>
                                {discoverInfo
                                  ? t('aiSet.fetchedOk', {
                                      n: discoverInfo.count,
                                      ms: discoverInfo.ms,
                                    })
                                  : t('aiSet.selectDetectedModel')}
                              </span>
                              <button
                                type="button"
                                onClick={() => setShowModelDetails((v) => !v)}
                                className="inline-flex items-center gap-1 text-[11px] text-accent hover:underline"
                              >
                                <Search className="h-3 w-3" />
                                {showModelDetails ? t('common.close') : t('common.search')}
                              </button>
                            </div>
                            <select
                              value={discoveredModels.some((m) => m.id === model) ? model : ''}
                              onChange={(e) => {
                                if (!e.target.value) return;
                                userPickedModelRef.current = true;
                                setModel(e.target.value);
                                const chosen = discoveredModels.find((m) => m.id === e.target.value);
                                if (!name.trim() && chosen) {
                                  setName(chosen.display_name || chosen.id);
                                }
                              }}
                              className="input-themed font-mono-code w-full rounded-xl px-3 py-2 text-xs font-medium"
                            >
                              {!discoveredModels.some((m) => m.id === model) && (
                                <option value="">— {t('aiSet.selectDetectedModel')} —</option>
                              )}
                              {discoveredModels.map((dm) => {
                                const ctxText = formatCtx(dm.input_token_limit);
                                return (
                                  <option key={dm.id} value={dm.id}>
                                    {dm.id}
                                    {dm.display_name && dm.display_name !== dm.id
                                      ? ` · ${dm.display_name}`
                                      : ''}
                                    {ctxText ? ` (${ctxText})` : ''}
                                  </option>
                                );
                              })}
                            </select>
                          </div>
                        )}

                        <input
                          required
                          value={model}
                          onChange={(e) => {
                            userPickedModelRef.current = true;
                            setModel(e.target.value);
                          }}
                          placeholder={QUICK_PRESETS[providerType][0]}
                          className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
                        />

                        {!discoverInfo && !discovering && !discoverError && (
                          <div className="text-[11px] text-muted">{t('aiSet.autoDetectHint')}</div>
                        )}

                        {/* Curated quick-pick chips */}
                        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                          <span className="text-[10px] text-muted">{t('aiSet.quickPresets')}</span>
                          {QUICK_PRESETS[providerType].map((preset) => (
                            <button
                              key={preset}
                              type="button"
                              onClick={() => {
                                userPickedModelRef.current = true;
                                setModel(preset);
                              }}
                              className={`font-mono-code rounded-md px-2 py-0.5 text-[10px] transition ${
                                model === preset
                                  ? 'badge-accent font-semibold'
                                  : 'hover-elevated border border-subtle bg-panel text-secondary'
                              }`}
                            >
                              {preset}
                            </button>
                          ))}
                        </div>

                        {discoverError && (
                          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-400">
                            {discoverError}
                          </div>
                        )}

                        {showModelDetails && discoveredModels.length > 0 && (
                          <div className="space-y-2 pt-1">
                            <div className="relative">
                              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3 w-3 -translate-y-1/2 text-muted" />
                              <input
                                value={modelSearch}
                                onChange={(e) => setModelSearch(e.target.value)}
                                placeholder={t('aiSet.filterModels', { n: discoveredModels.length })}
                                className="input-themed w-full rounded-lg py-1 pr-2.5 pl-7 text-[11px]"
                              />
                            </div>

                            <div className="max-h-44 space-y-1 overflow-y-auto rounded-xl border border-subtle bg-panel p-1.5">
                              {filteredDiscovered.map((dm) => {
                                const selected = model === dm.id;
                                const ctxText = formatCtx(dm.input_token_limit);
                                return (
                                  <button
                                    key={dm.id}
                                    type="button"
                                    onClick={() => {
                                      userPickedModelRef.current = true;
                                      setModel(dm.id);
                                      if (!name.trim()) setName(dm.display_name || dm.id);
                                    }}
                                    className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left transition ${
                                      selected ? 'badge-accent' : 'hover-elevated text-secondary'
                                    }`}
                                  >
                                    <div className="min-w-0 flex-1">
                                      <div className="font-mono-code truncate text-[11px] font-semibold text-primary">
                                        {dm.raw_name ?? dm.id}
                                      </div>
                                      {dm.display_name !== dm.id && (
                                        <div className="truncate text-[10px] text-muted">
                                          {dm.display_name}
                                        </div>
                                      )}
                                    </div>
                                    <div className="flex shrink-0 items-center gap-1.5">
                                      {ctxText && (
                                        <span className="font-mono-code rounded bg-elevated px-1.5 py-0.5 text-[10px] text-muted">
                                          {ctxText}
                                        </span>
                                      )}
                                      {selected && <Check className="h-3.5 w-3.5 text-accent" />}
                                    </div>
                                  </button>
                                );
                              })}
                            </div>
                          </div>
                        )}
                      </div>
                    </>
                  )}
                  <div className="flex items-center justify-between pt-1">
                    <label className="flex items-center gap-2 text-secondary">
                      <input
                        type="checkbox"
                        checked={isDefault}
                        onChange={(e) => setIsDefault(e.target.checked)}
                      />
                      {t('aiSet.setDefault')}
                    </label>

                    {editing?.has_custom_proxy && proxyMode !== 'custom' && (
                      <label className="flex items-center gap-1.5 text-[11px] text-muted">
                        <input
                          type="checkbox"
                          checked={clearCustomProxy}
                          onChange={(e) => setClearCustomProxy(e.target.checked)}
                        />
                        {t('aiSet.clearCustomProxy')}
                      </label>
                    )}
                  </div>

                  {providerError && (
                    <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-400">
                      {providerError}
                    </div>
                  )}

                  <div className="hub-save flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setShowForm(false)}
                      className="hover-elevated rounded-xl border border-subtle px-3.5 py-1.5 text-secondary"
                    >
                      {t('common.cancel')}
                    </button>
                    <button
                      type="submit"
                      disabled={
                        savingProvider ||
                        (nexus &&
                          (!!token?.error ||
                            discovering ||
                            !discoveredModels.some((m) => m.id === model)))
                      }
                      className="btn-accent rounded-xl px-4 py-1.5 font-semibold disabled:opacity-50"
                    >
                      {savingProvider
                        ? t('hostModal.saving')
                        : nexus
                          ? zh
                            ? '保存并切换'
                            : 'Save & switch'
                          : editing
                            ? t('aiSet.updateBtn')
                            : t('aiSet.saveBtn')}
                    </button>
                  </div>
                </form>
              )}

              <div className="hub-cards" hidden={showForm}>
                {providers.map((p) => {
                  const test = providerTests[p.id];
                  const isTesting = testingProviderId === p.id;
                  return (
                    <div key={p.id} className="hub-provider">
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-semibold text-primary">{p.name}</span>
                            <span
                              className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium uppercase ${
                                p.provider_type === 'gemini'
                                  ? 'badge-accent'
                                  : 'bg-emerald-500/15 text-emerald-400'
                              }`}
                            >
                              {p.provider_type === 'nexus' ? 'Nexus AI' : p.provider_type}
                            </span>
                            <span className="rounded-md bg-elevated px-1.5 py-0.5 text-[10px] text-secondary">
                              {p.proxy_mode === 'direct'
                                ? zh
                                  ? '直连'
                                  : 'Direct'
                                : p.proxy_mode === 'global'
                                  ? zh
                                    ? '跟随全局'
                                    : 'Global'
                                  : zh
                                    ? '独立代理'
                                    : 'Custom'}
                            </span>
                            {p.is_default && (
                              <span className="inline-flex items-center gap-1 rounded-md bg-purple-500/20 px-1.5 py-0.5 text-[10px] text-purple-400">
                                <CheckCircle2 className="h-3 w-3" />
                                {t('common.default')}
                              </span>
                            )}
                          </div>
                          <div className="font-mono-code mt-1 text-[11px] text-muted">
                            <strong>{p.model}</strong>
                            <br />
                            {p.base_url}
                          </div>
                          {p.proxy_mode === 'custom' && p.custom_proxy_masked && (
                            <div className="font-mono-code mt-0.5 text-[10px] text-amber-400">
                              {p.custom_proxy_masked}
                            </div>
                          )}
                        </div>

                        <div className="flex shrink-0 items-center gap-1">
                          <button
                            onClick={() => void handleTestProvider(p)}
                            disabled={isTesting}
                            className="hover-elevated flex items-center gap-1 rounded-lg border border-subtle bg-card px-2.5 py-1 text-[11px] text-accent disabled:opacity-50"
                          >
                            {isTesting ? (
                              <Activity className="h-3 w-3 animate-spin" />
                            ) : (
                              <PlugZap className="h-3 w-3" />
                            )}
                            {t('common.test')}
                          </button>
                          {p.provider_type === 'nexus' && (
                            <button
                              className="nx-use"
                              onClick={() => {
                                onSelect(p);
                                onClose();
                              }}
                            >
                              {zh ? '切换使用' : 'Use in chat'}
                            </button>
                          )}
                          <button
                            onClick={() => openEditProvider(p)}
                            className="hover-elevated rounded-lg p-1.5 text-muted hover:text-primary"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => void handleDeleteProvider(p)}
                            className="hover-elevated rounded-lg p-1.5 text-muted hover:text-rose-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      {test && (
                        <div
                          className={`mt-2.5 rounded-xl border px-2.5 py-1.5 text-[11px] ${
                            test.ok
                              ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-400'
                              : 'border-rose-500/35 bg-rose-500/10 text-rose-400'
                          }`}
                        >
                          <strong>{test.latency_ms}ms</strong> · {test.message}
                          {test.masked_proxy && (
                            <span className="font-mono-code ml-2 text-muted">({test.masked_proxy})</span>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}

                {providers.length === 0 && !showForm && (
                  <div className="rounded-2xl border border-dashed border-strong p-6 text-center text-muted">
                    {t('aiSet.emptyProviders')}
                  </div>
                )}
              </div>
              {!showForm && (
                <div className="hub-note">
                  <PlugZap />
                  <div>
                    <strong>
                      {zh ? '接入本地 OpenAI 兼容网关' : 'Connect a local OpenAI-compatible API'}
                    </strong>
                    <p>
                      {zh
                        ? '网关提供模型 API。确认后端能访问服务地址后，再测试模型列表。'
                        : 'Check that the backend can reach your model API before fetching models.'}
                    </p>
                    <button onClick={gateway}>{zh ? '使用本地网关示例' : 'Use gateway preset'} →</button>
                  </div>
                </div>
              )}
            </section>
          </div>
        </div>
      </div>
    </div>
  );
}
