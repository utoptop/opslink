import { redactTerminal } from '../components/TerminalContext';
import type {
  ActionProposalRecord,
  AiAssetDto,
  AiChatSessionRecord,
  AiHostPermissionEntry,
  AiPermissionMode,
  AiPermissionsResponse,
  AiProviderDto,
  AiRequestLogDto,
  AiSessionDetailResponse,
  AiSettingsResponse,
  AuditLogRecord,
  AuthStatus,
  BudgetPolicyDto,
  CapabilityState,
  ConnectivityTestResult,
  ContainerActionResponse,
  CopilotStatusResponse,
  CreateHostPayload,
  DiagSessionSnapshot,
  DiscoverModelsResponse,
  DockerAction,
  FleetHistoryResponse,
  FleetSummaryResponse,
  HostDto,
  HostSnapshot,
  ImageTaskDto,
  KnownHostRecord,
  LanAllowlistPolicy,
  McpServerDto,
  MemoryItem,
  ParsedSubscription,
  PromptTemplateDto,
  ProviderType,
  ProxyMode,
  RegisteredModelDto,
  ScenarioRouteDto,
  SftpListResponse,
  SftpReadResponse,
  SftpUploadResponse,
  SharedTerminalExcerpt,
  SharedTerminalMeta,
  SnippetRecord,
  TestHostResult,
  UnifiedToolDto,
  UpdateHostPayload,
  UpsertProviderPayload,
  UpsertSnippetPayload,
  UserPreferencesDto,
  VendorCatalogItem,
} from '../types';

export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function parseErrorResponse(res: Response): Promise<ApiError> {
  const text = await res.text();
  let data: Record<string, unknown> | undefined;
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      // plain text fallback
    }
  }
  const code = typeof data?.code === 'string' ? data.code : `HTTP_${res.status}`;
  // Non-JSON proxy pages may reflect credentials, headers, or internal paths.
  const msg =
    typeof data?.error === 'string' && data.error.length <= 4096
      ? redactTerminal(data.error)
      : `HTTP ${res.status}`;
  return new ApiError(res.status, code, msg, data?.details);
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    credentials: 'same-origin',
    cache: 'no-store',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (res.status === 204) {
    return undefined as T;
  }

  if (!res.ok) {
    throw await parseErrorResponse(res);
  }

  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export const api = {
  requestJson: <T,>(path: string) => request<T>(path, { cache: 'no-store' }),
  // Auth & Vault
  activity: () => request<void>('/auth/activity', { method: 'POST' }),
  authStatus: () => request<AuthStatus>('/auth/status'),
  lockVault: () => request<AuthStatus>('/auth/lock', { method: 'POST' }),
  logout: () => request<AuthStatus>('/auth/logout', { method: 'POST' }),

  // Hosts
  listHosts: () => request<HostDto[]>('/hosts'),
  createHost: (payload: CreateHostPayload) =>
    request<HostDto>('/hosts', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateHost: (id: string, payload: UpdateHostPayload) =>
    request<HostDto>(`/hosts/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteHost: (id: string) => request<void>(`/hosts/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testHost: (id: string) =>
    request<TestHostResult>(`/hosts/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    }),
  disconnectHost: (id: string) =>
    request<{ disconnected: boolean }>(`/hosts/${encodeURIComponent(id)}/disconnect`, {
      method: 'POST',
    }),
  trustHostKey: (id: string, algorithm: string, fingerprint: string) =>
    request<KnownHostRecord>(`/hosts/${encodeURIComponent(id)}/trust-key`, {
      method: 'POST',
      body: JSON.stringify({ algorithm, fingerprint }),
    }),
  clearKnownHost: (id: string) =>
    request<void>(`/hosts/${encodeURIComponent(id)}/known-host`, {
      method: 'DELETE',
    }),

  // Snippets
  listSnippets: () => request<SnippetRecord[]>('/snippets'),
  createSnippet: (payload: UpsertSnippetPayload) =>
    request<SnippetRecord>('/snippets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateSnippet: (id: string, payload: UpsertSnippetPayload) =>
    request<SnippetRecord>(`/snippets/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteSnippet: (id: string) => request<void>(`/snippets/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // SFTP
  sftpList: (hostId: string, path?: string) => {
    const qs = path ? `?path=${encodeURIComponent(path)}` : '';
    return request<SftpListResponse>(`/hosts/${encodeURIComponent(hostId)}/sftp/list${qs}`);
  },
  sftpRead: (hostId: string, path: string) =>
    request<SftpReadResponse>(
      `/hosts/${encodeURIComponent(hostId)}/sftp/read?path=${encodeURIComponent(path)}`,
    ),
  sftpWrite: (hostId: string, path: string, content: string) =>
    request<SftpUploadResponse>(`/hosts/${encodeURIComponent(hostId)}/sftp/write`, {
      method: 'PUT',
      body: JSON.stringify({ path, content }),
    }),
  sftpUpload: async (hostId: string, remotePath: string, file: File): Promise<SftpUploadResponse> => {
    const res = await fetch(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/sftp/upload?path=${encodeURIComponent(remotePath)}`,
      {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: file,
      },
    );
    if (!res.ok) {
      throw await parseErrorResponse(res);
    }
    return (await res.json()) as SftpUploadResponse;
  },
  sftpDownloadUrl: (hostId: string, path: string) =>
    `/api/v1/hosts/${encodeURIComponent(hostId)}/sftp/download?path=${encodeURIComponent(path)}`,
  sftpMkdir: (hostId: string, path: string) =>
    request<void>(`/hosts/${encodeURIComponent(hostId)}/sftp/mkdir`, {
      method: 'POST',
      body: JSON.stringify({ path }),
    }),
  sftpRename: (hostId: string, from: string, to: string) =>
    request<void>(`/hosts/${encodeURIComponent(hostId)}/sftp/rename`, {
      method: 'POST',
      body: JSON.stringify({ from, to }),
    }),
  sftpChmod: (hostId: string, path: string, mode: string) =>
    request<{ path: string; mode: string }>(`/hosts/${encodeURIComponent(hostId)}/sftp/chmod`, {
      method: 'POST',
      body: JSON.stringify({ path, mode }),
    }),
  sftpDelete: (hostId: string, path: string, recursive = false) =>
    request<void>(
      `/hosts/${encodeURIComponent(hostId)}/sftp/entry?path=${encodeURIComponent(path)}&recursive=${recursive}`,
      { method: 'DELETE' },
    ),

  // Monitor & Docker
  incidents: () => request<import('../components/Incidents').Incident[]>('/monitor/incidents'),
  fleetSummary: (hostIds?: string[], refresh: boolean | 'cached' = false, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    if (hostIds && hostIds.length > 0) qs.set('host_ids', hostIds.join(','));
    if (refresh) qs.set(refresh === 'cached' ? 'cached' : 'refresh', 'true');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<FleetSummaryResponse>(`/monitor/fleet${suffix}`, { signal, cache: 'no-store' });
  },
  fleetHistory: (range: string, hostIds?: string[], limit = 120, signal?: AbortSignal) => {
    const qs = new URLSearchParams({ range, limit: String(limit) });
    if (hostIds && hostIds.length > 0) qs.set('host_ids', hostIds.join(','));
    return request<FleetHistoryResponse>(`/monitor/fleet/history?${qs.toString()}`, {
      signal,
      cache: 'no-store',
    });
  },
  metricsLatest: (hostId: string) =>
    request<HostSnapshot>(`/hosts/${encodeURIComponent(hostId)}/metrics/latest`),
  metricsHistory: (hostId: string, limit = 120, range?: string, signal?: AbortSignal) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (range) qs.set('range', range);
    return request<HostSnapshot[]>(`/hosts/${encodeURIComponent(hostId)}/metrics/history?${qs.toString()}`, {
      signal,
      cache: 'no-store',
    });
  },
  dockerInspect: (hostId: string, containerId: string) =>
    request<unknown>(
      `/hosts/${encodeURIComponent(hostId)}/docker/containers/${encodeURIComponent(containerId)}/inspect`,
    ),
  dockerAction: (hostId: string, containerId: string, action: DockerAction, confirm: boolean) =>
    request<ContainerActionResponse>(
      `/hosts/${encodeURIComponent(hostId)}/docker/containers/${encodeURIComponent(containerId)}/action`,
      {
        method: 'POST',
        body: JSON.stringify({ action, confirm }),
      },
    ),

  // Phase 3: AI Settings, Proxy, Providers, Proposals & Audit Logs
  getAiSettings: () => request<AiSettingsResponse>('/ai/settings'),
  updateAiSettings: (payload: { global_proxy_url?: string; clear_global_proxy?: boolean }) =>
    request<AiSettingsResponse>('/ai/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  testProxy: (payload: {
    proxy_mode: ProxyMode;
    custom_proxy_url?: string;
    provider_id?: string;
    target_url?: string;
  }) =>
    request<ConnectivityTestResult>('/ai/proxy/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  parseProxySubscription: (payload: {
    input: string;
    fetch_proxy_mode?: ProxyMode;
    fetch_custom_proxy_url?: string;
  }) =>
    request<ParsedSubscription>('/ai/proxy/subscription', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listAiProviders: () => request<AiProviderDto[]>('/ai/providers'),
  createAiProvider: (payload: UpsertProviderPayload) =>
    request<AiProviderDto>('/ai/providers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAiProvider: (id: string, payload: UpsertProviderPayload) =>
    request<AiProviderDto>(`/ai/providers/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteAiProvider: (id: string) =>
    request<void>(`/ai/providers/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testAiProvider: (id: string) =>
    request<ConnectivityTestResult>(`/ai/providers/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    }),
  discoverModels: (payload: {
    provider_id?: string;
    provider_type: ProviderType;
    base_url?: string;
    api_key?: string;
    proxy_mode: ProxyMode;
    custom_proxy_url?: string;
  }) =>
    request<DiscoverModelsResponse>('/ai/models/discover', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listAiSessions: () => request<AiChatSessionRecord[]>('/ai/sessions'),
  createAiSession: (payload: {
    title?: string;
    scope_mode?: string;
    host_ids?: string[];
    provider_id?: string;
    model?: string;
    watch_enabled?: boolean;
    watch_interval_secs?: number;
  }) =>
    request<AiChatSessionRecord>('/ai/sessions', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getAiSession: (id: string) => request<AiSessionDetailResponse>(`/ai/sessions/${encodeURIComponent(id)}`),
  updateAiSession: (
    id: string,
    payload: {
      title?: string;
      scope_mode?: string;
      host_ids?: string[];
      provider_id?: string;
      model?: string;
      watch_enabled?: boolean;
      watch_interval_secs?: number;
    },
  ) =>
    request<AiChatSessionRecord>(`/ai/sessions/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteAiSession: (id: string) =>
    request<void>(`/ai/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listProposals: (hostId?: string, limit = 50) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (hostId) qs.set('host_id', hostId);
    return request<ActionProposalRecord[]>(`/ai/proposals?${qs.toString()}`);
  },
  rejectProposal: (id: string) =>
    request<ActionProposalRecord>(`/ai/proposals/${encodeURIComponent(id)}/reject`, {
      method: 'POST',
    }),
  listAuditLogs: (hostId?: string, limit = 100) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (hostId) qs.set('host_id', hostId);
    return request<AuditLogRecord[]>(`/audit?${qs.toString()}`);
  },
  listAiPermissions: (username?: string) => {
    const qs = new URLSearchParams();
    if (username) qs.set('username', username);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<AiPermissionsResponse>(`/ai/permissions${suffix}`);
  },
  setAiPermission: (payload: { username?: string; host_id: string; mode: AiPermissionMode }) =>
    request<{ permission: AiHostPermissionEntry }>('/ai/permissions', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  copilotStatus: (hostIds: string[], sessionId?: string) => {
    const qs = new URLSearchParams();
    if (hostIds.length > 0) qs.set('host_ids', hostIds.join(','));
    if (sessionId) qs.set('session_id', sessionId);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<CopilotStatusResponse>(`/ai/copilot/status${suffix}`);
  },
  closeDiagSession: (sessionId: string) =>
    request<{ session: DiagSessionSnapshot }>(`/ai/ssh-sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
    }),
  listSharedTerminals: (hostId?: string) => {
    const qs = hostId ? `?host_id=${encodeURIComponent(hostId)}` : '';
    return request<{ terminals: SharedTerminalMeta[] }>(`/terminals/shared${qs}`);
  },
  setTerminalShare: (terminalId: string, enabled: boolean) =>
    request<{ terminal: SharedTerminalMeta }>(`/terminals/${encodeURIComponent(terminalId)}/share`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),
  setTerminalControl: (terminalId: string, enabled: boolean) =>
    request<{ terminal: SharedTerminalMeta }>(`/terminals/${encodeURIComponent(terminalId)}/control`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),
  sendTerminalInput: (terminalId: string, command: string, execute = true) =>
    request<{ ok: boolean; terminal: SharedTerminalMeta }>(
      `/terminals/${encodeURIComponent(terminalId)}/send`,
      {
        method: 'POST',
        body: JSON.stringify({ data: command, execute }),
      },
    ),
  getTerminalTail: (terminalId: string, tailLines = 150) =>
    request<{ terminal: SharedTerminalExcerpt }>(
      `/terminals/${encodeURIComponent(terminalId)}/tail?lines=${tailLines}`,
    ),

  // --- OpsLink AI Copilot 2.0 Gateway ---
  getAiCatalog: () =>
    request<{
      providers: VendorCatalogItem[];
      capabilities: string[];
      scenarios: Array<{ id: string; zh: string; en: string }>;
      strategies: string[];
    }>('/ai/gateway/catalog'),
  listRegisteredModels: (providerId?: string) => {
    const qs = providerId ? `?provider_id=${encodeURIComponent(providerId)}` : '';
    return request<{ models: RegisteredModelDto[] }>(`/ai/models${qs}`);
  },
  upsertModel: (payload: {
    provider_id: string;
    model_id: string;
    display_name?: string;
    description?: string;
    context_window?: number;
    max_output_tokens?: number;
    supported_image_sizes?: string[];
    enabled?: boolean;
    priority?: number;
    is_default?: boolean;
    starred?: boolean;
  }) =>
    request<{ id: string; ok: boolean }>('/ai/models', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  overrideModelCapabilities: (modelPk: string, capabilities: Record<string, CapabilityState>) =>
    request<{ ok: boolean }>(`/ai/models/${encodeURIComponent(modelPk)}/capabilities`, {
      method: 'PUT',
      body: JSON.stringify({ capabilities }),
    }),
  setModelPrice: (
    modelPk: string,
    payload: {
      input_price: number;
      output_price: number;
      cached_input_price?: number;
      image_price?: number;
      audio_price?: number;
      video_price?: number;
      currency?: string;
    },
  ) =>
    request<{ price: unknown }>(`/ai/models/${encodeURIComponent(modelPk)}/pricing`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  syncProviderModels: (providerId: string) =>
    request<{ ok: boolean; provider_id: string; synced_count: number; verified_at: string }>(
      `/ai/providers/${encodeURIComponent(providerId)}/sync-models`,
      { method: 'POST' },
    ),
  uploadAiAsset: async (file: File, sessionId?: string): Promise<AiAssetDto> => {
    const dataUrl = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result ?? ''));
      reader.onerror = () => reject(new Error('Failed to read file'));
      reader.readAsDataURL(file);
    });
    const res = await request<{ asset: AiAssetDto; text_preview?: string | null }>('/ai/assets', {
      method: 'POST',
      body: JSON.stringify({
        name: file.name,
        mime_type: file.type || 'application/octet-stream',
        data_base64: dataUrl,
        session_id: sessionId,
      }),
    });
    return res.asset;
  },
  listAiAssets: (kind?: string, limit = 60) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (kind) qs.set('kind', kind);
    return request<{ assets: AiAssetDto[] }>(`/ai/assets?${qs.toString()}`);
  },
  deleteAiAsset: (assetId: string) =>
    request<void>(`/ai/assets/${encodeURIComponent(assetId)}`, { method: 'DELETE' }),
  createImageTask: (payload: {
    provider_id: string;
    model_id?: string;
    session_id?: string;
    task_kind?: 'text_to_image' | 'image_to_image' | 'image_edit';
    prompt: string;
    size?: string;
    aspect_ratio?: string;
    count?: number;
    quality?: string;
    output_format?: string;
    background?: string;
    style?: string;
    seed?: number;
    source_asset_ids?: string[];
    sync_wait?: boolean;
  }) =>
    request<{ task: ImageTaskDto }>('/ai/images/tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listImageTasks: (limit = 40) => request<{ tasks: ImageTaskDto[] }>(`/ai/images/tasks?limit=${limit}`),
  getImageTask: (taskId: string) =>
    request<{ task: ImageTaskDto }>(`/ai/images/tasks/${encodeURIComponent(taskId)}`),
  cancelImageTask: (taskId: string) =>
    request<{ task: ImageTaskDto }>(`/ai/images/tasks/${encodeURIComponent(taskId)}/cancel`, {
      method: 'POST',
    }),
  listBudgetPolicies: () => request<{ policies: BudgetPolicyDto[] }>('/ai/budgets'),
  upsertBudgetPolicy: (payload: {
    scope: string;
    scope_id?: string;
    max_input_tokens?: number | null;
    max_output_tokens?: number | null;
    max_total_tokens?: number | null;
    max_cost?: number | null;
    currency?: string;
    max_rounds?: number | null;
    max_tool_calls?: number | null;
    max_active_secs?: number | null;
    warn_thresholds?: number[];
    enabled?: boolean;
  }) =>
    request<{ policy: BudgetPolicyDto }>('/ai/budgets', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  listScenarioRoutes: () =>
    request<{
      routes: ScenarioRouteDto[];
      scenarios: Array<{ id: string; zh: string; en: string }>;
      strategies: string[];
    }>('/ai/routing/scenarios'),
  upsertScenarioRoute: (payload: {
    scenario: string;
    strategy: string;
    primary_provider_id?: string | null;
    primary_model_id?: string | null;
    fallbacks?: Array<{ provider_id: string; model_id: string }>;
    allow_cross_provider?: boolean;
    sensitivity_max?: string;
  }) =>
    request<{ route: ScenarioRouteDto }>('/ai/routing/scenarios', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  listUnifiedTools: () => request<{ tools: UnifiedToolDto[] }>('/ai/tools'),
  listMcpServers: () => request<{ servers: McpServerDto[] }>('/ai/mcp/servers'),
  createMcpServer: (payload: {
    name: string;
    transport?: string;
    base_url: string;
    headers?: Record<string, string>;
    enabled?: boolean;
    allowlisted_tools?: string[];
    timeout_secs?: number;
    risk_level?: string;
  }) =>
    request<{ server: McpServerDto }>('/ai/mcp/servers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  testMcpServer: (id: string) =>
    request<{ ok: boolean; discovered_tools?: number; tools?: unknown[]; error?: string }>(
      `/ai/mcp/servers/${encodeURIComponent(id)}/test`,
      { method: 'POST' },
    ),
  deleteMcpServer: (id: string) =>
    request<void>(`/ai/mcp/servers/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listPromptTemplates: () => request<{ prompts: PromptTemplateDto[] }>('/ai/prompts'),
  upsertPromptTemplate: (payload: {
    slug: string;
    name: string;
    category: string;
    content: string;
    variables?: string[];
    enabled?: boolean;
  }) =>
    request<{ prompt: PromptTemplateDto }>('/ai/prompts', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  restorePromptVersion: (id: string) =>
    request<{ restored: boolean }>(`/ai/prompts/${encodeURIComponent(id)}/restore`, {
      method: 'POST',
    }),
  getUserPreferences: () => request<{ preferences: UserPreferencesDto }>('/ai/preferences'),
  saveUserPreferences: (payload: {
    preferred_provider_id?: string;
    preferred_model_id?: string;
    language?: string;
    currency?: string;
    memory_enabled?: boolean;
    memory_items?: MemoryItem[];
    custom_settings?: Record<string, unknown>;
  }) =>
    request<{ preferences: UserPreferencesDto }>('/ai/preferences', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  getLanAllowlist: () => request<{ policy: LanAllowlistPolicy }>('/ai/security/lan-allowlist'),
  saveLanAllowlist: (entries: string[]) =>
    request<{ policy: LanAllowlistPolicy }>('/ai/security/lan-allowlist', {
      method: 'PUT',
      body: JSON.stringify({ entries }),
    }),
  listAiRequestLogs: (limit = 100) => request<{ logs: AiRequestLogDto[] }>(`/ai/request-logs?limit=${limit}`),
  compactAiSession: (sessionId: string) =>
    request<{ ok: boolean; compacted_messages: number; remaining_messages: number }>(
      `/ai/sessions/${encodeURIComponent(sessionId)}/compact`,
      { method: 'POST' },
    ),
  branchAiSession: (sessionId: string, fromMessageId?: string, title?: string) =>
    request<{ session_id: string; copied_messages: number; created_at: string }>(
      `/ai/sessions/${encodeURIComponent(sessionId)}/branch`,
      {
        method: 'POST',
        body: JSON.stringify({ from_message_id: fromMessageId, title }),
      },
    ),
};

export async function streamSsePost(
  path: string,
  body: unknown | undefined,
  onEvent: (event: Record<string, unknown>) => void,
  signal?: AbortSignal,
  confirmation?: string,
): Promise<void> {
  const res = await fetch(`/api/v1${path}`, {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: confirmation
      ? { 'X-OpsLink-Confirm': confirmation }
      : body !== undefined
        ? { 'Content-Type': 'application/json' }
        : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });

  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  if (!res.body) {
    return;
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  while (true) {
    const { done, value } = await reader.read();
    buffer += done ? decoder.decode() + '\n' : decoder.decode(value, { stream: true });

    let newlineIdx = buffer.indexOf('\n');
    while (newlineIdx !== -1) {
      const line = buffer.slice(0, newlineIdx).trim();
      buffer = buffer.slice(newlineIdx + 1);
      if (line.startsWith('data:')) {
        const raw = line.slice(5).trim();
        if (raw) {
          try {
            onEvent(JSON.parse(raw) as Record<string, unknown>);
          } catch {
            // ignore non-JSON keepalive
          }
        }
      }
      newlineIdx = buffer.indexOf('\n');
    }
    if (done) break;
    if (buffer.length > 4 * 1024 * 1024) {
      await reader.cancel();
      throw new ApiError(413, 'EVENT_TOO_LARGE', 'Event exceeds maximum size.');
    }
  }
}

function wsOrigin(): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}`;
}

export function buildTerminalWsUrl(
  hostId: string, cols: number, rows: number, resume?: { id: string; offset: number },
): string {
  const query = new URLSearchParams({ cols: String(cols), rows: String(rows), resumable: 'true' });
  if (resume) {
    query.set('resume_id', resume.id);
    query.set('offset', String(resume.offset));
  }
  return `${wsOrigin()}/api/v1/ws/terminal/${encodeURIComponent(hostId)}?${query}`;
}

export function buildMonitorWsUrl(hostId: string): string {
  return `${wsOrigin()}/api/v1/ws/monitor/${encodeURIComponent(hostId)}`;
}

export function buildDockerLogsWsUrl(hostId: string, containerId: string, tail = 200): string {
  return `${wsOrigin()}/api/v1/ws/docker/${encodeURIComponent(hostId)}/logs/${encodeURIComponent(containerId)}?tail=${tail}`;
}
