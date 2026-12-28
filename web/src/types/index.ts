export interface AuthStatus {
  workspace_only?: boolean;
  initialized: boolean;
  providers?: { google: boolean; github: boolean };
  sso_locked?: boolean;
  sso_pending?: boolean;
  login_pending?: boolean;
  login_cache_secs?: number;
  managed: boolean;
  migration?: boolean;
  role?: 'admin' | 'viewer' | 'approver';
  username?: string;
  site_key?: string;
  require_totp?: boolean;
  authenticated: boolean;
  vault_unlocked: boolean;
  idle_timeout_secs: number;
  seconds_until_auto_lock: number | null;
}

export type AuthType = 'password' | 'private_key';

export interface KnownHostRecord {
  hostname: string;
  port: number;
  algorithm: string;
  fingerprint: string;
  first_seen_at: string;
  last_seen_at: string;
}

export interface HostDto {
  id: string;
  name: string;
  hostname: string;
  port: number;
  username: string;
  auth_type: AuthType;
  has_password: boolean;
  has_private_key: boolean;
  has_passphrase: boolean;
  jump_host_id: string | null;
  tags: string[];
  notes: string;
  known_host: KnownHostRecord | null;
  connected: boolean;
  active_channels: number;
  created_at: string;
  updated_at: string;
}

export interface CreateHostPayload {
  name: string;
  hostname: string;
  port: number;
  username: string;
  auth_type: AuthType;
  password?: string;
  private_key?: string;
  passphrase?: string;
  jump_host_id?: string | null;
  tags: string[];
  notes: string;
}

export interface UpdateHostPayload extends CreateHostPayload {
  clear_passphrase?: boolean;
}

export interface TestHostResult {
  ok: boolean;
  latency_ms: number;
  algorithm: string;
  fingerprint: string;
  remote_uname: string;
  active_channels: number;
}

export interface HostKeyMismatchDetails {
  host_id: string;
  hostname: string;
  port: number;
  expected_algorithm: string;
  expected_fingerprint: string;
  presented_algorithm: string;
  presented_fingerprint: string;
}

export interface SnippetRecord {
  id: string;
  name: string;
  command: string;
  description: string;
  tags: string[];
  created_at: string;
  updated_at: string;
}

export interface UpsertSnippetPayload {
  name: string;
  command: string;
  description: string;
  tags: string[];
}

export type SplitLayout = 'single' | 'vertical' | 'horizontal';
export type WorkspaceMode =
  | 'overview'
  | 'hosts'
  | 'terminal'
  | 'sftp'
  | 'monitor'
  | 'ai'
  | 'ai_admin'
  | 'access'
  | 'workspaces'
  | 'approvals'
  | 'ops'
  | 'compose'
  | 'projects'
  | 'github'
  | 'users';

export interface TerminalTab {
  id: string;
  hostId: string;
  title: string;
  subtitle: string;
  pane: 0 | 1;
  reconnectKey: number;
}

// --- Phase 2: SFTP ---

export interface SftpEntry {
  name: string;
  path: string;
  kind: 'dir' | 'file' | 'symlink' | 'other';
  size: number;
  permissions: number;
  permissions_octal: string;
  permissions_rwx: string;
  uid: number | null;
  gid: number | null;
  modified_at: string | null;
}

export interface SftpListResponse {
  cwd: string;
  entries: SftpEntry[];
}

export interface SftpReadResponse {
  path: string;
  content: string;
  size: number;
  permissions_octal: string;
  modified_at: string | null;
}

export interface SftpUploadResponse {
  path: string;
  bytes_written: number;
}

// --- Phase 2: Agentless Monitoring & Docker ---

export interface DiskMount {
  filesystem: string;
  mount_point: string;
  total_kb: number;
  used_kb: number;
  available_kb: number;
  used_percent: number;
}

export interface NetInterfaceMetric {
  interface: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_bytes_per_sec: number | null;
  tx_bytes_per_sec: number | null;
}

export interface ListeningPort {
  proto: string;
  local_addr: string;
  process: string;
}

export interface ContainerInfo {
  id: string;
  short_id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: string;
  created_at: string;
  cpu_percent: string | null;
  mem_usage: string | null;
  mem_percent: string | null;
  net_io: string | null;
  block_io: string | null;
  pids: string | null;
}

export interface HostSnapshot {
  unavailable?: Record<string, string>;
  temperature_c?: number | null;
  disk_read_bps?: number | null;
  disk_write_bps?: number | null;
  host_id: string;
  sampled_at: string;
  os_info: string;
  uptime_secs: number | null;
  cpu_cores: number | null;
  cpu_percent: number | null;
  load1: number | null;
  load5: number | null;
  load15: number | null;
  mem_total_kb: number;
  mem_available_kb: number;
  mem_used_kb: number;
  mem_used_percent: number;
  swap_total_kb: number | null;
  swap_used_kb: number | null;
  swap_used_percent: number | null;
  disks: DiskMount[];
  networks: NetInterfaceMetric[];
  net_rx_bps: number | null;
  net_tx_bps: number | null;
  ports: ListeningPort[];
  docker_available: boolean;
  docker_status?:
    | 'unknown'
    | 'unsupported'
    | 'not_installed'
    | 'socket_missing'
    | 'permission_denied'
    | 'daemon_unreachable'
    | 'connection_failed'
    | 'empty'
    | 'connected'
    | 'available';
  docker_error: string | null;
  containers: ContainerInfo[];
}

export type DockerAction = 'start' | 'stop' | 'restart';

export interface ContainerActionResponse {
  ok: boolean;
  container_id: string;
  action: DockerAction;
  stdout: string;
  stderr: string;
}

// --- Phase 3: AI Providers, Proxy, L1 Proposals & Audit Logs ---

export type ProviderType =
  | 'gemini'
  | 'openai'
  | 'anthropic'
  | 'deepseek'
  | 'openai_compatible'
  | 'nexus'
  | 'ollama'
  | 'qwen'
  | 'glm'
  | 'moonshot'
  | 'volcengine'
  | 'xai'
  | 'mistral'
  | 'openrouter'
  | 'azure_openai'
  | 'aws_bedrock'
  | 'lm_studio'
  | 'vllm'
  | 'siliconflow'
  | 'new_api'
  | 'one_api';
export type ProxyMode = 'direct' | 'global' | 'custom';

export interface AiSettingsResponse {
  has_global_proxy: boolean;
  global_proxy_masked: string | null;
  updated_at: string | null;
}

export interface AiProviderDto {
  id: string;
  name: string;
  provider_type: ProviderType;
  base_url: string;
  model: string;
  has_api_key: boolean;
  proxy_mode: ProxyMode;
  has_custom_proxy: boolean;
  custom_proxy_masked: string | null;
  is_default: boolean;
  has_custom_headers?: boolean;
  api_version?: string | null;
  organization_id?: string | null;
  project_id?: string | null;
  region?: string | null;
  timeout_secs?: number;
  max_retries?: number;
  concurrency_limit?: number;
  rate_limit_rpm?: number;
  enabled?: boolean;
  last_verified_at?: string | null;
  last_error?: string | null;
  created_at: string;
  updated_at: string;
}

export interface UpsertProviderPayload {
  name: string;
  provider_type: ProviderType;
  base_url?: string;
  model: string;
  api_key?: string;
  proxy_mode: ProxyMode;
  custom_proxy_url?: string;
  clear_custom_proxy?: boolean;
  is_default: boolean;
  custom_headers?: Record<string, string>;
  clear_custom_headers?: boolean;
  api_version?: string;
  organization_id?: string;
  project_id?: string;
  region?: string;
  timeout_secs?: number;
  max_retries?: number;
  concurrency_limit?: number;
  rate_limit_rpm?: number;
  enabled?: boolean;
}

export interface ConnectivityTestResult {
  ok: boolean;
  latency_ms: number;
  status_code: number | null;
  target_url: string;
  proxy_mode: ProxyMode;
  masked_proxy: string | null;
  message: string;
}

export interface DiscoveredModel {
  nexus?: {
    native_protocol?: string;
    display_name?: string;
    native_routes?: Record<string, string>;
    native_endpoint?: string;
    unified_routes?: string[];
    supported_endpoints?: string[] | 'unknown';
    capabilities?: Record<string, unknown>;
    pricing?: Record<string, unknown>;
  };
  id: string;
  raw_name?: string;
  display_name: string;
  description?: string;
  input_token_limit?: number;
  output_token_limit?: number;
  created?: number;
}

export interface DiscoverModelsResponse {
  ok: boolean;
  latency_ms: number;
  proxy_mode: ProxyMode;
  masked_proxy: string | null;
  models: DiscoveredModel[];
  recommended: string | null;
}

export interface ParsedSubscriptionNode {
  name: string;
  method: string;
  host: string;
  port: number;
  masked_uri: string;
  ss_uri: string;
  supported: boolean;
  unsupported_reason?: string;
}

export interface ParsedSubscription {
  format: string;
  nodes: ParsedSubscriptionNode[];
  skipped_non_ss: number;
}

export type ActionKind = 'shell_command' | 'config_patch' | 'docker_action' | 'sysctl_tune';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type ProposalStatus =
  | 'pending'
  | 'approved'
  | 'executing'
  | 'succeeded'
  | 'failed'
  | 'rejected'
  | 'expired'
  | 'cancelled'
  | 'unknown';

export interface ActionProposalRecord {
  expires?: number;
  task_status?: string;
  payload_hash?: string;
  task_id?: string;
  step?: number;
  id: string;
  host_id: string;
  provider_id: string | null;
  title: string;
  reason: string;
  action_kind: ActionKind;
  command: string;
  target_path: string | null;
  config_diff: string | null;
  new_file_content: string | null;
  risk_level: RiskLevel;
  rollback_plan: string;
  status: ProposalStatus;
  exit_code: number | null;
  output_log: string;
  created_at: string;
  decided_at: string | null;
  completed_at: string | null;
}

export interface AuditLogRecord {
  id: number;
  timestamp: string;
  category: string;
  host_id: string | null;
  host_name: string | null;
  action: string;
  summary: string;
  status: string;
  details_json: string;
}

// --- Persistent AI Sessions & Multi-Host Fleet Summary ---

export interface AiChatSessionRecord {
  id: string;
  title: string;
  scope_mode: 'single' | 'multi' | 'all' | string;
  host_ids: string[];
  provider_id: string | null;
  model: string | null;
  watch_enabled: boolean;
  watch_interval_secs: number;
  message_count: number;
  last_message_preview: string | null;
  created_at: string;
  updated_at: string;
}

export interface PersistedToolTrace {
  evidence_id?: string;
  call_id: string;
  name: string;
  arguments: unknown;
  status: 'running' | 'pending' | 'ok' | 'failed';
  preview?: string;
}

export interface ChatFile {
  id: string;
  name: string;
  mime: string;
  size: number;
  data?: string;
}

export interface AiChatMessageRecord {
  attachments?: ChatFile[];
  id: string;
  session_id: string;
  role: 'user' | 'assistant';
  content: string;
  tools: PersistedToolTrace[];
  proposal_ids: string[];
  error: string | null;
  model: string | null;
  created_at: string;
}

export interface AiSessionDetailResponse {
  running: boolean;
  session: AiChatSessionRecord;
  messages: AiChatMessageRecord[];
}

export interface FleetAlert {
  severity: 'warning' | 'critical' | string;
  host_id: string;
  host_name: string;
  message: string;
}

export interface FleetHostSummary {
  sampled_at?: string | null;
  age_secs?: number | null;
  stale_after_secs?: number;
  freshness?: 'missing' | 'fresh' | 'stale';
  collection_status?:
    'online' | 'offline' | 'ssh_unreachable' | 'collection_failed' | 'stale' | 'unknown' | 'vault_locked';
  error_reason?: string | null;
  collection_ms?: number | null;
  host_id: string;
  name: string;
  hostname: string;
  port: number;
  tags: string[];
  connected: boolean;
  snapshot: HostSnapshot | null;
  error: string | null;
}

export interface FleetSummaryResponse {
  stale_after_secs?: number;
  sampled_at: string;
  total_hosts: number;
  online_hosts: number;
  avg_cpu_percent: number | null;
  max_cpu_percent: number | null;
  total_mem_kb: number;
  used_mem_kb: number;
  mem_used_percent: number;
  max_disk_percent: number;
  containers_running: number;
  containers_total: number;
  alerts: FleetAlert[];
  hosts: FleetHostSummary[];
}

export type TimeRangeKey = 'live' | '15m' | '1h' | '6h' | '24h' | '7d' | '14d' | '30d';

export interface ContainerMemPoint {
  id: string;
  name: string;
  state: string;
  mem_mib: number | null;
  mem_limit_mib: number | null;
  mem_percent: number | null;
  cpu_percent: number | null;
}

export interface FleetHistoryPoint {
  sampled_at: string;
  cpu_percent: number | null;
  mem_used_percent: number;
  mem_used_kb: number;
  mem_total_kb: number;
  net_rx_bps: number | null;
  net_tx_bps: number | null;
  disk_max_percent: number | null;
  containers: ContainerMemPoint[];
}

export interface FleetHostHistory {
  host_id: string;
  name: string;
  hostname: string;
  connected: boolean;
  points: FleetHistoryPoint[];
}

export interface FleetHistoryResponse {
  range: string;
  generated_at: string;
  hosts: FleetHostHistory[];
}

// --- AI Copilot Permissions, Controlled SSH Diagnostic Sessions & Collaborative Terminals ---

export type AiPermissionMode = 'basic_monitor' | 'deep_diagnostic' | 'collab_terminal' | 'turbo';

export interface AiHostPermissionEntry {
  username: string;
  host_id: string;
  host_name: string | null;
  mode: AiPermissionMode;
  inherited_default: boolean;
  updated_by: string | null;
  updated_at: string | null;
}

export interface AiPermissionsResponse {
  current_user: string;
  current_role: string;
  modes: Array<{ id: AiPermissionMode; label_zh: string; label_en: string }>;
  permissions: AiHostPermissionEntry[];
}

export interface CopilotHostStatus {
  host_id: string;
  host_name: string;
  hostname: string;
  port: number;
  ssh_connected: boolean;
  ssh_active_channels: number;
  permission_mode: AiPermissionMode;
  permission_label_zh: string;
  inherited_default: boolean;
  shared_terminals_count: number;
}

export interface DiagSessionSnapshot {
  session_id: string;
  host_id: string;
  host_name: string;
  ai_session_id: string;
  purpose: string;
  state: 'open' | 'closed' | 'expired' | 'cancelled';
  created_at: string;
  last_active_at: string;
  expires_at: string;
  remaining_secs: number;
  command_count: number;
  in_flight: number;
  ssh_connected: boolean;
  ssh_active_channels: number;
  ssh_fingerprint_prefix: string;
}

export interface SharedTerminalMeta {
  terminal_id: string;
  host_id: string;
  host_name: string;
  shared: boolean;
  control_enabled: boolean;
  shared_since: string | null;
  last_output_at: string | null;
  buffered_lines: number;
  buffered_bytes: number;
}

export interface SharedTerminalExcerpt {
  terminal_id: string;
  host_id: string;
  host_name: string;
  control_enabled: boolean;
  shared_since: string | null;
  last_output_at: string | null;
  total_buffered_lines: number;
  returned_lines: number;
  output_redacted: string;
  read_only_notice: string;
}

// --- OpsLink AI Copilot 2.0 Gateway Types ---

export type CapabilityState = 'supported' | 'unsupported' | 'unknown';
export type CapabilitySource = 'manual_override' | 'provider_metadata' | 'verified_probe' | 'builtin_catalog';

export interface ResolvedCapability {
  state: CapabilityState;
  source: CapabilitySource;
}

export interface VendorCatalogItem {
  id: ProviderType;
  name: string;
  name_zh: string;
  tier: number;
  protocol: string;
  status: string;
  default_base_url: string;
  requires_api_key: boolean;
  requires_lan_allowlist: boolean;
  supports_image_generation: boolean;
  supports_custom_headers: boolean;
  icon: string;
  sample_models: string[];
}

export interface ModelPriceSnapshot {
  id: string;
  model_pk: string;
  version: number;
  input_price: number;
  output_price: number;
  cached_input_price: number | null;
  image_price: number | null;
  audio_price: number | null;
  video_price: number | null;
  currency: string;
  effective_from: string;
}

export interface RegisteredModelDto {
  id: string;
  provider_id: string;
  provider_name: string;
  provider_type: ProviderType;
  model_id: string;
  display_name: string;
  description: string;
  context_window: number | null;
  max_output_tokens: number | null;
  max_image_count: number | null;
  max_upload_size: number | null;
  supported_mime_types: string[];
  supported_image_sizes: string[];
  supported_parameters: Record<string, unknown>;
  enabled: boolean;
  priority: number;
  is_default: boolean;
  starred: boolean;
  last_verified_at: string | null;
  capabilities: Record<string, ResolvedCapability>;
  price: ModelPriceSnapshot | null;
}

export interface AiAssetDto {
  id: string;
  owner: string;
  session_id: string | null;
  message_id: string | null;
  kind: string;
  name: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  storage_backend: string;
  width: number | null;
  height: number | null;
  metadata: Record<string, unknown>;
  download_url: string;
  created_at: string;
}

export interface ImageTaskDto {
  id: string;
  owner: string;
  session_id: string | null;
  provider_id: string;
  model_id: string;
  task_kind: 'text_to_image' | 'image_to_image' | 'image_edit' | string;
  prompt: string;
  revised_prompt: string | null;
  params: Record<string, unknown>;
  source_asset_ids: string[];
  result_asset_ids: string[];
  assets: AiAssetDto[];
  status: 'pending' | 'running' | 'succeeded' | 'failed' | 'cancelled' | string;
  error_code: string | null;
  error_message: string | null;
  cost: number | null;
  currency: string;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface BudgetPolicyDto {
  id: string;
  scope: string;
  scope_id: string;
  max_input_tokens: number | null;
  max_output_tokens: number | null;
  max_total_tokens: number | null;
  max_cost: number | null;
  currency: string;
  max_rounds: number | null;
  max_tool_calls: number | null;
  max_active_secs: number | null;
  warn_thresholds: number[];
  enabled: boolean;
  updated_by: string | null;
  updated_at: string;
}

export interface BudgetAlertDto {
  scope: string;
  scope_id: string;
  metric: string;
  used: number;
  limit: number;
  percent: number;
  threshold_hit: number;
  currency?: string | null;
}

export interface StructuredGatewayError {
  code: string;
  message: string;
  scope?: string | null;
  metric?: string | null;
  used?: number | null;
  limit?: number | null;
  remaining?: number | null;
  currency?: string | null;
  resettable?: boolean;
  reset_at?: string | null;
  settings_path?: string;
  admin_hint?: string;
}

export interface ScenarioRouteDto {
  scenario: string;
  strategy: string;
  primary_provider_id: string | null;
  primary_model_id: string | null;
  fallbacks: Array<{ provider_id: string; model_id: string }>;
  allow_cross_provider: boolean;
  sensitivity_max: string;
  updated_by: string | null;
  updated_at: string | null;
}

export interface McpServerDto {
  id: string;
  name: string;
  transport: string;
  base_url: string;
  has_headers: boolean;
  enabled: boolean;
  allowlisted_tools: string[];
  timeout_secs: number;
  risk_level: string;
  last_tested_at: string | null;
  last_status: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface UnifiedToolDto {
  id: string;
  name: string;
  module: string;
  description: string;
  risk_level: string;
  approval_policy: string;
  required_mode: string;
  readonly: boolean;
  parallel_safe: boolean;
  timeout_secs: number;
  max_calls: number;
  max_output_bytes: number;
  enabled: boolean;
  source: string;
  mcp_server_id: string | null;
}

export interface PromptTemplateDto {
  id: string;
  slug: string;
  name: string;
  category: string;
  content: string;
  variables: string[];
  version: number;
  is_active: boolean;
  enabled: boolean;
  updated_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface MemoryItem {
  id: string;
  key: string;
  value: string;
  updated_at: string;
}

export interface UserPreferencesDto {
  username: string;
  preferred_provider_id: string | null;
  preferred_model_id: string | null;
  language: string;
  currency: string;
  memory_enabled: boolean;
  memory_items: MemoryItem[];
  custom_settings: Record<string, unknown>;
  updated_at: string;
}

export interface AiRequestLogDto {
  id: string;
  trace_id: string;
  task_id: string | null;
  session_id: string | null;
  actor: string;
  provider_id: string | null;
  provider_type: string;
  model_id: string;
  operation: string;
  status: string;
  error_code: string | null;
  http_status: number | null;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  reasoning_tokens: number;
  cost: number | null;
  currency: string;
  ttft_ms: number | null;
  duration_ms: number;
  created_at: string;
}

export interface LanAllowlistPolicy {
  entries: string[];
}

export interface CopilotDenialRecord {
  timestamp: string;
  host_id: string | null;
  host_name: string | null;
  action: string;
  reason: string;
}

export interface CopilotActiveTask {
  id: string;
  status: string;
  rounds: number;
  calls: number;
  reason: string | null;
  plan: string[];
  active_secs: number;
  model: string;
}

export interface CopilotStatusResponse {
  user: { username: string; role: string };
  hosts: CopilotHostStatus[];
  effective_mode: AiPermissionMode | null;
  highest_mode: AiPermissionMode | null;
  authorized_tools_count: number;
  authorized_tools: string[];
  diagnostic_sessions: DiagSessionSnapshot[];
  shared_terminals: SharedTerminalMeta[];
  active_task: CopilotActiveTask | null;
  limits: { max_rounds: number; max_calls: number };
  pending_proposals_count: number;
  recent_denials: CopilotDenialRecord[];
}
