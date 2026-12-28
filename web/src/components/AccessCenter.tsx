import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCopy,
  Cloud,
  Copy,
  Eye,
  EyeOff,
  GitBranch,
  History,
  KeyRound,
  Link2,
  Lock,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Trash2,
  Unlock,
  XCircle,
} from 'lucide-react';
import { ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { HostDto } from '../types';
import { Approvals, Calls, type Change } from './ClientActivity';
import { ClientConnectionTest } from './ClientConnectionTest';
import { modes, template, type Mode } from './clientTemplates';
import {
  Button,
  ConfirmModal,
  DirtyBadge,
  EmptyState,
  ErrorBanner,
  FormField,
  Input,
  Modal,
  SearchInput,
  Select,
  Skeleton,
  StatusBadge,
  useDirtyGuard,
  useToast,
} from '../ui';
import { ServiceAccounts } from '../iam/ServiceAccounts';
import { AccessTabs, AccessDirectory, KeyStatus } from './AccessDirectory';
import './access-center.css';
import './access-workspace.css';

type GuardrailVal = 'allow' | 'approval' | 'deny';
type Guardrails = {
  delete_cloud: GuardrailVal;
  force_container: GuardrailVal;
  dangerous_shell: GuardrailVal;
};
type HostPreset = 'readonly' | 'standard' | 'full' | 'custom';
type HostRoleConfig = { preset: HostPreset; tools: string[] };
type CloudPreset = 'read' | 'read_write' | 'delete_approval' | 'custom';

type CloudGrantItem = {
  account_id: string;
  owner_ws?: string;
  permission_preset: CloudPreset;
  allow_read: boolean;
  allow_write: boolean;
  allow_delete: GuardrailVal;
  unattended_ready?: boolean;
};

type GithubGrantItem = {
  account_id: string;
  permission_preset: CloudPreset;
  allow_read: boolean;
  allow_write: boolean;
  allow_delete: GuardrailVal;
  repo_allowlist: string[];
  unattended_ready?: boolean;
};

type GithubAccountItem = {
  visible_in_workspaces?: { workspace_id: string; allow_write: boolean; allow_delete: boolean }[];
  account_id: string;
  id: string;
  label: string;
  version: number;
  updated: number;
  verified: number | null;
  auth_kind: 'pat' | 'oauth' | 'github_app';
  purpose: string;
  github_login: string;
  account_type: string;
  scopes: string[];
  private_repos_access: boolean;
  orgs: string[];
  installation_id: number | null;
  repository_selection: string;
  last_error: string | null;
  verified_at: number | null;
  status: 'verified' | 'unverified' | 'error';
  unattended_keys_count: number;
};

type GithubSsoInfo = {
  configured: boolean;
  linked_users: { username: string; linked_at: number }[];
  purpose: string;
  grants_repo_access: boolean;
  note: string;
};

type WorkspaceItem = {
  id: string;
  name: string;
  kind: 'personal' | 'team';
  organization: string;
  groups: { id: string; name: string; project: string; environment: string }[];
};

type HostItem = {
  id: string;
  name: string;
  hostname: string;
  port: number;
  username: string;
  tags: string[];
  jump_host_id: string | null;
  workspace_ids: string[];
  workspace_groups: Record<string, string>;
  known_host_algorithm: string | null;
  known_host_fingerprint: string | null;
  fingerprint_status: 'verified' | 'unverified' | 'changed';
};

type CloudAccountItem = {
  account_id: string;
  name: string;
  provider: string;
  region: string;
  provider_account_id: string;
  owner_ws: string;
  owner_ws_name: string;
  visible_in_workspaces: {
    workspace_id: string;
    shared: boolean;
    allow_write: boolean;
    group_id: string;
  }[];
  enabled: boolean;
  status: string;
  last_sync: number | null;
  resource_count: number;
};

type ToolMeta = {
  name: string;
  scope: string;
  category: 'host' | 'cloud' | 'github' | 'status';
  uses_ssh: boolean;
  mutating: boolean;
  description: string;
};

type HostGrantState = {
  ssh_status: string;
  result_status: string;
  fingerprint: string | null;
  fingerprint_status: 'verified' | 'unverified' | 'changed';
};

type KeyOAuthSummary = {
  client_id: string;
  client_name: string;
  brand: string;
  active_sessions: number;
  last_used_at: number | null;
};

type OAuthClientItem = {
  client_id: string;
  client_name: string;
  brand: string;
  redirect_uris: string[];
  token_endpoint_auth_method: string;
  registration_source: 'dcr' | 'manual' | 'cimd';
  client_uri: string;
  scope: string;
  created_at: number;
  last_used_at: number | null;
  active_sessions: number;
  linked_keys: number;
};

type OAuthOverview = {
  issuer: string;
  public_url_configured: boolean;
  public_url_is_https: boolean;
  mcp_path: string;
  legacy_mcp_path: string;
  authorization_path: string;
  token_path: string;
  registration_path: string;
  revocation_path: string;
  protected_resource_metadata_path: string;
  authorization_server_metadata_path: string;
  active_sessions_count: number;
  clients: OAuthClientItem[];
};

export type AccessKeyItem = {
  kind: 'client' | 'workspace';
  id: string;
  name: string;
  note: string;
  hint: string;
  oauth?: KeyOAuthSummary | null;
  workspace_id: string;
  workspace_name: string;
  service_id: string | null;
  service_name: string | null;
  run_mode: 'unattended' | 'manual';
  has_profile: boolean;
  status: 'active' | 'disabled' | 'revoked' | 'expired';
  disabled: boolean;
  revoked: number | null;
  created: number | null;
  expires: number;
  last_used: number | null;
  version: number;
  previous_until: number | null;
  previous_hint: string | null;
  turbo_until: number | null;
  direct: boolean;
  priority: number;
  scopes: string[];
  host_ids: string[];
  host_tags: string[];
  tools: string[];
  actions: Record<string, string[]>;
  effective_tools: string[];
  host_preset: HostPreset;
  host_roles: Record<string, HostRoleConfig>;
  host_grants: Record<string, HostGrantState>;
  cloud_scope_mode: 'explicit' | 'inherit';
  cloud_grants: CloudGrantItem[];
  github_grants?: GithubGrantItem[];
  guardrails: Guardrails;
  workspace_permissions: string[];
  workspace_group_ids: string[];
  authorized_host_count: number;
  authorized_cloud_count: number;
  authorized_github_count?: number;
};

export type OverviewPayload = {
  version: string;
  origin: string;
  server_time: number;
  vault_unlocked: boolean;
  unattended: {
    configured: boolean;
    ready: boolean;
    reason: string | null;
  };
  oauth?: OAuthOverview;
  workspaces: WorkspaceItem[];
  hosts: HostItem[];
  cloud_accounts: CloudAccountItem[];
  github_accounts?: GithubAccountItem[];
  github_sso?: GithubSsoInfo;
  tool_catalog: ToolMeta[];
  host_presets: Record<'readonly' | 'standard' | 'full', { label_zh: string; label_en: string; tools: string[] }>;
  keys: AccessKeyItem[];
  requests: Change[];
};

type FormDraft = {
  kind: 'client' | 'workspace';
  id: string | null;
  version?: number;
  name: string;
  note: string;
  workspace_id: string;
  days: string;
  run_mode: 'unattended' | 'manual';
  direct: boolean;
  priority: number;
  host_ids: string[];
  host_tags: string;
  actions: Record<string, string[]>;
  host_preset: HostPreset;
  host_roles: Record<string, HostRoleConfig>;
  cloud_grants: Record<string, CloudGrantItem>;
  github_grants: Record<string, GithubGrantItem>;
  guardrails: Guardrails;
  workspace_permissions: string[];
  workspace_group_ids: string[];
};

type DryRunResult = {
  decision: 'allow' | 'approval' | 'deny';
  reason_code: string;
  reason: string;
  missing_scope: string | null;
  guardrail: string | null;
  vault_locked_simulated: boolean;
  run_mode: string;
  effective_mode: string;
  checks: { step: string; ok: boolean; detail: string }[];
};

type ProbeHostResult = {
  host_id: string;
  name: string;
  hostname: string;
  port: number;
  status: string;
  known_algorithm: string | null;
  known_fingerprint: string | null;
  presented_algorithm: string | null;
  presented_fingerprint: string | null;
  error: string | null;
};

const DEFAULT_GUARDRAILS: Guardrails = {
  delete_cloud: 'approval',
  force_container: 'approval',
  dangerous_shell: 'approval',
};

const fmtDate = (ts?: number | null) =>
  ts
    ? new Date(ts * 1000).toLocaleString(undefined, {
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      })
    : '—';

function makeEmptyDraft(workspaceId: string): FormDraft {
  return {
    kind: 'client',
    id: null,
    name: '',
    note: '',
    workspace_id: workspaceId || 'personal',
    days: '30',
    run_mode: 'manual',
    direct: false,
    priority: 1,
    host_ids: [],
    host_tags: '',
    actions: {},
    host_preset: 'readonly',
    host_roles: {},
    cloud_grants: {},
    github_grants: {},
    guardrails: { ...DEFAULT_GUARDRAILS },
    workspace_permissions: [],
    workspace_group_ids: [],
  };
}

function keyToDraft(item: AccessKeyItem, allClouds: CloudAccountItem[]): FormDraft {
  const cloudMap: Record<string, CloudGrantItem> = {};
  if (item.cloud_scope_mode === 'explicit') {
    for (const g of item.cloud_grants) {
      cloudMap[g.account_id] = { ...g };
    }
  } else if (item.scopes.includes('cloud.read') || item.scopes.includes('cloud.write')) {
    const canWrite = item.scopes.includes('cloud.write');
    for (const c of allClouds) {
      const vis = c.visible_in_workspaces.find((v) => v.workspace_id === item.workspace_id);
      if (!vis) continue;
      const effWrite = canWrite && vis.allow_write;
      cloudMap[c.account_id] = {
        account_id: c.account_id,
        owner_ws: c.owner_ws,
        permission_preset: effWrite ? 'delete_approval' : 'read',
        allow_read: true,
        allow_write: effWrite,
        allow_delete: effWrite ? 'approval' : 'deny',
      };
    }
  }
  const githubMap: Record<string, GithubGrantItem> = {};
  for (const g of item.github_grants || []) {
    githubMap[g.account_id] = {
      ...g,
      repo_allowlist: [...(g.repo_allowlist || [])],
    };
  }
  const hostRoles: Record<string, HostRoleConfig> = {};
  for (const hid of item.host_ids) {
    if (item.host_roles[hid]) {
      hostRoles[hid] = {
        preset: item.host_roles[hid].preset,
        tools: [...(item.host_roles[hid].tools || [])],
      };
    } else {
      const inferredPreset: HostPreset = item.tools.length
        ? 'custom'
        : item.scopes.includes('shell') || item.scopes.includes('operate')
          ? 'full'
          : item.scopes.includes('containers') || item.scopes.includes('files')
            ? 'standard'
            : 'readonly';
      hostRoles[hid] = {
        preset: inferredPreset,
        tools: inferredPreset === 'custom' ? [...item.tools] : [],
      };
    }
  }
  return {
    kind: item.kind,
    id: item.id,
    version: item.version,
    name: item.name,
    note: item.note || '',
    workspace_id: item.workspace_id || 'personal',
    days: '',
    run_mode: item.run_mode,
    direct: item.direct,
    priority: item.priority ?? 1,
    host_ids: [...item.host_ids],
    host_tags: (item.host_tags || []).join(', '),
    host_preset: item.host_preset || 'custom',
    host_roles: hostRoles,
    actions: item.actions ?? {},
    cloud_grants: cloudMap,
    github_grants: githubMap,
    guardrails: {
      delete_cloud: item.guardrails?.delete_cloud || 'approval',
      force_container: item.guardrails?.force_container || 'approval',
      dangerous_shell: item.guardrails?.dangerous_shell || 'approval',
    },
    workspace_permissions: [...(item.workspace_permissions || [])],
    workspace_group_ids: [...(item.workspace_group_ids || [])],
  };
}

function serializeDraft(d: FormDraft): string {
  return JSON.stringify({
    ...d,
    host_ids: [...d.host_ids].sort(),
    host_roles: Object.fromEntries(
      Object.entries(d.host_roles)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [k, { preset: v.preset, tools: [...v.tools].sort() }]),
    ),
    cloud_grants: Object.fromEntries(
      Object.entries(d.cloud_grants)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [
          k,
          {
            account_id: v.account_id,
            permission_preset: v.permission_preset,
            allow_read: v.allow_read,
            allow_write: v.allow_write,
            allow_delete: v.allow_delete,
          },
        ]),
    ),
    github_grants: Object.fromEntries(
      Object.entries(d.github_grants)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [
          k,
          {
            account_id: v.account_id,
            permission_preset: v.permission_preset,
            allow_read: v.allow_read,
            allow_write: v.allow_write,
            allow_delete: v.allow_delete,
            repo_allowlist: [...(v.repo_allowlist || [])].sort(),
          },
        ]),
    ),
  });
}

function cloudPresetToFlags(preset: CloudPreset, shareAllowsWrite: boolean): CloudGrantItem {
  if (!shareAllowsWrite || preset === 'read') {
    return { account_id: '', permission_preset: 'read', allow_read: true, allow_write: false, allow_delete: 'deny' };
  }
  if (preset === 'read_write') {
    return { account_id: '', permission_preset: 'read_write', allow_read: true, allow_write: true, allow_delete: 'allow' };
  }
  if (preset === 'delete_approval') {
    return {
      account_id: '',
      permission_preset: 'delete_approval',
      allow_read: true,
      allow_write: true,
      allow_delete: 'approval',
    };
  }
  return { account_id: '', permission_preset: 'custom', allow_read: true, allow_write: false, allow_delete: 'deny' };
}

export default function AccessCenter({
  hosts: fallbackHosts,
  initialWorkspaceId = '',
  onOpenApprovals,
}: {
  hosts?: HostDto[];
  initialWorkspaceId?: string;
  onOpenApprovals?: () => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const t = useCallback((a: string, b: string) => (zh ? a : b), [zh]);
  const toast = useToast();

  const [data, setData] = useState<OverviewPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [topTab, setTopTab] = useState<'keys' | 'oauth' | 'services' | 'approvals' | 'calls'>('keys');

  const [wsFilter, setWsFilter] = useState(initialWorkspaceId);
  const [refreshing, setRefreshing] = useState(false);
  const [auditKey, setAuditKey] = useState('');
  const [pane, setPane] = useState<'general' | 'resources' | 'security' | 'preview' | 'connect'>('general');
  const headingRef = useRef<HTMLHeadingElement>(null);
  const returnFocus = useRef<HTMLElement | null>(null);

  // OAuth quick-connect guide & manual OAuth client registration
  const [mcpGuideOpen, setMcpGuideOpen] = useState(false);
  const [oauthModalOpen, setOauthModalOpen] = useState(false);
  const [oauthClientName, setOauthClientName] = useState('');
  const [oauthRedirectUris, setOauthRedirectUris] = useState('');
  const [oauthAuthMethod, setOauthAuthMethod] = useState<'client_secret_post' | 'none' | 'client_secret_basic'>(
    'client_secret_post',
  );
  const [oauthSaving, setOauthSaving] = useState(false);
  const [issuedOAuthApp, setIssuedOAuthApp] = useState<{
    client_id: string;
    client_secret: string | null;
    client_name: string;
  } | null>(null);

  // Selection & draft state
  const [selectedRef, setSelectedRef] = useState<{ kind: 'client' | 'workspace'; id: string } | 'new' | null>(null);
  const [draft, setDraft] = useState<FormDraft>(() => makeEmptyDraft(initialWorkspaceId || 'personal'));
  const [baseline, setBaseline] = useState<string>(() => serializeDraft(makeEmptyDraft(initialWorkspaceId || 'personal')));
  const [resourceTab, setResourceTab] = useState<'hosts' | 'clouds' | 'github'>('hosts');
  const [verifyingGhId, setVerifyingGhId] = useState<string | null>(null);
  const [resourceQuery, setResourceQuery] = useState('');
  const [selectedOnly, setSelectedOnly] = useState(false);
  const [expandedHost, setExpandedHost] = useState<string | null>(null);
  const [showSetupGuide, setShowSetupGuide] = useState(false);

  // Save / token / modals
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [issuedToken, setIssuedToken] = useState<{ token: string; name: string; id: string } | null>(null);
  const [copiedId, setCopiedId] = useState('');
  const [cfgMode, setCfgMode] = useState<Mode>('MCP');
  const [embedTokenInCopy, setEmbedTokenInCopy] = useState(false);

  // Lifecycle modals
  const [rotateModal, setRotateModal] = useState<{ item: AccessKeyItem; grace: number } | null>(null);
  const [confirmDlg, setConfirmDlg] = useState<{
    title: string;
    description?: string;
    impacts: string[];
    confirmLabel?: string;
    danger?: boolean;
    onConfirm: () => Promise<void> | void;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  // Batch TOFU confirmation modal
  const [tofuModal, setTofuModal] = useState<{
    hosts: ProbeHostResult[];
    probing: boolean;
    edits: Record<string, { algorithm: string; fingerprint: string }>;
  } | null>(null);

  // Dry-run state
  const [dryLocked, setDryLocked] = useState(true);
  const [dryTool, setDryTool] = useState('server_exec');
  const [dryHostId, setDryHostId] = useState('');
  const [dryAccountId, setDryAccountId] = useState('');
  const [dryCommand, setDryCommand] = useState('uptime');
  const [dryContainerAction, setDryContainerAction] = useState('stop');
  const [dryCloudMethod, setDryCloudMethod] = useState('DELETE');
  const [dryCloudPath, setDryCloudPath] = useState('/zones/z1/dns_records/r1');
  const [dryGithubAccountId, setDryGithubAccountId] = useState('');
  const [dryGithubMethod, setDryGithubMethod] = useState('GET');
  const [dryGithubPath, setDryGithubPath] = useState('/user/repos');
  const [dryBusy, setDryBusy] = useState(false);
  const [dryResult, setDryResult] = useState<DryRunResult | null>(null);
  const [dryError, setDryError] = useState('');

  const resourceCount =
    draft.host_ids.length + Object.keys(draft.cloud_grants).length + Object.keys(draft.github_grants).length;
  const needsResource =
    draft.kind === 'client' && !resourceCount && !draft.host_tags.split(/[,，]/).some((tag) => tag.trim());
  const isDirty = useMemo(() => serializeDraft(draft) !== baseline, [draft, baseline]);
  useDirtyGuard(Boolean(selectedRef) && isDirty);

  useEffect(() => {
    if (initialWorkspaceId !== undefined) {
      setWsFilter(initialWorkspaceId);
    }
  }, [initialWorkspaceId]);

  const loadRev = useRef(0);
  const fetchOverview = useCallback(async () => {
    const rev = ++loadRev.current;
    setRefreshing(true);
    try {
      const payload = await request<OverviewPayload>('/access-center/overview', {
        cache: 'no-store',
        signal: AbortSignal.timeout(12000),
      });
      if (rev !== loadRev.current) return;
      setData(payload);
      setLoadError('');
    } catch (err) {
      if (rev === loadRev.current) setLoadError(err instanceof Error ? err.message : String(err));
    } finally {
      if (rev === loadRev.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    void fetchOverview();
    return () => {
      loadRev.current++;
    };
  }, [fetchOverview]);

  // Auto-hide one-time issued token after 120s or tab hide
  useEffect(() => {
    if (!issuedToken) return;
    const timer = window.setTimeout(() => setIssuedToken(null), 120000);
    const onVis = () => {
      if (document.hidden) setIssuedToken(null);
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [issuedToken]);

  useEffect(() => {
    if (!copiedId) return;
    const timer = window.setTimeout(() => setCopiedId(''), 1800);
    return () => window.clearTimeout(timer);
  }, [copiedId]);

  const selectedKey = useMemo(() => {
    if (!data || !selectedRef || selectedRef === 'new') return null;
    return data.keys.find((k) => k.kind === selectedRef.kind && k.id === selectedRef.id) || null;
  }, [data, selectedRef]);

  // Update an untouched editor after rotation/refresh, but never overwrite an open draft.
  useEffect(() => {
    if (!data || !selectedKey || isDirty || saving) return;
    const next = keyToDraft(selectedKey, data.cloud_accounts);
    setDraft(next);
    setBaseline(serializeDraft(next));
  }, [data, selectedKey, isDirty, saving]);

  useEffect(() => {
    if (!issuedOAuthApp) return;
    const clear = () => setIssuedOAuthApp(null);
    const onVisibility = () => {
      if (document.hidden) clear();
    };
    const timeout = window.setTimeout(clear, 120000);
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.clearTimeout(timeout);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [issuedOAuthApp]);

  const selectWithGuard = (action: () => void) => {
    if (!isDirty) {
      action();
      return;
    }
    setConfirmDlg({
      title: t('放弃未保存的授权更改？', 'Discard unsaved authorization changes?'),
      impacts: [
        t(
          '当前表单中尚未保存的权限、运行模式或资源勾选将会丢失',
          'Unsaved mode, resource matrix, or guardrail edits will be discarded',
        ),
      ],
      confirmLabel: t('放弃并切换', 'Discard & switch'),
      danger: true,
      onConfirm: () => {
        action();
      },
    });
  };

  const openEditor = (item?: AccessKeyItem) => {
    returnFocus.current = document.activeElement as HTMLElement;
    const next = item ? keyToDraft(item, data?.cloud_accounts || []) : makeEmptyDraft(wsFilter || 'personal');
    setSelectedRef(item ? { kind: item.kind, id: item.id } : 'new');
    setIssuedToken(null);
    setDraft(next);
    setBaseline(serializeDraft(next));
    setSaveError('');
    setDryResult(null);
    setDryError('');
    setDryCommand('uptime');
    setDryCloudMethod('DELETE');
    setDryCloudPath('/zones/z1/dns_records/r1');
    setDryGithubMethod('GET');
    setDryGithubPath('/user/repos');
    setDryContainerAction('stop');
    setDryTool('server_exec');
    setDryLocked(true);
    setDryHostId('');
    setDryAccountId('');
    setDryGithubAccountId('');
    setResourceQuery('');
    setSelectedOnly(false);
    setExpandedHost(null);
    setShowSetupGuide(false);
    setResourceTab(item?.kind === 'workspace' ? 'clouds' : 'hosts');
    setPane('general');
    requestAnimationFrame(() => headingRef.current?.focus());
  };

  const closeEditor = () => {
    setSelectedRef(null);
    setIssuedToken(null);
    setSaveError('');
    setBaseline(serializeDraft(draft));
    requestAnimationFrame(() => {
      if (returnFocus.current?.getClientRects().length) returnFocus.current.focus();
      else headingRef.current?.focus();
    });
  };

  // Hosts & Cloud Accounts available in the draft's selected workspace
  const workspaceHosts = useMemo(() => {
    if (!data) return [];
    return data.hosts.filter((h) => draft.workspace_id === 'personal' || h.workspace_ids.includes(draft.workspace_id));
  }, [data, draft.workspace_id]);

  const workspaceClouds = useMemo(() => {
    if (!data) return [];
    return data.cloud_accounts
      .map((c) => {
        const vis = c.visible_in_workspaces.find((v) => v.workspace_id === draft.workspace_id);
        return vis ? { ...c, vis } : null;
      })
      .filter((x): x is CloudAccountItem & { vis: CloudAccountItem['visible_in_workspaces'][number] } => Boolean(x));
  }, [data, draft.workspace_id]);

  // Legacy servers omit workspace visibility. Only the personal workspace may
  // use that fallback. An explicit empty list is authoritative for every scope.
  const workspaceGithub = useMemo(() => (data?.github_accounts ?? []).flatMap((account) => {
    const visibility = account.visible_in_workspaces === undefined && draft.workspace_id === 'personal'
      ? { workspace_id: 'personal', allow_write: true, allow_delete: true }
      : account.visible_in_workspaces?.find((v) => v.workspace_id === draft.workspace_id);
    return visibility ? [{ ...account, visibility }] : [];
  }), [data, draft.workspace_id]);
  const invalidGitHub = Object.values(draft.github_grants).filter((grant) => {
    const vis = workspaceGithub.find((a) => a.account_id === grant.account_id)?.visibility;
    return !vis || (grant.allow_write && !vis.allow_write) || (grant.allow_delete !== 'deny' && !vis.allow_delete);
  });
  const hostToolsCatalog = useMemo(() => (data?.tool_catalog || []).filter((tool) => tool.category === 'host'), [data]);

  // Local estimates for unsaved edits. Prefer the server tool list for saved policies.
  const effectivePreview = useMemo(() => {
    const presetMap = data?.host_presets;
    const toolsSet = new Set<string>();
    const tags = draft.host_tags
      .split(/[,，]/)
      .map((s) => s.trim())
      .filter(Boolean);

    if (draft.kind === 'client') {
      for (const hid of draft.host_ids) {
        const role = draft.host_roles[hid] || { preset: draft.host_preset, tools: [] };
        const list = role.preset === 'custom' ? role.tools : presetMap?.[role.preset]?.tools || [];
        for (const tn of list) toolsSet.add(tn);
        if (list.length > 0) toolsSet.add('hosts_list');
      }
      if (tags.length > 0) {
        for (const tn of [
          'hosts_list',
          'fleet_status',
          'host_metrics',
          'metrics_history',
          'incidents_list',
          'containers_list',
          'jobs_list',
        ]) {
          toolsSet.add(tn);
        }
      }
    }
    const cloudList = Object.values(draft.cloud_grants);
    const hasCloudRead = cloudList.some((g) => g.allow_read);
    const hasCloudWrite = cloudList.some((g) => g.allow_write);
    if (hasCloudRead || hasCloudWrite) {
      toolsSet.add('cloud_accounts_list');
      toolsSet.add('cloud_api_call');
    }
    const githubList = workspaceGithub.flatMap((account) => draft.github_grants[account.account_id] || []);
    const hasGithub = githubList.some((g) => g.allow_read || g.allow_write);
    if (hasGithub) {
      toolsSet.add('github_accounts_list');
      toolsSet.add('github_repos_list');
      toolsSet.add('github_repo_get');
      toolsSet.add('github_api_call');
    }
    const mutatingNames = new Set([
      'terminal_send',
      'server_exec',
      'container_action',
      'file_read',
      'file_list',
      'compose_action',
      'postgres_action',
      'service_deploy',
    ]);
    const hasQueued = hasCloudWrite || Array.from(toolsSet).some((n) => mutatingNames.has(n));
    if (hasQueued && draft.kind === 'client') {
      toolsSet.add('request_status');
      toolsSet.add('request_wait');
    }
    const effectiveTools =
      !isDirty && selectedKey?.effective_tools ? selectedKey.effective_tools : Array.from(toolsSet).sort();
    const checkedHostItems = workspaceHosts.filter((h) => draft.host_ids.includes(h.id));
    const checkedCloudItems = workspaceClouds.filter((c) => Boolean(draft.cloud_grants[c.account_id]));
    const checkedGithubItems = workspaceGithub.filter((g) => Boolean(draft.github_grants[g.account_id]));
    return {
      effectiveTools,
      checkedHostItems,
      checkedCloudItems,
      checkedGithubItems,
    };
  }, [data, draft, workspaceHosts, workspaceClouds, workspaceGithub, selectedKey, isDirty]);

  // Keep the simulation scoped to the chosen workspace. Prefer a granted target.
  useEffect(() => {
    setDryHostId((id) =>
      workspaceHosts.some((h) => h.id === id) ? id : effectivePreview.checkedHostItems[0]?.id || workspaceHosts[0]?.id || '',
    );
    setDryAccountId((id) =>
      workspaceClouds.some((c) => c.account_id === id)
        ? id
        : effectivePreview.checkedCloudItems[0]?.account_id || workspaceClouds[0]?.account_id || '',
    );
    setDryGithubAccountId((id) =>
      workspaceGithub.some((g) => g.account_id === id)
        ? id
        : effectivePreview.checkedGithubItems[0]?.account_id || workspaceGithub[0]?.account_id || '',
    );
  }, [workspaceHosts, workspaceClouds, effectivePreview, workspaceGithub]);

  const simulationId = useRef(0);
  useEffect(() => {
    simulationId.current++;
    setDryResult(null);
    setDryError('');
    setDryBusy(false);
  }, [
    draft,
    dryTool,
    dryLocked,
    dryHostId,
    dryAccountId,
    dryGithubAccountId,
    dryCommand,
    dryContainerAction,
    dryCloudMethod,
    dryCloudPath,
    dryGithubMethod,
    dryGithubPath,
  ]);

  const toggleHost = (hostId: string) => {
    setDraft((prev) => {
      const exists = prev.host_ids.includes(hostId);
      if (exists) {
        const nextRoles = { ...prev.host_roles };
        delete nextRoles[hostId];
        return { ...prev, host_ids: prev.host_ids.filter((id) => id !== hostId), host_roles: nextRoles };
      }
      const preset: HostPreset = 'readonly';
      return {
        ...prev,
        host_ids: [...prev.host_ids, hostId],
        host_roles: { ...prev.host_roles, [hostId]: { preset, tools: [] } },
      };
    });
  };

  const setHostRolePreset = (hostId: string, preset: HostPreset) => {
    setDraft((prev) => {
      const currentTools =
        preset === 'custom'
          ? prev.host_roles[hostId]?.tools?.length
            ? prev.host_roles[hostId].tools
            : data?.host_presets.readonly.tools || ['hosts_list', 'host_metrics']
          : [];
      return {
        ...prev,
        host_ids: prev.host_ids.includes(hostId) ? prev.host_ids : [...prev.host_ids, hostId],
        host_roles: { ...prev.host_roles, [hostId]: { preset, tools: [...currentTools] } },
      };
    });
    if (preset === 'custom') setExpandedHost(hostId);
  };

  const toggleHostCustomTool = (hostId: string, toolName: string) => {
    setDraft((prev) => {
      const cur = prev.host_roles[hostId] || { preset: 'custom' as HostPreset, tools: [] };
      const has = cur.tools.includes(toolName);
      const nextTools = has ? cur.tools.filter((x) => x !== toolName) : [...cur.tools, toolName];
      return {
        ...prev,
        host_roles: {
          ...prev.host_roles,
          [hostId]: { preset: 'custom', tools: nextTools },
        },
      };
    });
  };

  // Bulk actions must not touch hidden rows or implicitly grant access.
  const query = resourceQuery.trim().toLowerCase();
  const matchesResource = (selected: boolean, ...fields: string[]) =>
    (!selectedOnly || selected) && (!query || fields.join(' ').toLowerCase().includes(query));
  const visibleHosts = workspaceHosts.filter((h) =>
    matchesResource(draft.host_ids.includes(h.id), h.name, h.hostname, h.username, ...h.tags),
  );
  const visibleClouds = workspaceClouds.filter((c) =>
    matchesResource(Boolean(draft.cloud_grants[c.account_id]), c.name, c.provider, c.region, c.owner_ws_name),
  );
  const visibleGitHub = workspaceGithub.filter((g) =>
    matchesResource(Boolean(draft.github_grants[g.account_id]), g.label, g.github_login, g.auth_kind),
  );
  const selectedHosts = visibleHosts.filter((h) => draft.host_ids.includes(h.id));
  const allPicked = visibleHosts.length > 0 && selectedHosts.length === visibleHosts.length;

  const toggleVisibleHosts = (tag?: string) => {
    const ids = visibleHosts.filter((h) => !tag || h.tags.includes(tag)).map((h) => h.id);
    setDraft((prev) => {
      const selected = new Set(prev.host_ids);
      const clear = ids.every((id) => selected.has(id));
      const roles = { ...prev.host_roles };
      for (const id of ids) {
        if (clear) {
          selected.delete(id);
          delete roles[id];
        } else if (!selected.has(id)) {
          selected.add(id);
          roles[id] = { preset: 'readonly', tools: [] };
        }
      }
      return { ...prev, host_ids: [...selected], host_roles: roles };
    });
  };

  const batchApplyHostPreset = (preset: 'readonly' | 'standard' | 'full') => {
    setDraft((prev) => {
      const roles = { ...prev.host_roles };
      for (const { id } of selectedHosts) {
        roles[id] = { preset, tools: [] };
      }
      return { ...prev, host_roles: roles };
    });
  };

  const toggleCloud = (acct: CloudAccountItem & { vis: CloudAccountItem['visible_in_workspaces'][number] }) => {
    setDraft((prev) => {
      const next = { ...prev.cloud_grants };
      if (next[acct.account_id]) {
        delete next[acct.account_id];
      } else {
        const base = cloudPresetToFlags('read', acct.vis.allow_write);
        next[acct.account_id] = { ...base, account_id: acct.account_id, owner_ws: acct.owner_ws };
      }
      return { ...prev, cloud_grants: next };
    });
  };

  const setCloudPreset = (
    acct: CloudAccountItem & { vis: CloudAccountItem['visible_in_workspaces'][number] },
    preset: CloudPreset,
  ) => {
    setDraft((prev) => {
      const base = cloudPresetToFlags(preset, acct.vis.allow_write);
      return {
        ...prev,
        cloud_grants: {
          ...prev.cloud_grants,
          [acct.account_id]: { ...base, account_id: acct.account_id, owner_ws: acct.owner_ws },
        },
      };
    });
  };

  const toggleGithub = (acct: GithubAccountItem) => {
    setDraft((prev) => {
      const next = { ...prev.github_grants };
      if (next[acct.account_id]) {
        delete next[acct.account_id];
      } else {
        next[acct.account_id] = {
          account_id: acct.account_id,
          permission_preset: 'read',
          allow_read: true,
          allow_write: false,
          allow_delete: 'deny',
          repo_allowlist: [],
        };
      }
      return { ...prev, github_grants: next };
    });
  };

  const setGithubPreset = (acct: GithubAccountItem, preset: CloudPreset) => {
    setDraft((prev) => {
      const cur = prev.github_grants[acct.account_id];
      const base = cloudPresetToFlags(preset, true);
      return {
        ...prev,
        github_grants: {
          ...prev.github_grants,
          [acct.account_id]: {
            account_id: acct.account_id,
            permission_preset: base.permission_preset,
            allow_read: base.allow_read,
            allow_write: base.allow_write,
            allow_delete: base.allow_delete,
            repo_allowlist: cur?.repo_allowlist || [],
          },
        },
      };
    });
  };

  const verifyGithubAccount = async (accountId: string) => {
    if (verifyingGhId) return;
    setVerifyingGhId(accountId);
    try {
      const res = await request<{ github_login?: string; private_repos_access?: boolean }>(
        `/github/accounts/${encodeURIComponent(accountId)}/verify`,
        { method: 'POST' },
      );
      toast.push(
        t(
          `GitHub 验证通过：${res.github_login || accountId}${res.private_repos_access ? '（支持私有仓库）' : ''}`,
          `GitHub verified: ${res.github_login || accountId}${res.private_repos_access ? ' (private repos enabled)' : ''}`,
        ),
        'success',
      );
      await fetchOverview();
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), 'danger');
    } finally {
      setVerifyingGhId(null);
    }
  };

  const hostFingerprintStatus = (h: HostItem): 'verified' | 'unverified' | 'changed' => {
    const grantState = selectedKey?.host_grants?.[h.id];
    if (grantState?.fingerprint_status === 'changed') return 'changed';
    return h.fingerprint_status;
  };

  const buildSavePayload = (confirmFingerprints: { host_id: string; algorithm: string; fingerprint: string }[] = []) => {
    const tags = draft.host_tags
      .split(/[,，]/)
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      version: draft.version,
      name: draft.name.trim(),
      note: draft.note.trim(),
      workspace_id: draft.workspace_id,
      days: draft.days ? Number(draft.days) : undefined,
      run_mode: draft.run_mode,
      direct: draft.direct,
      priority: draft.priority,
      host_ids: draft.host_ids,
      host_tags: tags,
      host_preset: draft.host_preset,
      host_roles: draft.host_roles,
      actions: draft.actions,
      cloud_grants: Object.values(draft.cloud_grants).map((g) => ({
        account_id: g.account_id,
        permission_preset: g.permission_preset,
        allow_read: g.allow_read,
        allow_write: g.allow_write,
        allow_delete: g.allow_delete,
      })),
      github_grants: Object.values(draft.github_grants).map((g) => ({
        account_id: g.account_id,
        permission_preset: g.permission_preset,
        allow_read: g.allow_read,
        allow_write: g.allow_write,
        allow_delete: g.allow_delete,
        repo_allowlist: (g.repo_allowlist || []).filter(Boolean),
      })),
      guardrails: draft.guardrails,
      workspace_permissions: draft.workspace_permissions,
      workspace_group_ids: draft.workspace_group_ids,
      confirm_fingerprints: confirmFingerprints,
    };
  };

  const openBatchTofuModal = async (hostIds: string[]) => {
    const initialRows: ProbeHostResult[] = hostIds.map((hid) => {
      const h = data?.hosts.find((x) => x.id === hid);
      return {
        host_id: hid,
        name: h?.name || hid,
        hostname: h?.hostname || '',
        port: h?.port || 22,
        status: h?.known_host_fingerprint ? 'changed' : 'unverified',
        known_algorithm: h?.known_host_algorithm || null,
        known_fingerprint: h?.known_host_fingerprint || null,
        presented_algorithm: null,
        presented_fingerprint: null,
        error: null,
      };
    });
    setTofuModal({ hosts: initialRows, probing: true, edits: {} });
    try {
      const res = await request<{ hosts: ProbeHostResult[] }>('/access-center/hosts/probe-fingerprints', {
        method: 'POST',
        body: JSON.stringify({ host_ids: hostIds, live: true }),
      });
      const edits: Record<string, { algorithm: string; fingerprint: string }> = {};
      for (const row of res.hosts) {
        edits[row.host_id] = {
          algorithm: row.presented_algorithm || row.known_algorithm || 'ssh-ed25519',
          fingerprint: row.presented_fingerprint || row.known_fingerprint || '',
        };
      }
      setTofuModal({ hosts: res.hosts, probing: false, edits });
    } catch {
      setTofuModal((prev) => (prev ? { ...prev, probing: false } : null));
    }
  };

  const executeAtomicSave = async (
    confirmFingerprints: { host_id: string; algorithm: string; fingerprint: string }[] = [],
  ) => {
    if (saving) return;
    if (!draft.name.trim()) {
      setSaveError(t('请填写客户端密钥名称', 'Please enter a key name'));
      return;
    }
    if (invalidGitHub.length) {
      setSaveError(t('请先处理超出工作空间范围的 GitHub 授权。', 'Review GitHub grants outside the workspace scope.'));
      return;
    }
    // Pre-check unverified/changed SSH fingerprints before atomic unattended save
    if (draft.kind === 'client' && draft.run_mode === 'unattended' && confirmFingerprints.length === 0 && data) {
      const needsConfirm = draft.host_ids.filter((hid) => {
        const h = data.hosts.find((x) => x.id === hid);
        if (!h || h.jump_host_id) return false;
        const role = draft.host_roles[hid] || { preset: draft.host_preset, tools: [] };
        const roleTools = role.preset === 'custom' ? role.tools : data.host_presets[role.preset]?.tools || [];
        const usesSsh = roleTools.some((tn) => data.tool_catalog.find((tc) => tc.name === tn)?.uses_ssh);
        if (!usesSsh) return false;
        const st = hostFingerprintStatus(h);
        return st === 'unverified' || st === 'changed';
      });
      if (needsConfirm.length > 0) {
        void openBatchTofuModal(needsConfirm);
        return;
      }
    }

    setSaving(true);
    setSaveError('');
    try {
      const isCreate = !draft.id;
      const endpoint = isCreate
        ? '/access-center/keys'
        : `/access-center/keys/${draft.kind}/${encodeURIComponent(draft.id!)}`;
      const res = await request<{
        ok: boolean;
        kind: 'client' | 'workspace';
        id: string;
        token?: string;
        version: number;
      }>(endpoint, {
        method: isCreate ? 'POST' : 'PUT',
        body: JSON.stringify(buildSavePayload(confirmFingerprints)),
      });
      setTofuModal(null);
      if (res.token) {
        if (isCreate) setPane('connect');
        setIssuedToken({ token: res.token, name: draft.name.trim(), id: res.id });
      }
      // A successful mutation is final even if the subsequent overview refresh fails.
      // Persist the new identity before the GET so Retry can never repeat a POST.
      const saved = { ...draft, id: res.id, kind: res.kind, version: res.version, days: '' };
      setSelectedRef({ kind: res.kind, id: res.id });
      setDraft(saved);
      setBaseline(serializeDraft(saved));
      toast.push(
        isCreate
          ? t(`已签发「${draft.name.trim()}」`, `Issued "${draft.name.trim()}"`)
          : t('授权更改已保存', 'Access changes saved'),
        'success',
      );
      await fetchOverview();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'FINGERPRINT_CONFIRMATION_REQUIRED') {
        const hostList = ((err.details as { hosts?: { host_id: string }[] })?.hosts || []).map((x) => x.host_id);
        if (hostList.length) {
          void openBatchTofuModal(hostList);
          return;
        }
      }
      setSaveError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const runLifecycle = async (
    item: AccessKeyItem,
    action: 'rotate' | 'end_overlap' | 'disable' | 'enable' | 'revoke' | 'delete',
    graceSeconds = 0,
  ) => {
    setSaving(true);
    setSaveError('');
    try {
      const res = await request<{ token?: string }>(
        `/access-center/keys/${item.kind}/${encodeURIComponent(item.id)}/action`,
        {
          method: 'POST',
          body: JSON.stringify({ action, version: item.version, grace_seconds: graceSeconds }),
        },
      );
      if (res.token) {
        setIssuedToken({ token: res.token, name: item.name, id: item.id });
      }
      if (action === 'revoke' || action === 'delete' || action === 'disable') setIssuedToken(null);
      const msgMap: Record<typeof action, string> = {
        rotate: t('密钥已完成轮换，请尽快复制新令牌', 'Key rotated — copy the new token now'),
        end_overlap: t('已立即结束旧令牌并行期', 'Previous token overlap ended'),
        disable: t(`已停用「${item.name}」`, `Disabled "${item.name}"`),
        enable: t(`已重新启用「${item.name}」`, `Re-enabled "${item.name}"`),
        revoke: t(`已永久撤销「${item.name}」`, `Revoked "${item.name}"`),
        delete: t(`已删除「${item.name}」`, `Deleted "${item.name}"`),
      };
      toast.push(msgMap[action], 'success');
      if (action === 'delete') closeEditor();
      await fetchOverview();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const runDryRun = async () => {
    if (dryBusy) return;
    const rev = ++simulationId.current;
    setDryBusy(true);
    setDryError('');
    try {
      const isCloudTool = dryTool === 'cloud_api_call' || dryTool === 'cloud_accounts_list';
      const isGithubTool = dryTool.startsWith('github_');
      const args: Record<string, unknown> = {};
      if (dryTool === 'server_exec' || dryTool === 'terminal_send') {
        args.command = dryCommand;
      } else if (dryTool === 'container_action') {
        args.action = dryContainerAction;
      } else if (dryTool === 'compose_action') {
        args.compose_action = 'stop';
      } else if (dryTool === 'cloud_api_call') {
        args.method = dryCloudMethod;
        args.path = dryCloudPath;
        args.account_id = dryAccountId;
      } else if (dryTool === 'github_api_call') {
        args.method = dryGithubMethod;
        args.path = dryGithubPath;
        if (dryGithubAccountId) args.account_id = dryGithubAccountId;
      } else if (dryTool === 'github_repos_list' || dryTool === 'github_repo_get') {
        if (dryGithubAccountId) args.account_id = dryGithubAccountId;
      }
      const payload = {
        key_kind: draft.kind,
        key_id: draft.id,
        draft: buildSavePayload(),
        simulate_vault_locked: dryLocked,
        tool: dryTool,
        host_id: !isCloudTool && !isGithubTool ? dryHostId || undefined : undefined,
        account_id: isCloudTool ? dryAccountId || undefined : isGithubTool ? dryGithubAccountId || undefined : undefined,
        arguments: args,
      };
      const res = await request<DryRunResult>('/access-center/dry-run', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (simulationId.current === rev) setDryResult(res);
    } catch (err) {
      if (simulationId.current === rev) setDryError(err instanceof Error ? err.message : String(err));
    } finally {
      if (simulationId.current === rev) setDryBusy(false);
    }
  };

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      toast.push(t('已复制到剪贴板', 'Copied to clipboard'), 'success');
    } catch {
      toast.push(t('无法访问剪贴板，请手动复制', 'Clipboard unavailable'), 'warning');
    }
  };

  const visibleTags = Array.from(new Set(visibleHosts.flatMap((h) => h.tags))).sort();
  const hasResources =
    resourceTab === 'hosts'
      ? draft.kind === 'client' && workspaceHosts.length > 0
      : resourceTab === 'clouds'
        ? workspaceClouds.length > 0
        : workspaceGithub.length > 0;
  const hasMatches =
    resourceTab === 'hosts' ? visibleHosts.length : resourceTab === 'clouds' ? visibleClouds.length : visibleGitHub.length;

  const pendingApprovalsCount = useMemo(
    () => (data?.requests || []).filter((r) => r.status === 'pending' || r.status === 'pending_approval').length,
    [data],
  );

  const origin = data?.origin || location.origin;
  const snippet = useMemo(() => template(cfgMode, origin, t), [cfgMode, origin, t]);
  const issuedForSelection = selectedKey && issuedToken?.id === selectedKey.id ? issuedToken.token : undefined;
  useEffect(() => setEmbedTokenInCopy(false), [issuedForSelection, cfgMode, topTab, pane]);

  const hostNameLookup = (id: string) =>
    data?.hosts.find((h) => h.id === id)?.name || fallbackHosts?.find((h) => h.id === id)?.name || id;

  const renderPreviewPanel = () => (
    <div className="ac-col--preview" data-section={pane}>
      {pane === 'preview' && (
        <section className="ac-preview-section">
          <h3 className="ac-preview-title">
            <span className="ui-inline">
              <Eye size={15} />
              {isDirty || !selectedKey ? t('草稿权限预览', 'Draft access') : t('已保存的授权', 'Saved access')}
            </span>
            <StatusBadge
              tone="neutral"
              label={draft.run_mode === 'unattended' ? t('后台独立', 'Unattended') : t('仅解锁', 'Manual')}
            />
          </h3>

          {(isDirty || !selectedKey) && (
            <p className="ac-hint">
              {t(
                '根据未保存的设置估算，实际权限以服务端校验为准。',
                'Estimated from this draft. The server enforces the saved policy.',
              )}
            </p>
          )}
          <div className="ac-stat-grid">
            <div className="ac-stat-box">
              <strong>{effectivePreview.checkedHostItems.length}</strong>
              <small>{t('授权主机', 'Hosts')}</small>
            </div>
            <div className="ac-stat-box">
              <strong>{effectivePreview.checkedCloudItems.length}</strong>
              <small>{t('云账户', 'Clouds')}</small>
            </div>
            <div className="ac-stat-box">
              <strong>{effectivePreview.checkedGithubItems.length}</strong>
              <small>GitHub</small>
            </div>
            <div className="ac-stat-box">
              <strong>{effectivePreview.effectiveTools.length}</strong>
              <small>{t('MCP 工具', 'MCP tools')}</small>
            </div>
          </div>

          <div style={{ fontSize: 'var(--font-xs)', color: 'var(--text-secondary)', display: 'grid', gap: 6 }}>
            <div>
              <strong>{t('作用域：', 'Workspace: ')}</strong>
              <code>{data?.workspaces.find((w) => w.id === draft.workspace_id)?.name || draft.workspace_id}</code>
            </div>
            {Object.entries(draft.actions).map(([tool, operations]) => (
              <div key={tool}>
                <strong>
                  {t('操作限制', 'Allowed actions')} · <code>{tool}</code>
                </strong>
                <span>{operations.join(', ')}</span>
              </div>
            ))}
            {effectivePreview.checkedHostItems.length > 0 && (
              <div>
                <strong>{t('可访问主机：', 'Hosts: ')}</strong>
                <span>{effectivePreview.checkedHostItems.map((h) => h.name).join('、')}</span>
              </div>
            )}
            {effectivePreview.checkedCloudItems.length > 0 && (
              <div>
                <strong>{t('可访问云账户：', 'Cloud accounts: ')}</strong>
                <span>
                  {effectivePreview.checkedCloudItems
                    .map((c) => {
                      const g = draft.cloud_grants[c.account_id];
                      const lvl = g?.allow_write
                        ? t('读写', 'R/W')
                        : g?.allow_read
                          ? t('只读', 'RO')
                          : t('无权限', 'No access');
                      return `${c.name}(${lvl})`;
                    })
                    .join('、')}
                </span>
              </div>
            )}
            {effectivePreview.checkedGithubItems.length > 0 && (
              <div>
                <strong>{t('可访问 GitHub 账户：', 'GitHub accounts: ')}</strong>
                <span>
                  {effectivePreview.checkedGithubItems
                    .map((gh) => {
                      const g = draft.github_grants[gh.account_id];
                      const lvl = g?.allow_write
                        ? t('读写', 'R/W')
                        : g?.allow_read
                          ? t('只读', 'RO')
                          : t('无权限', 'No access');
                      const name = gh.github_login ? `${gh.label}(@${gh.github_login})` : gh.label;
                      return `${name}[${lvl}]`;
                    })
                    .join('、')}
                </span>
              </div>
            )}
          </div>

          <div>
            <small style={{ color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>
              {t('暴露的 MCP / REST 工具清单', 'Exposed MCP / REST tools')} ({effectivePreview.effectiveTools.length})
            </small>
            <div className="ac-tool-chips">
              {effectivePreview.effectiveTools.length ? (
                effectivePreview.effectiveTools.map((tn) => (
                  <span key={tn} className="ac-mono-chip">
                    {tn}
                  </span>
                ))
              ) : (
                <small className="ui-text-muted">
                  {t('请在「资源权限」中选择资源', 'Select at least one host or cloud account')}
                </small>
              )}
            </div>
          </div>
        </section>
      )}
      {pane === 'connect' && (
        <section className="ac-preview-section">
          <div className="ac-preview-title">
            <span className="ui-inline">
              <ClipboardCopy size={15} />
              {t('客户端接入配置', 'Client config')}
            </span>
            <Select
              selectSize="sm"
              aria-label={t('配置格式', 'Client config format')}
              value={cfgMode}
              onChange={(e) => setCfgMode(e.target.value as Mode)}
              className="ui-w-auto"
            >
              {modes.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </Select>
          </div>
          {!data?.oauth?.public_url_is_https && !origin.startsWith('https://') && (
            <p className="ac-hint">{t('云端客户端需要 HTTPS public_url。', 'Cloud clients require an HTTPS public_url.')}</p>
          )}
          <pre className="ac-code-pre" dir="ltr">
            {snippet.text}
          </pre>
          {snippet.tip && (
            <small style={{ color: 'var(--text-muted)', fontSize: 'var(--font-xs)', lineHeight: 1.45 }}>{snippet.tip}</small>
          )}
          {issuedForSelection && snippet.text.includes('Bearer YOUR_OPSLINK_KEY') && (
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 'var(--font-xs)', cursor: 'pointer' }}>
              <input type="checkbox" checked={embedTokenInCopy} onChange={(e) => setEmbedTokenInCopy(e.target.checked)} />
              {t('复制时自动嵌入刚签发的明文密钥', 'Embed newly issued key in copy')}
            </label>
          )}
          <Button
            size="sm"
            variant="secondary"
            icon={copiedId === 'cfg' ? <Check size={13} /> : <Copy size={13} />}
            onClick={() => {
              const payload =
                embedTokenInCopy && issuedForSelection
                  ? snippet.text.replace('Bearer YOUR_OPSLINK_KEY', `Bearer ${issuedForSelection}`)
                  : snippet.text;
              setEmbedTokenInCopy(false);
              void copyText('cfg', payload);
            }}
          >
            {embedTokenInCopy
              ? t('复制含密钥配置', 'Copy config with key')
              : copiedId === 'cfg'
                ? t('已复制配置', 'Copied')
                : t('一键复制配置片段', 'Copy config snippet')}
          </Button>
          {selectedKey?.kind === 'client' && selectedKey.status === 'active' && (
            <ClientConnectionTest
              key={`${selectedKey.id}:${cfgMode}:${Boolean(issuedForSelection)}`}
              mode={cfgMode}
              origin={origin}
              clientId={selectedKey.id}
              issued={issuedForSelection}
              t={t}
            />
          )}
        </section>
      )}
      {pane === 'preview' && (
        <section className="ac-preview-section">
          <h3 className="ac-preview-title">
            <span className="ui-inline">
              <Play size={15} />
              {t('权限模拟测试 (Dry-Run)', 'Permission Dry-Run')}
            </span>
          </h3>
          <label
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              fontSize: 'var(--font-xs)',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
            }}
          >
            <input type="checkbox" checked={dryLocked} onChange={(e) => setDryLocked(e.target.checked)} />
            <Lock size={13} />
            {t('模拟凭据库已锁定', 'Simulate a locked vault')}
          </label>

          <FormField htmlFor="ac-dry-tool" label={t('测试工具', 'Tool')}>
            <Select
              selectSize="sm"
              id="ac-dry-tool"
              value={dryTool}
              onChange={(e) => {
                setDryTool(e.target.value);
                setDryResult(null);
              }}
            >
              {(data?.tool_catalog || [])
                .filter((tc) => tc.category !== 'status')
                .map((tc) => (
                  <option key={tc.name} value={tc.name}>
                    {tc.name} ({tc.scope || 'host'})
                  </option>
                ))}
            </Select>
          </FormField>

          {dryTool === 'cloud_api_call' ? (
            <>
              <FormField htmlFor="ac-dry-cloud" label={t('目标云账户', 'Target cloud account')}>
                <Select
                  selectSize="sm"
                  id="ac-dry-cloud"
                  value={dryAccountId}
                  onChange={(e) => setDryAccountId(e.target.value)}
                >
                  {workspaceClouds.map((c) => (
                    <option key={c.account_id} value={c.account_id}>
                      {c.name} ({c.provider} · {c.owner_ws_name})
                    </option>
                  ))}
                </Select>
              </FormField>
              <div className="ac-list-filters">
                <FormField htmlFor="ac-dry-cloud-method" label="Method">
                  <Select
                    selectSize="sm"
                    id="ac-dry-cloud-method"
                    value={dryCloudMethod}
                    onChange={(e) => setDryCloudMethod(e.target.value)}
                  >
                    {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </Select>
                </FormField>
                <FormField htmlFor="ac-dry-cloud-path" label="Path">
                  <Input
                    inputSize="sm"
                    id="ac-dry-cloud-path"
                    value={dryCloudPath}
                    onChange={(e) => setDryCloudPath(e.target.value)}
                    placeholder="/zones"
                  />
                </FormField>
              </div>
            </>
          ) : dryTool === 'github_api_call' || dryTool === 'github_repos_list' || dryTool === 'github_repo_get' ? (
            <>
              <FormField htmlFor="ac-dry-gh" label={t('目标 GitHub 账户', 'Target GitHub account')}>
                <Select
                  selectSize="sm"
                  id="ac-dry-gh"
                  value={dryGithubAccountId}
                  onChange={(e) => setDryGithubAccountId(e.target.value)}
                >
                  {workspaceGithub.map((g) => (
                    <option key={g.account_id} value={g.account_id}>
                      {g.label} {g.github_login ? `(@${g.github_login})` : ''}
                    </option>
                  ))}
                </Select>
              </FormField>
              {dryTool === 'github_api_call' && (
                <div className="ac-list-filters">
                  <FormField htmlFor="ac-dry-gh-method" label="Method">
                    <Select
                      selectSize="sm"
                      id="ac-dry-gh-method"
                      value={dryGithubMethod}
                      onChange={(e) => setDryGithubMethod(e.target.value)}
                    >
                      {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </Select>
                  </FormField>
                  <FormField htmlFor="ac-dry-gh-path" label="Path">
                    <Input
                      inputSize="sm"
                      id="ac-dry-gh-path"
                      value={dryGithubPath}
                      onChange={(e) => setDryGithubPath(e.target.value)}
                      placeholder="/repos/owner/repo"
                    />
                  </FormField>
                </div>
              )}
            </>
          ) : dryTool !== 'cloud_accounts_list' &&
            dryTool !== 'github_accounts_list' &&
            dryTool !== 'hosts_list' &&
            dryTool !== 'fleet_status' ? (
            <FormField htmlFor="ac-dry-host" label={t('目标主机', 'Target host')}>
              <Select selectSize="sm" id="ac-dry-host" value={dryHostId} onChange={(e) => setDryHostId(e.target.value)}>
                {workspaceHosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name} ({h.hostname})
                  </option>
                ))}
              </Select>
            </FormField>
          ) : null}

          {(dryTool === 'server_exec' || dryTool === 'terminal_send') && (
            <FormField htmlFor="ac-dry-command" label={t('模拟命令', 'Sample command')}>
              <Input
                inputSize="sm"
                id="ac-dry-command"
                value={dryCommand}
                onChange={(e) => setDryCommand(e.target.value)}
                placeholder="uptime / rm -rf /tmp/x"
              />
              <div className="ui-flex-row ui-mt-2">
                {['uptime', 'rm -rf /tmp/x', 'docker rm -f web'].map((cmd) => (
                  <button
                    key={cmd}
                    type="button"
                    className="ac-mono-chip"
                    style={{ cursor: 'pointer' }}
                    onClick={() => setDryCommand(cmd)}
                  >
                    {cmd}
                  </button>
                ))}
              </div>
            </FormField>
          )}

          {dryTool === 'container_action' && (
            <FormField htmlFor="ac-dry-container" label={t('容器动作', 'Container action')}>
              <Select
                selectSize="sm"
                id="ac-dry-container"
                value={dryContainerAction}
                onChange={(e) => setDryContainerAction(e.target.value)}
              >
                <option value="restart">restart</option>
                <option value="start">start</option>
                <option value="stop">stop</option>
              </Select>
            </FormField>
          )}

          <Button variant="primary" size="sm" loading={dryBusy} icon={<Play size={13} />} onClick={() => void runDryRun()}>
            {t('运行权限模拟', 'Run Dry-Run')}
          </Button>

          {dryError && <ErrorBanner message={dryError} onDismiss={() => setDryError('')} />}

          {dryResult && (
            <div className="ac-dryrun-result" data-verdict={dryResult.decision} role="status">
              <div className="ui-flex-between">
                <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--font-md)' }}>
                  {dryResult.decision === 'allow' ? (
                    <CheckCircle2 size={16} className="ui-text-success" />
                  ) : dryResult.decision === 'approval' ? (
                    <AlertTriangle size={16} className="ui-text-warning" />
                  ) : (
                    <XCircle size={16} className="ui-text-danger" />
                  )}
                  {dryResult.decision === 'allow'
                    ? t('放行 (Allow)', 'Allow')
                    : dryResult.decision === 'approval'
                      ? t('需面板审批 (Approval)', 'Approval Required')
                      : t('拒绝 (Deny)', 'Denied')}
                </strong>
                <span className="ac-mono-chip">{dryResult.reason_code}</span>
              </div>
              <div style={{ fontSize: 'var(--font-xs)', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                {dryResult.reason}
              </div>
              {(dryResult.missing_scope || dryResult.guardrail) && (
                <div className="ui-flex-row">
                  {dryResult.missing_scope && <span className="ac-mono-chip">missing_scope: {dryResult.missing_scope}</span>}
                  {dryResult.guardrail && <span className="ac-mono-chip">guardrail: {dryResult.guardrail}</span>}
                </div>
              )}
              <ul className="ac-check-list">
                {dryResult.checks.map((ck, idx) => (
                  <li key={idx}>
                    {ck.ok ? (
                      <Check size={13} style={{ color: 'var(--color-success)', flexShrink: 0, marginTop: 2 }} />
                    ) : (
                      <XCircle size={13} style={{ color: 'var(--color-danger)', flexShrink: 0, marginTop: 2 }} />
                    )}
                    <span>{ck.detail}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}
    </div>
  );

  const refreshButton = (
    <Button
      className="ac-refresh"
      icon={<RefreshCw size={15} />}
      loading={refreshing}
      disabled={saving}
      onClick={() => void fetchOverview()}
      title={t('刷新授权中心', 'Refresh Access Center')}
      aria-label={t('刷新授权中心', 'Refresh Access Center')}
    />
  );

  return (
    <div className="ac-shell">
      <div className="ac-page" hidden={Boolean(selectedRef)}>
        <header className="ac-page-heading">
          <div>
            <h1 ref={!selectedRef ? headingRef : undefined} tabIndex={-1}>
              {t('授权中心', 'Access Center')}
            </h1>
            <p>
              {t('管理客户端密钥、OAuth 应用和资源访问权限。', 'Manage access keys, OAuth apps and resource permissions.')}
            </p>
          </div>
          <div className="ac-actions">
            {refreshButton}
            {topTab === 'keys' && (
              <Button variant="primary" icon={<Plus size={16} />} disabled={!data} onClick={() => openEditor()}>
                {t('新建密钥', 'New key')}
              </Button>
            )}
            {topTab === 'oauth' && (
              <Button
                aria-label={t('手动注册 OAuth 客户端', 'Register OAuth client')}
                variant="primary"
                icon={<Plus size={14} />}
                onClick={() => {
                  setOauthClientName('');
                  setOauthRedirectUris('');
                  setOauthAuthMethod('client_secret_post');
                  setOauthModalOpen(true);
                }}
              >
                {t('注册应用', 'Register app')}
              </Button>
            )}
            {topTab === 'approvals' && onOpenApprovals && (
              <Button onClick={onOpenApprovals}>{t('全部审批', 'All approvals')}</Button>
            )}
          </div>
        </header>
        <AccessTabs<typeof topTab>
          panel="ac-directory"
          label={t('授权中心视图', 'Access Center views')}
          active={topTab}
          onChange={(next) => {
            setTopTab(next);
            setAuditKey('');
            if (next !== 'oauth') setIssuedOAuthApp(null);
          }}
          items={[
            { id: 'keys', icon: <KeyRound size={16} />, label: t('客户端授权', 'Access keys'), count: data?.keys.length },
            {
              id: 'oauth',
              icon: <Bot size={16} />,
              label: t('OAuth 应用', 'OAuth apps'),
              count: data?.oauth?.clients.length ?? 0,
            },
            { id: 'services', icon: <Server size={16} />, label: t('服务账户', 'Service accounts') },
            {
              id: 'approvals',
              icon: <ShieldCheck size={16} />,
              label: t('审批队列', 'Approvals'),
              count: pendingApprovalsCount || undefined,
            },
            { id: 'calls', icon: <History size={16} />, label: t('调用审计', 'Call log') },
          ]}
        />
        <div className="ac-page-panel" role="tabpanel" id="ac-directory" aria-labelledby={'ac-directory-' + topTab}>
          {loadError && <ErrorBanner message={loadError} onRetry={() => void fetchOverview()} />}
          {loading && !data && <Skeleton rows={4} />}
          {data && (
            <div hidden={topTab !== 'keys'}>
              <AccessDirectory
                data={data}
                wsFilter={wsFilter}
                setWsFilter={setWsFilter}
                openKey={openEditor}
                copyUrl={(url) => void copyText('mcp-url', url)}
                copied={copiedId === 'mcp-url'}
                openGuide={() => setMcpGuideOpen(true)}
              />
            </div>
          )}
          {data && topTab === 'services' && (
            <ServiceAccounts data={data} initial={wsFilter} edit={openEditor} />
          )}
          {data &&
            (topTab === 'oauth' ? (
              <div className="ac-oauth-wrap">
                {issuedOAuthApp && (
                  <div className="ac-issued-banner" style={{ margin: 0 }} role="status">
                    <div className="ui-inline-md">
                      <ShieldCheck size={17} className="ui-text-success" />
                      <strong className="ui-text-sm">
                        {t(
                          `已注册 OAuth 客户端「${issuedOAuthApp.client_name}」（Client Secret 仅显示一次）：`,
                          `Registered OAuth client "${issuedOAuthApp.client_name}" (Client Secret shown once):`,
                        )}
                      </strong>
                    </div>
                    <div className="ac-issued-token" dir="ltr">
                      <span>
                        client_id: {issuedOAuthApp.client_id}
                        {issuedOAuthApp.client_secret ? `  |  client_secret: ${issuedOAuthApp.client_secret}` : ''}
                      </span>
                    </div>
                    <div className="ui-inline">
                      <Button
                        size="sm"
                        variant="primary"
                        icon={copiedId === 'oauth-id' ? <Check size={13} /> : <Copy size={13} />}
                        onClick={() => void copyText('oauth-id', issuedOAuthApp.client_id)}
                      >
                        {t('复制 ID', 'Copy ID')}
                      </Button>
                      {issuedOAuthApp.client_secret && (
                        <Button
                          size="sm"
                          variant="secondary"
                          icon={copiedId === 'oauth-sec' ? <Check size={13} /> : <Copy size={13} />}
                          onClick={() => void copyText('oauth-sec', issuedOAuthApp.client_secret || '')}
                        >
                          {t('复制 Secret', 'Copy Secret')}
                        </Button>
                      )}
                      <Button size="sm" variant="ghost" onClick={() => setIssuedOAuthApp(null)}>
                        {t('关闭', 'Dismiss')}
                      </Button>
                    </div>
                  </div>
                )}

                <details className="ac-discovery">
                  <summary>
                    <Link2 size={16} />
                    {t('OAuth 2.1 发现端点', 'OAuth 2.1 discovery endpoints')}
                    <ChevronDown size={16} />
                  </summary>
                  <div className="ac-oauth-endpoints">
                    {(
                      [
                        ['mcp', t('标准 MCP 端点 (Streamable HTTP)', 'Standard MCP Endpoint'), '/mcp'],
                        ['prm', 'RFC 9728 Protected Resource Metadata', '/.well-known/oauth-protected-resource/mcp'],
                        ['asm', 'RFC 8414 Authorization Server Metadata', '/.well-known/oauth-authorization-server'],
                        ['authz', t('浏览器登录授权端点', 'Authorization Endpoint'), '/oauth/authorize'],
                        ['token', t('令牌签发与刷新端点', 'Token Endpoint'), '/oauth/token'],
                        ['dcr', 'RFC 7591 Dynamic Client Registration', '/oauth/register'],
                      ] as const
                    ).map(([key, label, path]) => {
                      const fullUrl = `${(data?.origin || location.origin).replace(/\/$/, '')}${path}`;
                      return (
                        <div key={key} className="ac-oauth-endpoint-item">
                          <small>{label}</small>
                          <div className="ac-oauth-endpoint-row">
                            <code dir="ltr">{fullUrl}</code>
                            <Button
                              size="sm"
                              variant="ghost"
                              icon={copiedId === `ep-${key}` ? <Check size={12} /> : <Copy size={12} />}
                              onClick={() => void copyText(`ep-${key}`, fullUrl)}
                            >
                              {copiedId === `ep-${key}` ? t('已复制', 'Copied') : t('复制', 'Copy')}
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </details>

                <section className="ac-apps">
                  <div className="ac-card-head">
                    <h2 className="ac-card-title">
                      {t('已注册应用', 'Registered apps')} ({data?.oauth?.clients.length ?? 0})
                    </h2>
                    <StatusBadge
                      tone="info"
                      dot={false}
                      label={t(
                        `活跃令牌会话：${data?.oauth?.active_sessions_count ?? 0}`,
                        `Active sessions: ${data?.oauth?.active_sessions_count ?? 0}`,
                      )}
                    />
                  </div>
                  {!data?.oauth?.clients.length ? (
                    <EmptyState
                      icon={<Bot size={20} />}
                      title={t('暂无 OAuth AI 客户端连接', 'No OAuth AI clients connected yet')}
                      description={t(
                        '在客户端填写 MCP 连接地址。通过浏览器完成授权后，应用会出现在这里。',
                        'Paste the MCP URL into ChatGPT, Antigravity, Claude, or Cursor and sign in to connect.',
                      )}
                      actions={
                        <Button size="sm" variant="secondary" onClick={() => setMcpGuideOpen(true)}>
                          {t('查看连接步骤', 'View Connect Guide')}
                        </Button>
                      }
                    />
                  ) : (
                    <div className="ac-oauth-grid">
                      {(data?.oauth?.clients || []).map((c) => (
                        <div key={c.client_id} className="ac-oauth-client-card">
                          <div className="ac-key-row-top">
                            <strong style={{ fontSize: 'var(--font-md)' }}>{c.client_name}</strong>
                            <StatusBadge
                              tone={c.active_sessions > 0 ? 'success' : 'neutral'}
                              label={
                                c.active_sessions > 0
                                  ? t(`${c.active_sessions} 活跃会话`, `${c.active_sessions} active`)
                                  : t('无活跃会话', 'Idle')
                              }
                            />
                          </div>
                          <div className="ac-key-badges">
                            <span className="ac-mono-chip">{c.registration_source.toUpperCase()}</span>
                            <span className="ac-mono-chip">{c.token_endpoint_auth_method}</span>
                            <span className="ac-mono-chip" dir="ltr">
                              {c.client_id.slice(0, 18)}…
                            </span>
                          </div>
                          <div className="ac-oauth-uris">
                            {c.redirect_uris.map((u, idx) => (
                              <code key={idx} dir="ltr">
                                {u}
                              </code>
                            ))}
                          </div>
                          <div className="ac-key-meta">
                            <span>
                              {t('创建：', 'Created: ')}
                              {fmtDate(c.created_at)}
                            </span>
                            <span>
                              {t('最近使用：', 'Last used: ')}
                              {fmtDate(c.last_used_at)}
                            </span>
                          </div>
                          <div className="ui-inline-md" style={{ marginTop: 2 }}>
                            {c.active_sessions > 0 && (
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() =>
                                  setConfirmDlg({
                                    title: t(
                                      `吊销「${c.client_name}」的全部 OAuth 会话`,
                                      `Revoke OAuth sessions for "${c.client_name}"`,
                                    ),
                                    impacts: [
                                      t(
                                        `该客户端当前 ${c.active_sessions} 个访问令牌和刷新令牌将立即失效`,
                                        `${c.active_sessions} active access & refresh token(s) will stop working immediately`,
                                      ),
                                      t(
                                        '客户端需重新走浏览器授权流程才能再次连接',
                                        'The client must re-authorize in browser to reconnect',
                                      ),
                                    ],
                                    confirmLabel: t('确认吊销', 'Revoke'),
                                    onConfirm: async () => {
                                      await request(
                                        `/access-center/oauth/clients/${encodeURIComponent(c.client_id)}/revoke-tokens`,
                                        {
                                          method: 'POST',
                                        },
                                      );
                                      toast.push(t('已吊销 OAuth 会话', 'OAuth sessions revoked'), 'success');
                                      await fetchOverview();
                                    },
                                  })
                                }
                              >
                                {t('吊销会话', 'Revoke sessions')}
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="danger"
                              icon={<Trash2 size={13} />}
                              onClick={() =>
                                setConfirmDlg({
                                  title: t(
                                    `删除 OAuth 客户端「${c.client_name}」`,
                                    `Delete OAuth client "${c.client_name}"`,
                                  ),
                                  impacts: [
                                    t(
                                      '将同时吊销该客户端全部活跃 OAuth 令牌',
                                      'All active OAuth tokens for this client will be revoked',
                                    ),
                                    t(
                                      '已关联的 Access Key 本身不受删除影响',
                                      'Underlying Access Key records remain in Access Center',
                                    ),
                                  ],
                                  confirmLabel: t('确认删除', 'Delete'),
                                  onConfirm: async () => {
                                    await request(`/access-center/oauth/clients/${encodeURIComponent(c.client_id)}`, {
                                      method: 'DELETE',
                                    });
                                    toast.push(t('已删除 OAuth 客户端', 'OAuth client deleted'), 'success');
                                    await fetchOverview();
                                  },
                                })
                              }
                            >
                              {t('删除', 'Delete')}
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : topTab === 'approvals' ? (
              <div>
                <Approvals
                  rows={data?.requests || []}
                  host={hostNameLookup}
                  busy={saving}
                  t={t}
                  decide={async (id, approve) => {
                    await request('/clients/requests/' + encodeURIComponent(id), {
                      method: 'POST',
                      body: JSON.stringify({ approve }),
                    });
                    toast.push(approve ? t('已批准执行', 'Approved') : t('已拒绝该请求', 'Rejected'), 'success');
                    await fetchOverview();
                  }}
                  cancel={async (id) => {
                    await request('/clients/requests/' + encodeURIComponent(id) + '/cancel', { method: 'POST' });
                    toast.push(t('已取消请求', 'Cancelled'), 'success');
                    await fetchOverview();
                  }}
                />
              </div>
            ) : topTab === 'calls' ? (
              <div>
                <Calls
                  revision={data?.server_time || 0}
                  initial={auditKey}
                  credentials={(data?.keys || [])
                    .filter((k) => k.kind === 'client')
                    .map((k) => ({ id: k.id, name: k.name, hint: k.hint }))}
                  host={hostNameLookup}
                  t={t}
                />
              </div>
            ) : null)}
        </div>
      </div>
      {selectedRef && (
        <section className="ac-page ac-col--editor" aria-label={t('密钥授权配置', 'Access key editor')}>
          <div className="ac-editor-bar">
            <button type="button" className="ac-back" disabled={saving} onClick={() => selectWithGuard(closeEditor)}>
              <ArrowLeft size={15} />
              {t('返回列表', 'Back to keys')}
            </button>
            <div className="ac-page-heading">
              <div className="ac-editor-identity">
                <h1 ref={headingRef} tabIndex={-1}>
                  {draft.id ? draft.name || selectedKey?.name : t('新建客户端密钥', 'New access key')}
                </h1>
                {selectedKey && <KeyStatus status={selectedKey.status} />}
                <DirtyBadge dirty={isDirty} />
                {selectedKey && (
                  <p>
                    <code>{selectedKey.hint}…</code> · {selectedKey.workspace_name}
                  </p>
                )}
              </div>
              <div className="ac-actions">
                {selectedKey?.kind === 'client' && (
                  <Button
                    disabled={saving}
                    title={t('查看此密钥的调用审计', 'View calls for this key')}
                    aria-label={t('查看此密钥的调用审计', 'View calls for this key')}
                    icon={<History size={16} />}
                    onClick={() =>
                      selectWithGuard(() => {
                        setAuditKey(selectedKey.id);
                        setTopTab('calls');
                        closeEditor();
                      })
                    }
                  />
                )}
                {refreshButton}
                {isDirty && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={saving}
                    onClick={() => {
                      if (selectedKey && data) {
                        const d = keyToDraft(selectedKey, data.cloud_accounts);
                        setDraft(d);
                        setBaseline(serializeDraft(d));
                      } else {
                        const d = makeEmptyDraft(wsFilter || 'personal');
                        setDraft(d);
                        setBaseline(serializeDraft(d));
                      }
                      setSaveError('');
                    }}
                  >
                    {t('还原', 'Reset')}
                  </Button>
                )}
                <Button
                  variant="primary"
                  size="sm"
                  loading={saving}
                  disabled={
                    saving ||
                    refreshing ||
                    Boolean(loadError) ||
                    !draft.name.trim() ||
                    needsResource ||
                    (Boolean(selectedKey) && (selectedKey!.status === 'revoked' || selectedKey!.status === 'expired')) ||
                    (Boolean(draft.id) && (!isDirty || !selectedKey))
                  }
                  onClick={() => void executeAtomicSave()}
                >
                  {draft.id ? t('保存更改', 'Save changes') : t('创建并签发密钥', 'Issue key')}
                </Button>
              </div>
            </div>
          </div>
          <AccessTabs<typeof pane>
            panel="ac-key-panel"
            label={t('密钥详情', 'Key details')}
            active={pane}
            onChange={setPane}
            items={[
              { id: 'general', icon: <Sliders size={15} />, label: t('基本设置', 'General') },
              { id: 'resources', icon: <Server size={15} />, label: t('资源权限', 'Resources'), count: resourceCount },
              { id: 'security', icon: <ShieldCheck size={15} />, label: t('安全策略', 'Policies') },
              { id: 'preview', icon: <Play size={15} />, label: t('预览与模拟', 'Preview & test') },
              { id: 'connect', icon: <ClipboardCopy size={15} />, label: t('接入配置', 'Connect') },
            ]}
          />
          <div id="ac-key-panel" role="tabpanel" aria-labelledby={'ac-key-panel-' + pane} className="ac-page-panel">
            {issuedToken && (
              <div className="ac-issued-banner" role="status">
                <div className="ui-inline-md">
                  <ShieldCheck size={17} className="ui-text-success" />
                  <strong className="ui-text-sm">
                    {t(
                      `「${issuedToken.name}」新令牌仅显示一次（120 秒后自动隐藏）：`,
                      `New token for "${issuedToken.name}" (shown once, clears in 120s):`,
                    )}
                  </strong>
                </div>
                <div className="ac-issued-token" dir="ltr">
                  <span>{issuedToken.token}</span>
                </div>
                <div className="ui-inline">
                  <Button
                    size="sm"
                    variant="primary"
                    icon={copiedId === 'issued' ? <Check size={13} /> : <Copy size={13} />}
                    onClick={() => void copyText('issued', issuedToken.token)}
                  >
                    {copiedId === 'issued' ? t('已复制', 'Copied') : t('复制密钥', 'Copy key')}
                  </Button>
                  <Button size="sm" variant="ghost" icon={<EyeOff size={13} />} onClick={() => setIssuedToken(null)}>
                    {t('隐藏', 'Hide')}
                  </Button>
                </div>
              </div>
            )}

            {loadError && <ErrorBanner message={loadError} onRetry={() => void fetchOverview()} />}
            {!loadError && !refreshing && draft.id && !selectedKey && (
              <ErrorBanner message={t('该密钥已不存在，请返回列表。', 'Key no longer available. Return to the list.')} />
            )}
            {saveError && <ErrorBanner message={saveError} onDismiss={() => setSaveError('')} />}

            {needsResource && pane === 'general' && (
              <div className="ui-inline-md">
                <span className="ui-text-muted ui-text-sm">
                  {t(
                    '签发前请至少选择一个资源或主机标签。',
                    'Select at least one resource or host tag before issuing a key.',
                  )}
                </span>
                <Button size="sm" variant="secondary" onClick={() => setPane('resources')}>
                  {t('选择资源', 'Choose resources')}
                </Button>
              </div>
            )}
            {selectedKey && (selectedKey.previous_until || 0) > Date.now() / 1000 && (
              <ErrorBanner
                tone="info"
                title={t('新旧令牌并行轮换中', 'Zero-downtime rotation active')}
                message={t(
                  `旧令牌 ${selectedKey.previous_hint || ''}… 将于 ${fmtDate(selectedKey.previous_until)} 失效。确认所有客户端切换后可立即结束并行。`,
                  `Old token ${selectedKey.previous_hint || ''}… expires at ${fmtDate(selectedKey.previous_until)}.`,
                )}
                onRetry={() => void runLifecycle(selectedKey, 'end_overlap')}
                retryLabel={t('立即结束并行', 'End overlap')}
              />
            )}

            {pane === 'general' && (
              <div className="ac-general">
                <section className="ac-card">
                  <div className="ac-card-head">
                    <h2 className="ac-card-title">{t('密钥信息', 'Key details')}</h2>
                    {selectedKey && (
                      <small className="ui-text-muted">
                        {t('到期：', 'Expires: ')}
                        {fmtDate(selectedKey.expires)}
                      </small>
                    )}
                  </div>

                  <div className="ac-form-grid">
                    <FormField htmlFor="ac-name" label={t('密钥名称', 'Key name')} required>
                      <Input
                        id="ac-name"
                        value={draft.name}
                        maxLength={100}
                        placeholder={t('例如：Claude 生产巡检 / CI 部署', 'e.g. Claude Prod / CI Bot')}
                        onChange={(e) => setDraft((p) => ({ ...p, name: e.target.value }))}
                      />
                    </FormField>

                    <FormField
                      htmlFor="ac-workspace"
                      label={t('绑定工作空间', 'Workspace scope')}
                      hint={t(
                        '切换空间会清除已选资源和主机标签。',
                        'Changing workspace clears selected resources and host tags.',
                      )}
                    >
                      <Select
                        id="ac-workspace"
                        value={draft.workspace_id}
                        disabled={draft.kind === 'workspace'}
                        onChange={(e) => {
                          const nextWs = e.target.value;
                          setSelectedOnly(false);
                          setResourceQuery('');
                          setExpandedHost(null);
                          setDraft((p) => ({
                            ...p,
                            workspace_id: nextWs,
                            host_preset: 'readonly',
                            host_ids: [],
                            host_tags: '',
                            host_roles: {},
                            cloud_grants: {},
                            github_grants: {},
                          }));
                        }}
                      >
                        {(data?.workspaces || []).map((w) => (
                          <option key={w.id} value={w.id}>
                            {w.kind === 'personal' ? '' : `${w.organization} / `}
                            {w.name}
                          </option>
                        ))}
                      </Select>
                    </FormField>

                    <FormField htmlFor="ac-note" label={t('备注', 'Note')}>
                      <Input
                        id="ac-note"
                        value={draft.note}
                        maxLength={240}
                        placeholder={t('用途说明（请勿填密钥或密码）', 'Purpose note (no secrets)')}
                        onChange={(e) => setDraft((p) => ({ ...p, note: e.target.value }))}
                      />
                    </FormField>

                    <FormField
                      htmlFor="ac-validity"
                      label={
                        draft.id
                          ? t('延长有效期（天，留空不变）', 'Extend validity (days, optional)')
                          : t('有效期（天）', 'Validity (days)')
                      }
                    >
                      <Input
                        type="number"
                        min={1}
                        max={365}
                        id="ac-validity"
                        value={draft.days}
                        placeholder={draft.id ? t('保留当前到期时间', 'Keep current expiry') : '30'}
                        onChange={(e) => setDraft((p) => ({ ...p, days: e.target.value }))}
                      />
                    </FormField>
                  </div>

                  {selectedKey?.oauth && (
                    <div className="ac-oauth-session-strip">
                      <div className="ui-inline-md" style={{ flexWrap: 'wrap' }}>
                        <Bot size={15} />
                        <strong className="ui-text-sm">
                          {t(
                            `已通过 OAuth 2.1 直连「${selectedKey.oauth.client_name}」`,
                            `Connected via OAuth 2.1 ("${selectedKey.oauth.client_name}")`,
                          )}
                        </strong>
                        <StatusBadge
                          tone="success"
                          dot={false}
                          label={t(
                            `${selectedKey.oauth.active_sessions} 个活跃令牌`,
                            `${selectedKey.oauth.active_sessions} active token(s)`,
                          )}
                        />
                        <small className="ui-text-muted">
                          {t(
                            '权限变更或轮换后，客户端需要重新授权。',
                            'Permission changes and rotation require new consent.',
                          )}
                        </small>
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() =>
                          setConfirmDlg({
                            title: t(
                              `吊销「${selectedKey.name}」的 OAuth 令牌`,
                              `Revoke OAuth tokens for "${selectedKey.name}"`,
                            ),
                            impacts: [
                              t(
                                '关联的 ChatGPT / Antigravity / AI 客户端需重新登录授权',
                                'Connected AI clients must re-authorize via browser',
                              ),
                              t('本密钥的权限配置与静态 API Key 仍将保留', 'Key policy and static API key remain intact'),
                            ],
                            confirmLabel: t('吊销 OAuth 会话', 'Revoke OAuth'),
                            onConfirm: async () => {
                              await request(
                                `/access-center/oauth/keys/${encodeURIComponent(selectedKey.id)}/revoke-tokens`,
                                {
                                  method: 'POST',
                                },
                              );
                              toast.push(t('已吊销该密钥的全部 OAuth 会话', 'OAuth sessions revoked'), 'success');
                              await fetchOverview();
                            },
                          })
                        }
                      >
                        {t('吊销 OAuth 会话', 'Revoke OAuth')}
                      </Button>
                    </div>
                  )}

                  {selectedKey && (
                    <div className="ac-lifecycle-row">
                      {selectedKey.status === 'active' && (
                        <Button
                          size="sm"
                          variant="secondary"
                          icon={<RotateCw size={13} />}
                          disabled={saving}
                          onClick={() => setRotateModal({ item: selectedKey, grace: 600 })}
                        >
                          {t('无感轮换', 'Seamless rotate')}
                        </Button>
                      )}
                      {(selectedKey.status === 'active' || selectedKey.status === 'disabled') && (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={saving}
                          onClick={() => {
                            const disabling = !selectedKey.disabled;
                            setConfirmDlg({
                              title: disabling
                                ? t(`停用密钥「${selectedKey.name}」`, `Disable "${selectedKey.name}"`)
                                : t(`重新启用「${selectedKey.name}」`, `Re-enable "${selectedKey.name}"`),
                              impacts: disabling
                                ? [
                                    t(
                                      '密钥将立即停止访问所有主机和云 API',
                                      'Immediately pauses all host and cloud API access',
                                    ),
                                    t('可随时重新启用而无需更换令牌', 'Can be re-enabled later without changing the token'),
                                  ]
                                : [
                                    t(
                                      '持有者将恢复对已勾选主机和云账户的访问',
                                      'Restores access to authorized hosts and cloud accounts',
                                    ),
                                  ],
                              confirmLabel: disabling ? t('确认停用', 'Disable') : t('确认启用', 'Enable'),
                              danger: disabling,
                              onConfirm: () => runLifecycle(selectedKey, disabling ? 'disable' : 'enable'),
                            });
                          }}
                        >
                          {selectedKey.disabled ? t('重新启用', 'Enable') : t('停用', 'Disable')}
                        </Button>
                      )}
                      {selectedKey.status !== 'revoked' && (
                        <Button
                          size="sm"
                          variant="danger"
                          disabled={saving}
                          onClick={() =>
                            setConfirmDlg({
                              title: t(`永久撤销密钥「${selectedKey.name}」`, `Revoke "${selectedKey.name}"`),
                              description: t(
                                '撤销后令牌立即永久失效，无法恢复。',
                                'The token becomes permanently invalid immediately.',
                              ),
                              impacts: [
                                t(
                                  `令牌 ${selectedKey.hint}… 及其并行旧令牌立即失效`,
                                  `Token ${selectedKey.hint}… and any overlap token stop immediately`,
                                ),
                                t(
                                  '自动销毁该密钥关联的后台 SSH 与云账户独立托付副本',
                                  'Destroys all unattended SSH & cloud grant copies for this key',
                                ),
                              ],
                              confirmLabel: t('确认撤销', 'Revoke permanently'),
                              danger: true,
                              onConfirm: () => runLifecycle(selectedKey, 'revoke'),
                            })
                          }
                        >
                          {t('撤销', 'Revoke')}
                        </Button>
                      )}
                      {selectedKey.status === 'revoked' && (
                        <Button
                          size="sm"
                          variant="ghost"
                          icon={<Trash2 size={13} />}
                          disabled={saving}
                          onClick={() =>
                            setConfirmDlg({
                              title: t(`删除密钥「${selectedKey.name}」`, `Delete "${selectedKey.name}"`),
                              description: t(
                                '此操作不可撤销；历史审计与调用日志将保留。',
                                'Permanent deletion; audit logs remain preserved.',
                              ),
                              impacts: [
                                t(
                                  `永久移除密钥「${selectedKey.name}」(${selectedKey.hint}…)`,
                                  `Removes key "${selectedKey.name}" (${selectedKey.hint}…)`,
                                ),
                                t('清除所有关联的主机与云账户授权副本', 'Purges all host and cloud delegation copies'),
                              ],
                              confirmLabel: t('确认删除', 'Delete key'),
                              danger: true,
                              onConfirm: () => runLifecycle(selectedKey, 'delete'),
                            })
                          }
                        >
                          {t('删除', 'Delete')}
                        </Button>
                      )}
                    </div>
                  )}
                </section>

                <section className="ac-card">
                  <div className="ac-card-head">
                    <h2 className="ac-card-title">{t('运行模式', 'Execution Mode')}</h2>
                  </div>

                  {/* Permanent Server [unattended] Readiness Status Bar */}
                  <div className="ac-readiness-bar" data-ready={Boolean(data?.unattended.ready)}>
                    <div className="ac-readiness-head">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontWeight: 600 }}>
                        {data?.unattended.ready ? (
                          <CheckCircle2 size={15} className="ui-text-success" />
                        ) : (
                          <AlertTriangle size={15} className="ui-text-warning" />
                        )}
                        {data?.unattended.ready
                          ? t('后台运行密钥就绪', 'Unattended key ready')
                          : t('后台运行密钥未就绪，请使用手动解锁。', 'Unattended key unavailable. Use manual unlock.')}
                      </span>
                      {!data?.unattended.ready && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => setShowSetupGuide((v) => !v)}
                          icon={showSetupGuide ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                        >
                          {showSetupGuide ? t('收起配置指引', 'Hide guide') : t('展开配置指引', 'Setup guide')}
                        </Button>
                      )}
                    </div>
                    {showSetupGuide && !data?.unattended.ready && (
                      <div className="ac-readiness-guide">
                        <small className="ui-text-secondary">
                          {t(
                            '1) 在 /data 目录之外生成 32 字节随机密钥并设置 0400/0600 权限；2) 在 opslink.toml 启用 [unattended] 并重启容器：',
                            '1) Create a 32-byte random key outside /data (mode 0400/0600); 2) Enable [unattended] in opslink.toml and restart:',
                          )}
                        </small>
                        <pre className="ac-code-pre" dir="ltr">
                          {`openssl rand 32 > /etc/opslink/unattended.key && chmod 0400 /etc/opslink/unattended.key

# opslink.toml
[unattended]
enabled = true
key_file = "/etc/opslink/unattended.key"`}
                        </pre>
                      </div>
                    )}
                  </div>

                  {/* Two Large Radio Cards */}
                  <div className="ac-mode-grid" role="radiogroup" aria-label={t('运行模式选择', 'Execution mode')}>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={draft.run_mode === 'unattended'}
                      className="ac-mode-card"
                      onClick={() => setDraft((p) => ({ ...p, run_mode: 'unattended' }))}
                    >
                      <div className="ac-mode-card-head">
                        <span className="ui-inline">
                          <Unlock size={15} className="ui-text-info" />
                          {t('后台独立运行', 'Unattended Background')}
                        </span>
                      </div>
                      <p>
                        {t(
                          '为已选资源托管凭据副本。退出、锁库或重启后，客户端仍可在授权范围内执行。',
                          'Continues working after logout, vault lock, and restarts. Atomic save automatically seals checked SSH hosts & cloud accounts and revokes unchecked copies.',
                        )}
                      </p>
                    </button>

                    <button
                      type="button"
                      role="radio"
                      aria-checked={draft.run_mode === 'manual'}
                      className="ac-mode-card"
                      onClick={() => setDraft((p) => ({ ...p, run_mode: 'manual' }))}
                    >
                      <div className="ac-mode-card-head">
                        <span className="ui-inline">
                          <Lock size={15} className="ui-text-secondary" />
                          {t('仅手动解锁时运行', 'Manual Unlock Only')}
                        </span>
                      </div>
                      <p>
                        {t(
                          '仅在管理员解锁凭据库时使用 SSH 或云凭据。锁库即停止，不保留后台副本。',
                          'Only executes while an admin holds an unlocked vault session. Zero background delegation copies; returns VAULT_LOCKED immediately when locked.',
                        )}
                      </p>
                    </button>
                  </div>
                </section>
              </div>
            )}
            {pane === 'resources' && (
              <section className="ac-card">
                <div className="ac-card-head">
                  <h2 className="ac-card-title">{t('选择授权资源', 'Grant resource access')}</h2>
                </div>

                <AccessTabs<typeof resourceTab>
                  label={t('资源类型', 'Resource type')}
                  active={resourceTab}
                  panel="ac-resource-panel"
                  onChange={(tab) => {
                    setResourceTab(tab);
                    setResourceQuery('');
                    setSelectedOnly(false);
                  }}
                  items={[
                    {
                      id: 'hosts',
                      icon: <Server size={14} />,
                      label: t('主机', 'Hosts') + ' (' + draft.host_ids.length + '/' + workspaceHosts.length + ')',
                    },
                    {
                      id: 'clouds',
                      icon: <Cloud size={14} />,
                      label:
                        t('云账户', 'Clouds') +
                        ' (' +
                        Object.keys(draft.cloud_grants).length +
                        '/' +
                        workspaceClouds.length +
                        ')',
                    },
                    {
                      id: 'github',
                      icon: <GitBranch size={14} />,
                      label:
                        'GitHub (' +
                        Object.keys(draft.github_grants).length +
                        '/' +
                        workspaceGithub.length +
                        ')',
                    },
                  ]}
                />
                <div
                  className="ac-resource-panel"
                  role="tabpanel"
                  id="ac-resource-panel"
                  aria-labelledby={'ac-resource-panel-' + resourceTab}
                >
                  {hasResources && (
                    <div className="ac-resource-filters">
                      <SearchInput
                        value={resourceQuery}
                        onChange={setResourceQuery}
                        placeholder={t('搜索资源…', 'Search resources…')}
                      />
                      <label>
                        <input type="checkbox" checked={selectedOnly} onChange={(e) => setSelectedOnly(e.target.checked)} />
                        {t('只看已选', 'Selected only')}
                      </label>
                    </div>
                  )}
                  {hasResources && !hasMatches && (
                    <EmptyState
                      title={t('没有匹配的资源', 'No matching resources')}
                      actions={
                        <Button
                          onClick={() => {
                            setResourceQuery('');
                            setSelectedOnly(false);
                          }}
                        >
                          {t('清除筛选', 'Clear filters')}
                        </Button>
                      }
                    />
                  )}

                  {resourceTab === 'hosts' ? (
                    draft.kind === 'workspace' ? (
                      <EmptyState
                        icon={<Server size={18} />}
                        title={t(
                          '此密钥作用域聚焦云账户与工作空间 API',
                          'This workspace key is scoped to cloud & workspace APIs',
                        )}
                        description={t(
                          '此密钥只能配置云账户与工作空间权限。主机访问需要单独创建客户端密钥。',
                          'Configure cloud permissions under the Cloud Accounts tab, or create a workspace-scoped access key if host SSH/SFTP/Docker access is also needed.',
                        )}
                      />
                    ) : (
                      <>
                        {visibleHosts.length > 0 && (
                          <div className="ac-matrix-toolbar">
                            <Button size="sm" onClick={() => toggleVisibleHosts()}>
                              {allPicked ? t('取消全选', 'Deselect all') : t('全选', 'Select all')} ({visibleHosts.length})
                            </Button>
                            <Select
                              selectSize="sm"
                              aria-label={t('批量设置角色预设', 'Batch apply role preset')}
                              disabled={!selectedHosts.length}
                              className="ui-w-auto"
                              value=""
                              onChange={(e) => {
                                if (e.target.value) batchApplyHostPreset(e.target.value as 'readonly' | 'standard' | 'full');
                              }}
                            >
                              <option value="">
                                {t('设置已选主机角色', 'Set selected roles')} ({selectedHosts.length})
                              </option>
                              <option value="readonly">{t('只读监控', 'Read-only Monitor')}</option>
                              <option value="standard">{t('标准运维', 'Standard Ops')}</option>
                              <option value="full">{t('完整执行', 'Full Execution')}</option>
                            </Select>
                            {!!visibleTags.length && (
                              <Select
                                selectSize="sm"
                                className="ui-w-auto"
                                value=""
                                aria-label={t('按标签切换主机选择', 'Toggle selection by tag')}
                                onChange={(e) => {
                                  if (e.target.value) toggleVisibleHosts(e.target.value);
                                }}
                              >
                                <option value="">{t('按标签选择', 'Select by tag')}</option>
                                {visibleTags.map((tag) => (
                                  <option key={tag} value={tag}>
                                    #{tag}
                                  </option>
                                ))}
                              </Select>
                            )}
                          </div>
                        )}
                        {!workspaceHosts.length ? (
                          <EmptyState
                            icon={<Server size={18} />}
                            title={t('当前工作空间暂无可授权主机', 'No hosts in this workspace')}
                            description={t(
                              '请先在主机库添加主机（或将该主机挂载到当前团队工作空间的资源清单中）。',
                              'Add hosts in Host Library or link them to this workspace inventory first.',
                            )}
                          />
                        ) : (
                          <div className="ac-resource-list">
                            {visibleHosts.map((h) => {
                              const checked = draft.host_ids.includes(h.id);
                              const role = draft.host_roles[h.id] || { preset: draft.host_preset, tools: [] };
                              const fpStatus = hostFingerprintStatus(h);
                              const isExpanded = checked && expandedHost === h.id;
                              return (
                                <div className="ac-resource-row" key={h.id} data-checked={checked}>
                                  <div className="ac-resource-main">
                                    <label className="ac-resource-check">
                                      <input type="checkbox" checked={checked} onChange={() => toggleHost(h.id)} />
                                      <div className="ac-resource-info">
                                        <div className="ac-resource-name">
                                          <span>{h.name}</span>
                                          <span
                                            className={`ac-fp-dot ac-fp-dot--${fpStatus}`}
                                            title={
                                              h.known_host_fingerprint || t('尚未记录 SSH 指纹', 'No SSH fingerprint stored')
                                            }
                                          >
                                            {fpStatus === 'verified'
                                              ? t('指纹已确认', 'Verified')
                                              : fpStatus === 'changed'
                                                ? t('指纹已变更', 'Changed')
                                                : t('指纹需确认', 'Unverified')}
                                          </span>
                                          {h.jump_host_id && (
                                            <StatusBadge tone="warning" dot={false} label={t('跳板机', 'Jump')} />
                                          )}
                                        </div>
                                        <div className="ac-resource-sub">
                                          <span>
                                            {h.username}@{h.hostname}:{h.port}
                                          </span>
                                          {h.tags.map((tg) => (
                                            <span key={tg} className="ac-mono-chip">
                                              {tg}
                                            </span>
                                          ))}
                                        </div>
                                      </div>
                                    </label>

                                    {checked && (
                                      <div className="ac-resource-controls">
                                        <Select
                                          selectSize="sm"
                                          aria-label={t(`主机 ${h.name} 角色预设`, `Role preset for ${h.name}`)}
                                          value={role.preset}
                                          onChange={(e) => setHostRolePreset(h.id, e.target.value as HostPreset)}
                                          className="ui-w-auto"
                                        >
                                          <option value="readonly">{t('只读监控', 'Read-only Monitor')}</option>
                                          <option value="standard">{t('标准运维', 'Standard Ops')}</option>
                                          <option value="full">{t('完整执行', 'Full Execution')}</option>
                                          <option value="custom">{t('自定义工具', 'Custom Tools')}</option>
                                        </Select>
                                        {role.preset === 'custom' && (
                                          <Button
                                            size="sm"
                                            variant="ghost"
                                            aria-expanded={isExpanded}
                                            icon={isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                                            onClick={() => setExpandedHost(expandedHost === h.id ? null : h.id)}
                                          >
                                            {role.tools.length} {t('工具', 'tools')}
                                          </Button>
                                        )}
                                      </div>
                                    )}
                                  </div>

                                  {isExpanded && role.preset === 'custom' && (
                                    <div className="ac-tool-picker">
                                      {hostToolsCatalog.map((tool) => (
                                        <label key={tool.name} className="ac-tool-check" title={tool.description}>
                                          <input
                                            type="checkbox"
                                            checked={role.tools.includes(tool.name)}
                                            onChange={() => toggleHostCustomTool(h.id, tool.name)}
                                          />
                                          <span>{tool.name}</span>
                                        </label>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        )}

                        <details style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
                          <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
                            {t('高级：动态只读监控标签 (host_tags)', 'Advanced: Dynamic read-only monitor tags')}
                          </summary>
                          <div className="ui-mt-2">
                            <Input
                              inputSize="sm"
                              value={draft.host_tags}
                              placeholder="staging, edge"
                              onChange={(e) => setDraft((p) => ({ ...p, host_tags: e.target.value }))}
                            />
                            <small>
                              {t(
                                '匹配任一标签的新主机自动获得缓存监控只读视图，不授予 SSH 或写权限。',
                                'Hosts matching any tag automatically gain cached read-only metrics only.',
                              )}
                            </small>
                          </div>
                        </details>
                      </>
                    )
                  ) : resourceTab === 'clouds' ? (
                    /* CLOUD ACCOUNTS TAB */
                    <>
                      {!workspaceClouds.length ? (
                        <EmptyState
                          icon={<Cloud size={18} />}
                          title={t('当前空间暂无可用云账户', 'No cloud accounts in this workspace')}
                          description={t(
                            '请前往「工作空间 → 云账户」添加云凭据，或从其他工作空间显式引用共享到本空间。',
                            'Add cloud accounts under Workspaces → Cloud Accounts or share one into this workspace.',
                          )}
                        />
                      ) : (
                        <div className="ac-resource-list">
                          {visibleClouds.map((c) => {
                            const grant = draft.cloud_grants[c.account_id];
                            const checked = Boolean(grant);
                            const shareReadOnly = !c.vis.allow_write;
                            return (
                              <div className="ac-resource-row" key={c.account_id} data-checked={checked}>
                                <div className="ac-resource-main">
                                  <label className="ac-resource-check">
                                    <input
                                      type="checkbox"
                                      disabled={!c.enabled && !checked}
                                      checked={checked}
                                      onChange={() => toggleCloud(c)}
                                    />
                                    <div className="ac-resource-info">
                                      <div className="ac-resource-name">
                                        <span>{c.name}</span>
                                        <span className="ac-mono-chip">{c.provider}</span>
                                        <StatusBadge status={c.enabled ? c.status : 'disabled'} />
                                        {c.vis.shared ? (
                                          <StatusBadge
                                            tone="info"
                                            dot={false}
                                            label={
                                              t('共享自 ', 'Shared from ') +
                                              c.owner_ws_name +
                                              (c.vis.allow_write ? t(' · 读写', ' · R/W') : t(' · 只读', ' · RO'))
                                            }
                                          />
                                        ) : (
                                          <span className="ac-mono-chip">{t('本空间', 'Local')}</span>
                                        )}
                                      </div>
                                      <div className="ac-resource-sub">
                                        <span>
                                          {c.provider === 'cloudflare' && c.provider_account_id
                                            ? `Account ${c.provider_account_id.slice(0, 8)}…`
                                            : c.region || c.owner_ws_name}
                                        </span>
                                        <span>·</span>
                                        <span>
                                          {c.resource_count} {t('云资源', 'resources')}
                                        </span>
                                        <span>·</span>
                                        <span>
                                          {t('同步：', 'Sync: ')}
                                          {fmtDate(c.last_sync)}
                                        </span>
                                      </div>
                                    </div>
                                  </label>

                                  {checked && grant && (
                                    <div className="ac-resource-controls">
                                      <Select
                                        selectSize="sm"
                                        aria-label={t(`云账户 ${c.name} 权限预设`, `Permission preset for ${c.name}`)}
                                        value={grant.permission_preset}
                                        onChange={(e) => setCloudPreset(c, e.target.value as CloudPreset)}
                                        className="ui-w-auto"
                                      >
                                        <option value="read">{t('只读', 'Read-only')}</option>
                                        {!shareReadOnly && (
                                          <>
                                            <option value="delete_approval">
                                              {t('删除需审批', 'Delete requires approval')}
                                            </option>
                                            <option value="read_write">{t('完整读写', 'Full Read/Write')}</option>
                                            <option value="custom">{t('自定义', 'Custom')}</option>
                                          </>
                                        )}
                                      </Select>
                                    </div>
                                  )}
                                </div>

                                {checked && grant && grant.permission_preset === 'custom' && !shareReadOnly && (
                                  <div
                                    style={{
                                      display: 'flex',
                                      flexWrap: 'wrap',
                                      alignItems: 'center',
                                      gap: 12,
                                      paddingTop: 8,
                                      borderTop: '1px dashed var(--border-subtle)',
                                      fontSize: 'var(--font-xs)',
                                    }}
                                  >
                                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                      <input
                                        type="checkbox"
                                        checked={grant.allow_read}
                                        disabled={grant.allow_write}
                                        onChange={(e) =>
                                          setDraft((p) => ({
                                            ...p,
                                            cloud_grants: {
                                              ...p.cloud_grants,
                                              [c.account_id]: { ...grant, allow_read: e.target.checked },
                                            },
                                          }))
                                        }
                                      />
                                      {t('允许读取 (GET/Describe)', 'Allow read')}
                                      {grant.allow_write && (
                                        <small>{t('（写入需要读取权限）', ' (required for writes)')}</small>
                                      )}
                                    </label>
                                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                      <input
                                        type="checkbox"
                                        checked={grant.allow_write}
                                        onChange={(e) =>
                                          setDraft((p) => ({
                                            ...p,
                                            cloud_grants: {
                                              ...p.cloud_grants,
                                              [c.account_id]: {
                                                ...grant,
                                                allow_read: e.target.checked || grant.allow_read,
                                                allow_write: e.target.checked,
                                                allow_delete: e.target.checked ? grant.allow_delete : 'deny',
                                              },
                                            },
                                          }))
                                        }
                                      />
                                      {t('允许写入 (POST/PUT/PATCH)', 'Allow write')}
                                    </label>
                                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                      {t('删除操作：', 'Delete: ')}
                                      <Select
                                        selectSize="sm"
                                        disabled={!grant.allow_write}
                                        value={grant.allow_delete}
                                        onChange={(e) =>
                                          setDraft((p) => ({
                                            ...p,
                                            cloud_grants: {
                                              ...p.cloud_grants,
                                              [c.account_id]: {
                                                ...grant,
                                                allow_delete: e.target.value as GuardrailVal,
                                              },
                                            },
                                          }))
                                        }
                                        className="ui-w-auto"
                                      >
                                        <option value="deny">{t('禁止', 'Deny')}</option>
                                        <option value="approval">{t('需审批', 'Approval')}</option>
                                        <option value="allow">{t('直接放行', 'Allow')}</option>
                                      </Select>
                                    </label>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </>
                  ) : (
                    /* GITHUB ACCOUNTS TAB */
                    <>
                      {data?.github_sso && (
                        <ErrorBanner
                          tone="info"
                          title={t('SSO 登录授权与仓库访问授权严格隔离', 'SSO sign-in vs Repository Access separation')}
                          message={t(
                            `${data.github_sso.note}${data.github_sso.linked_users.length ? `（已绑定 SSO 登录账号：${data.github_sso.linked_users.map((u) => u.username).join('、')}，仅用于登录验证）` : ''}`,
                            `GitHub SSO is for sign-in identity only and never stores tokens or grants repository access. Authorize bound PAT / GitHub App accounts below.`,
                          )}
                        />
                      )}
                      {!!invalidGitHub.length && (
                        <div className="ac-hint" role="alert">
                          {t('部分授权超出此空间的权限上限，请检查后移除。', 'Some grants exceed the workspace policy. Review and remove them before saving.')}
                          <Button size="sm" variant="secondary" onClick={() => setDraft((prev) => {
                            const next = { ...prev.github_grants };
                            for (const item of invalidGitHub) delete next[item.account_id];
                            return { ...prev, github_grants: next };
                          })}>
                            {t('移除超限授权', 'Remove invalid grants')} ({invalidGitHub.length})
                          </Button>
                        </div>
                      )}
                      {!workspaceGithub.length ? (
                        <EmptyState
                          icon={<GitBranch size={18} />}
                          title={t('暂无已绑定的 GitHub 仓库账户', 'No bound GitHub repository accounts')}
                          description={draft.workspace_id !== 'personal' ? t(
                            '请先在工作空间的「集成授权」中绑定 GitHub 账号。',
                            'Bind a GitHub account under workspace Integrations first.',
                          ) : t(
                            '请前往「集成 → GitHub」绑定 GitHub App 或个人访问令牌（PAT），此处将自动复用其加密凭据。',
                            'Connect a GitHub App or PAT under Integrations → GitHub; bound accounts appear here automatically.',
                          )}
                        />
                      ) : (
                        <div className="ac-resource-list">
                          {visibleGitHub.map((gh) => {
                            const grant = draft.github_grants[gh.account_id];
                            const checked = Boolean(grant);
                            const authLabel =
                              gh.auth_kind === 'github_app' ? 'GitHub App' : gh.auth_kind === 'oauth' ? 'OAuth' : 'PAT';
                            return (
                              <div className="ac-resource-row" key={gh.account_id} data-checked={checked}>
                                <div className="ac-resource-main">
                                  <label className="ac-resource-check">
                                    <input type="checkbox" checked={checked} onChange={() => toggleGithub(gh)} />
                                    <div className="ac-resource-info">
                                      <div className="ac-resource-name">
                                        <span>{gh.label}</span>
                                        <span className="ac-mono-chip">{authLabel}</span>
                                        {gh.github_login && <span className="ac-mono-chip">@{gh.github_login}</span>}
                                        <StatusBadge
                                          tone={
                                            gh.status === 'verified'
                                              ? 'success'
                                              : gh.status === 'error'
                                                ? 'danger'
                                                : 'warning'
                                          }
                                          dot={false}
                                          label={
                                            gh.status === 'verified'
                                              ? t('已验证', 'Verified')
                                              : gh.status === 'error'
                                                ? t('验证异常', 'Error')
                                                : t('未验证', 'Unverified')
                                          }
                                        />
                                        {gh.private_repos_access && (
                                          <StatusBadge tone="info" dot={false} label={t('支持私有库', 'Private repos')} />
                                        )}
                                        {grant?.unattended_ready && (
                                          <StatusBadge
                                            tone="success"
                                            dot={false}
                                            label={t('后台独立就绪', 'Unattended ready')}
                                          />
                                        )}
                                      </div>
                                      <div className="ac-resource-sub">
                                        <span>{t('仓库访问凭据', 'Repo access')}</span>
                                        {gh.orgs.length > 0 && (
                                          <>
                                            <span>·</span>
                                            <span>
                                              {t('组织：', 'Orgs: ')}
                                              {gh.orgs.slice(0, 4).join(', ')}
                                              {gh.orgs.length > 4 ? ` +${gh.orgs.length - 4}` : ''}
                                            </span>
                                          </>
                                        )}
                                        {gh.scopes.length > 0 && (
                                          <>
                                            <span>·</span>
                                            <span>{gh.scopes.slice(0, 4).join(', ')}</span>
                                          </>
                                        )}
                                        <span>·</span>
                                        <span>
                                          {t('验证：', 'Verified: ')}
                                          {fmtDate(gh.verified_at)}
                                        </span>
                                      </div>
                                      {gh.last_error && (
                                        <div className="ac-resource-sub" style={{ color: 'var(--danger)' }}>
                                          {gh.last_error}
                                        </div>
                                      )}
                                    </div>
                                  </label>

                                  <div className="ac-resource-controls">
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      loading={verifyingGhId === gh.account_id}
                                      icon={<ShieldCheck size={13} />}
                                      onClick={() => void verifyGithubAccount(gh.account_id)}
                                    >
                                      {t('验证权限', 'Verify')}
                                    </Button>
                                    {checked && grant && (
                                      <Select
                                        selectSize="sm"
                                        aria-label={t(
                                          `GitHub 账户 ${gh.label} 权限预设`,
                                          `Permission preset for ${gh.label}`,
                                        )}
                                        value={grant.permission_preset}
                                        onChange={(e) => setGithubPreset(gh, e.target.value as CloudPreset)}
                                        className="ui-w-auto"
                                      >
                                        <option value="read">{t('只读 (github.read)', 'Read-only (github.read)')}</option>
                                        <option disabled={!gh.visibility.allow_write || !gh.visibility.allow_delete} value="delete_approval">
                                          {t('读写 · 拦截高危删除', 'R/W · block high-risk deletes')}
                                        </option>
                                        <option disabled={!gh.visibility.allow_write || !gh.visibility.allow_delete} value="read_write">{t('完整读写 (github.write)', 'Full Read/Write')}</option>
                                        <option value="custom">{t('自定义', 'Custom')}</option>
                                      </Select>
                                    )}
                                  </div>
                                </div>

                                {checked && grant && (
                                  <div
                                    style={{
                                      display: 'flex',
                                      flexWrap: 'wrap',
                                      alignItems: 'center',
                                      gap: 10,
                                      paddingTop: 8,
                                      borderTop: '1px dashed var(--border-subtle)',
                                      fontSize: 'var(--font-xs)',
                                    }}
                                  >
                                    {grant.permission_preset === 'custom' && (
                                      <>
                                        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                          <input
                                            type="checkbox"
                                            checked={grant.allow_read}
                                            disabled={grant.allow_write}
                                            onChange={(e) =>
                                              setDraft((p) => ({
                                                ...p,
                                                github_grants: {
                                                  ...p.github_grants,
                                                  [gh.account_id]: { ...grant, allow_read: e.target.checked },
                                                },
                                              }))
                                            }
                                          />
                                          {t('允许读取 (github.read)', 'Allow read')}
                                          {grant.allow_write && (
                                            <small>{t('（写入需要读取权限）', ' (required for writes)')}</small>
                                          )}
                                        </label>
                                        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                          <input
                                            type="checkbox"
                                            checked={grant.allow_write}
                                            disabled={!gh.visibility.allow_write}
                                            onChange={(e) =>
                                              setDraft((p) => ({
                                                ...p,
                                                github_grants: {
                                                  ...p.github_grants,
                                                  [gh.account_id]: {
                                                    ...grant,
                                                    allow_read: e.target.checked || grant.allow_read,
                                                    allow_write: e.target.checked,
                                                    allow_delete: e.target.checked ? grant.allow_delete : 'deny',
                                                  },
                                                },
                                              }))
                                            }
                                          />
                                          {t('允许写入 (github.write)', 'Allow write')}
                                        </label>
                                        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                          {t('DELETE 策略：', 'DELETE: ')}
                                          <Select
                                            selectSize="sm"
                                            disabled={!grant.allow_write || !gh.visibility.allow_delete}
                                            value={grant.allow_delete}
                                            onChange={(e) =>
                                              setDraft((p) => ({
                                                ...p,
                                                github_grants: {
                                                  ...p.github_grants,
                                                  [gh.account_id]: {
                                                    ...grant,
                                                    allow_delete: e.target.value as GuardrailVal,
                                                  },
                                                },
                                              }))
                                            }
                                            className="ui-w-auto"
                                          >
                                            <option value="deny">{t('禁止', 'Deny')}</option>
                                            <option value="approval">{t('高危拦截', 'Protect high-risk')}</option>
                                            <option value="allow">{t('放行', 'Allow')}</option>
                                          </Select>
                                        </label>
                                      </>
                                    )}
                                    <div style={{ flex: '1 1 220px', minWidth: 200 }}>
                                      <Input
                                        inputSize="sm"
                                        value={(grant.repo_allowlist || []).join(', ')}
                                        placeholder={t(
                                          '可选仓库白名单（留空不限，如 owner/ix-web, org/*）',
                                          'Optional repo allowlist (blank = all, e.g. owner/ix-web, org/*)',
                                        )}
                                        onChange={(e) => {
                                          const list = e.target.value
                                            .split(/[,，]/)
                                            .map((s) => s.trim())
                                            .filter(Boolean);
                                          setDraft((p) => ({
                                            ...p,
                                            github_grants: {
                                              ...p.github_grants,
                                              [gh.account_id]: {
                                                ...grant,
                                                repo_allowlist: list,
                                              },
                                            },
                                          }));
                                        }}
                                      />
                                    </div>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </>
                  )}
                </div>
              </section>
            )}
            {pane === 'security' && (
              <section className="ac-card">
                <div className="ac-card-head">
                  <h2 className="ac-card-title">
                    <ShieldAlert size={16} />
                    {t('操作审批策略', 'Approval policies')}
                  </h2>
                </div>

                <div className="ac-guardrail-list">
                  {(
                    [
                      [
                        'delete_cloud',
                        t('删除 DNS / 云资源', 'Delete DNS / Cloud Resources'),
                        t(
                          '拦截 Cloudflare DELETE 及阿里云/腾讯云 Delete* / Terminate* / Release*',
                          'Covers Cloudflare DELETE & Aliyun/Tencent Delete*/Terminate*/Release*',
                        ),
                      ],
                      [
                        'force_container',
                        t('强删 / 停止容器与 Compose 栈', 'Force-remove / Stop Containers'),
                        t(
                          '涵盖 container_action stop、compose stop 及 docker rm -f / prune',
                          'Covers container stop, compose stop & docker rm -f / prune',
                        ),
                      ],
                      [
                        'dangerous_shell',
                        t('危险 Shell 命令', 'Dangerous Shell Commands'),
                        t(
                          '检测 rm -rf、mkfs、dd、reboot/shutdown、防火墙清空、curl|sh 等高危命令',
                          'Detects rm -rf, mkfs, dd, reboot/shutdown, firewall flush & curl|sh',
                        ),
                      ],
                    ] as const
                  ).map(([field, title, desc]) => (
                    <div className="ac-guardrail-row" key={field}>
                      <div className="ac-guardrail-info">
                        <strong>{title}</strong>
                        <small>{desc}</small>
                      </div>
                      <div className="ac-policy-pills" role="radiogroup" aria-label={title}>
                        {(
                          [
                            ['allow', t('直接放行', 'Allow')],
                            ['approval', t('OpsLink 面板审批', 'Panel Approval')],
                            ['deny', t('禁止', 'Deny')],
                          ] as const
                        ).map(([val, label]) => (
                          <button
                            key={val}
                            type="button"
                            className="ac-policy-pill"
                            data-val={val}
                            data-selected={draft.guardrails[field] === val}
                            aria-checked={draft.guardrails[field] === val}
                            role="radio"
                            onClick={() =>
                              setDraft((p) => ({
                                ...p,
                                guardrails: { ...p.guardrails, [field]: val },
                              }))
                            }
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}

                  {draft.kind === 'client' && (
                    <div className="ac-guardrail-row">
                      <div className="ac-guardrail-info">
                        <strong>{t('常规写操作与 SFTP 读取', 'Routine Writes & SFTP Reads')}</strong>
                        <small>
                          {t(
                            '未命中上方高危护栏的常规命令、容器重启、SFTP 文件读取等操作的默认执行策略',
                            'Default execution mode for routine non-high-risk commands, restarts, and SFTP reads',
                          )}
                        </small>
                      </div>
                      <div className="ac-policy-pills">
                        <button
                          type="button"
                          className="ac-policy-pill"
                          data-val="allow"
                          data-selected={draft.direct}
                          onClick={() => setDraft((p) => ({ ...p, direct: true }))}
                        >
                          {t('直接执行', 'Direct')}
                        </button>
                        <button
                          type="button"
                          className="ac-policy-pill"
                          data-val="approval"
                          data-selected={!draft.direct}
                          onClick={() => setDraft((p) => ({ ...p, direct: false }))}
                        >
                          {t('面板审批', 'Approval')}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </section>
            )}
            {(pane === 'preview' || pane === 'connect') && renderPreviewPanel()}
          </div>
        </section>
      )}

      {/* Batch TOFU Fingerprint Confirmation Modal */}
      <Modal
        open={Boolean(tofuModal)}
        size="lg"
        title={t('批量确认 SSH 主机指纹 (TOFU)', 'Batch Confirm SSH Host Fingerprints')}
        busy={saving}
        onClose={() => setTofuModal(null)}
        footer={
          <>
            <Button variant="secondary" disabled={saving} onClick={() => setTofuModal(null)}>
              {t('取消', 'Cancel')}
            </Button>
            <Button
              variant="primary"
              loading={saving}
              disabled={
                Boolean(tofuModal?.probing) ||
                !tofuModal?.hosts.every((h) => tofuModal.edits[h.host_id]?.fingerprint?.startsWith('SHA256:'))
              }
              onClick={() => {
                if (!tofuModal) return;
                const items = tofuModal.hosts.map((h) => ({
                  host_id: h.host_id,
                  algorithm: tofuModal.edits[h.host_id]?.algorithm || 'ssh-ed25519',
                  fingerprint: tofuModal.edits[h.host_id]?.fingerprint || '',
                }));
                void executeAtomicSave(items);
              }}
            >
              {t('确认全部指纹并原子保存', 'Confirm fingerprints & save atomically')}
            </Button>
          </>
        }
      >
        <p className="ui-m-0">
          {t(
            '以下已勾选主机尚未确认 SSH 指纹或指纹已变更。核对后将一次性写入 known_hosts 并原子签发后台独立 SSH 托付：',
            'The checked hosts below require SSH fingerprint confirmation before sealing unattended SSH grants:',
          )}
        </p>
        {tofuModal?.probing ? (
          <Skeleton rows={2} label={t('正在探测主机 SSH 指纹…', 'Probing SSH host keys…')} />
        ) : (
          tofuModal?.hosts.map((h) => {
            const edit = tofuModal.edits[h.host_id] || { algorithm: 'ssh-ed25519', fingerprint: '' };
            return (
              <div className="ac-resource-row" key={h.host_id}>
                <div className="ac-resource-main">
                  <strong>
                    {h.name} ({h.hostname}:{h.port})
                  </strong>
                  <StatusBadge
                    tone={h.status === 'changed' ? 'danger' : h.status === 'unreachable' ? 'warning' : 'info'}
                    label={
                      h.status === 'changed'
                        ? t('指纹变更', 'Changed')
                        : h.status === 'unreachable'
                          ? t('探测超时（可手动填写）', 'Unreachable (manual input)')
                          : t('首次确认', 'First seen')
                    }
                  />
                </div>
                {h.known_fingerprint && h.status === 'changed' && (
                  <small className="ui-text-danger">
                    {t('原记录指纹：', 'Previous: ')}
                    <code>{h.known_fingerprint}</code>
                  </small>
                )}
                {h.error && <small className="ui-text-warning">{h.error}</small>}
                <div className="ac-form-grid">
                  <FormField label={t('密钥算法', 'Algorithm')}>
                    <Input
                      inputSize="sm"
                      value={edit.algorithm}
                      onChange={(e) =>
                        setTofuModal((prev) =>
                          prev
                            ? {
                                ...prev,
                                edits: {
                                  ...prev.edits,
                                  [h.host_id]: { ...edit, algorithm: e.target.value },
                                },
                              }
                            : null,
                        )
                      }
                    />
                  </FormField>
                  <FormField label={t('SHA256 指纹', 'SHA256 Fingerprint')}>
                    <Input
                      inputSize="sm"
                      value={edit.fingerprint}
                      placeholder="SHA256:..."
                      onChange={(e) =>
                        setTofuModal((prev) =>
                          prev
                            ? {
                                ...prev,
                                edits: {
                                  ...prev.edits,
                                  [h.host_id]: { ...edit, fingerprint: e.target.value },
                                },
                              }
                            : null,
                        )
                      }
                    />
                  </FormField>
                </div>
              </div>
            );
          })
        )}
      </Modal>

      {/* Seamless Rotate Modal */}
      <Modal
        open={Boolean(rotateModal)}
        title={rotateModal ? t(`无感轮换 · ${rotateModal.item.name}`, `Rotate · ${rotateModal.item.name}`) : ''}
        busy={saving}
        onClose={() => setRotateModal(null)}
        footer={
          <>
            <Button variant="secondary" disabled={saving} onClick={() => setRotateModal(null)}>
              {t('取消', 'Cancel')}
            </Button>
            <Button
              variant="primary"
              loading={saving}
              onClick={() => {
                if (!rotateModal) return;
                const { item, grace } = rotateModal;
                setRotateModal(null);
                void runLifecycle(item, 'rotate', grace);
              }}
            >
              {t('确认签发新令牌', 'Issue rotated token')}
            </Button>
          </>
        }
      >
        {rotateModal && (
          <>
            <FormField
              label={t('新旧令牌并行过渡窗口', 'Old/new token overlap window')}
              hint={t(
                '并行期内新旧令牌均有效，便于无中断更新客户端；如怀疑泄漏请选 0 秒立即失效。',
                'Both tokens work during overlap for zero-downtime migration. Choose 0s if compromised.',
              )}
            >
              <Select
                value={String(rotateModal.grace)}
                onChange={(e) => setRotateModal({ ...rotateModal, grace: Number(e.target.value) })}
              >
                <option value="0">{t('0 秒（旧令牌立即失效）', '0s (expire old token immediately)')}</option>
                <option value="300">{t('5 分钟', '5 minutes')}</option>
                <option value="600">{t('10 分钟（推荐）', '10 minutes (recommended)')}</option>
                <option value="1800">{t('30 分钟', '30 minutes')}</option>
                <option value="3600">{t('60 分钟', '60 minutes')}</option>
              </Select>
            </FormField>
            <div className="ui-impact-box">
              <strong>{t('影响范围', 'Impact scope')}</strong>
              <ul>
                <li>
                  {t(
                    `将为「${rotateModal.item.name}」生成全新令牌并保持现有权限与后台托付不变`,
                    `Generates a new token for "${rotateModal.item.name}" while preserving permissions & grants`,
                  )}
                </li>
                <li>
                  {rotateModal.grace === 0
                    ? t(
                        '旧令牌立即作废，未更新的客户端将收到 401',
                        'Old token stops immediately; un-updated clients receive 401',
                      )
                    : t(
                        `旧令牌将在 ${rotateModal.grace / 60} 分钟后自动失效`,
                        `Old token expires automatically in ${rotateModal.grace / 60} min`,
                      )}
                </li>
              </ul>
            </div>
          </>
        )}
      </Modal>

      {/* Standard MCP Quick-Connect Guide Modal */}
      <Modal
        open={mcpGuideOpen}
        onClose={() => setMcpGuideOpen(false)}
        title={t('标准 MCP 直连指南（免手动填密钥）', 'Standard MCP Direct Connect Guide (OAuth 2.1)')}
      >
        <div className="ac-quick-guide-list">
          <div className="ac-oauth-endpoint-item">
            <small>
              {t(
                '复制此标准 MCP 地址并粘贴到任意支持 OAuth 2.1 的 AI 客户端',
                'Paste this standard MCP URL into any OAuth 2.1 MCP client',
              )}
            </small>
            <div className="ac-oauth-endpoint-row">
              <code dir="ltr">{(data?.origin || location.origin).replace(/\/$/, '')}/mcp</code>
              <Button
                size="sm"
                variant="primary"
                icon={copiedId === 'guide-mcp' ? <Check size={12} /> : <Copy size={12} />}
                onClick={() => void copyText('guide-mcp', `${(data?.origin || location.origin).replace(/\/$/, '')}/mcp`)}
              >
                {copiedId === 'guide-mcp' ? t('已复制', 'Copied') : t('复制', 'Copy')}
              </Button>
            </div>
          </div>

          <div className="ac-quick-guide-item">
            <strong>ChatGPT (Connectors / Apps)</strong>
            <p>
              {t(
                '打开 ChatGPT → 设置 → Connectors / Apps（开发者模式）→ 添加自定义 MCP 连接器，填入上方 HTTPS /mcp 地址，认证选择 OAuth。点击连接后浏览器将打开 OpsLink 登录与权限勾选页，确认后即直连。',
                'Open ChatGPT → Settings → Connectors / Apps → Add custom MCP connector, paste the HTTPS /mcp URL, choose OAuth, and approve permissions in the OpsLink consent screen.',
              )}
            </p>
          </div>

          <div className="ac-quick-guide-item">
            <strong>Antigravity / Cursor / Claude / Codex</strong>
            <p>
              {t(
                '新建远程 MCP 服务器，填入上方地址并选择 OAuth。支持自动注册的客户端会打开 OpsLink 授权页。密钥轮换或权限变更后请重新授权。',
                'Add a remote MCP server pointing to /mcp without hardcoding an API key. The client auto-registers via RFC 9728/8414/7591 + PKCE and opens OpsLink to approve access.',
              )}
            </p>
          </div>

          <div className="ac-quick-guide-item">
            <strong>{t('后台独立运行（锁库后持续可用）', 'Unattended Mode (Works When Vault Locked)')}</strong>
            <p>
              {t(
                '在浏览器授权确认页选择「后台独立运行」后，OAuth 令牌自动刷新与已授权主机/云/GitHub 调用在关闭网页、锁库或重启容器后均可无缝持续工作。',
                'Choose "Unattended" on the consent page so OAuth token refresh and authorized SSH/Cloud/GitHub calls keep working after closing the browser or container restarts.',
              )}
            </p>
          </div>
        </div>
      </Modal>

      {/* Manual OAuth Client Registration Modal */}
      <Modal
        open={oauthModalOpen}
        onClose={() => !oauthSaving && setOauthModalOpen(false)}
        title={t('手动注册 OAuth 客户端', 'Register OAuth Client Manually')}
        footer={
          <div className="ui-inline-md">
            <Button size="sm" variant="ghost" disabled={oauthSaving} onClick={() => setOauthModalOpen(false)}>
              {t('取消', 'Cancel')}
            </Button>
            <Button
              size="sm"
              variant="primary"
              loading={oauthSaving}
              onClick={async () => {
                const uris = oauthRedirectUris
                  .split(/\r?\n/)
                  .map((s) => s.trim())
                  .filter(Boolean);
                if (!oauthClientName.trim() || !uris.length) {
                  toast.push(
                    t('请填写客户端名称和至少一个 Redirect URI', 'Enter client name and at least one Redirect URI'),
                    'danger',
                  );
                  return;
                }
                setOauthSaving(true);
                try {
                  const res = await request<{
                    client_id: string;
                    client_secret: string | null;
                    client_name: string;
                  }>('/access-center/oauth/clients', {
                    method: 'POST',
                    body: JSON.stringify({
                      client_name: oauthClientName.trim(),
                      redirect_uris: uris,
                      token_endpoint_auth_method: oauthAuthMethod,
                    }),
                  });
                  setIssuedOAuthApp(res);
                  setOauthModalOpen(false);
                  toast.push(t('OAuth 客户端已注册', 'OAuth client registered'), 'success');
                  await fetchOverview();
                } catch (err) {
                  toast.push(err instanceof Error ? err.message : String(err), 'danger');
                } finally {
                  setOauthSaving(false);
                }
              }}
            >
              {t('创建客户端', 'Register')}
            </Button>
          </div>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <FormField htmlFor="ac-oauth-client" label={t('客户端名称', 'Client name')} required>
            <Input
              id="ac-oauth-client"
              value={oauthClientName}
              onChange={(e) => setOauthClientName(e.target.value)}
              placeholder="e.g. Custom GPT / Internal Plugin"
            />
          </FormField>
          <FormField
            htmlFor="ac-oauth-redirect"
            label={t('回调地址 Redirect URIs（每行一个）', 'Redirect URIs (one per line)')}
            hint={t(
              '支持 https://、http://localhost/... 或桌面端协议（如 antigravity://、cursor://）',
              'Supports https://, http://localhost/..., or custom desktop URI schemes',
            )}
            required
          >
            <textarea
              className="ui-textarea"
              rows={3}
              id="ac-oauth-redirect"
              value={oauthRedirectUris}
              onChange={(e) => setOauthRedirectUris(e.target.value)}
              placeholder="https://chatgpt.com/connector_platform_oauth_redirect"
            />
          </FormField>
          <FormField htmlFor="ac-oauth-method" label={t('令牌端点认证方式', 'Token endpoint auth method')}>
            <Select
              id="ac-oauth-method"
              value={oauthAuthMethod}
              onChange={(e) => setOauthAuthMethod(e.target.value as 'client_secret_post' | 'none' | 'client_secret_basic')}
            >
              <option value="client_secret_post">
                client_secret_post ({t('生成 Client Secret', 'Issues Client Secret')})
              </option>
              <option value="client_secret_basic">client_secret_basic (HTTP Basic Auth)</option>
              <option value="none">none ({t('公开客户端 · 强制 PKCE S256', 'Public client · PKCE S256 required')})</option>
            </Select>
          </FormField>
        </div>
      </Modal>

      {/* Unified Confirm Modal */}
      {confirmDlg && (
        <ConfirmModal
          open
          title={confirmDlg.title}
          description={confirmDlg.description}
          impacts={confirmDlg.impacts}
          confirmLabel={confirmDlg.confirmLabel}
          danger={confirmDlg.danger ?? true}
          busy={confirmBusy}
          onCancel={() => {
            if (!confirmBusy) setConfirmDlg(null);
          }}
          onConfirm={async () => {
            setConfirmBusy(true);
            try {
              await confirmDlg.onConfirm();
              setConfirmDlg(null);
            } catch (err) {
              toast.push(err instanceof Error ? err.message : String(err), 'danger');
            } finally {
              setConfirmBusy(false);
            }
          }}
        />
      )}
    </div>
  );
}
