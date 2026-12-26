import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  Cloud,
  GitBranch,
  KeyRound,
  Lock,
  Server,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  XCircle,
} from 'lucide-react';
import { ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Brand } from './Sidebar';
import { ThemeLangSwitcher } from './ThemeLangSwitcher';
import { Button, ErrorBanner, FormField, Input, Select, Skeleton, StatusBadge } from '../ui';
import './access-center.css';

type GuardrailVal = 'allow' | 'approval' | 'deny';
type HostPreset = 'readonly' | 'standard' | 'full';
type CloudPreset = 'read' | 'read_write' | 'delete_approval';

type InspectPayload = {
  client: {
    client_id: string;
    client_name: string;
    brand: string;
    registration_source: 'dcr' | 'manual' | 'cimd';
    token_endpoint_auth_method: string;
    redirect_uri: string;
    client_uri: string;
    logo_uri: string;
    requested_scope: string;
    resource: string;
    pkce_enabled: boolean;
  };
  overview: {
    unattended: { configured: boolean; ready: boolean; reason: string | null };
    host_presets: Record<HostPreset, { tools: string[] }>;
    workspaces: { id: string; name: string; kind: string; organization: string }[];
    hosts: {
      id: string;
      name: string;
      hostname: string;
      port: number;
      workspace_ids: string[];
      fingerprint_status: 'verified' | 'unverified' | 'changed';
    }[];
    cloud_accounts: {
      account_id: string;
      name: string;
      provider: string;
      owner_ws: string;
      owner_ws_name: string;
      visible_in_workspaces: { workspace_id: string; allow_write: boolean }[];
    }[];
    github_accounts?: {
      account_id: string;
      label: string;
      auth_kind: string;
      github_login: string;
      status: string;
    }[];
    keys: {
      kind: 'client' | 'workspace';
      id: string;
      name: string;
      hint: string;
      workspace_id: string;
      workspace_name: string;
      run_mode: 'unattended' | 'manual';
      status: string;
      version: number;
      scopes: string[];
      host_tags: string[];
      host_ids: string[];
      effective_tools: string[];
      cloud_scope_mode: string;
      cloud_grants: { account_id: string }[];
      github_grants: { account_id: string }[];
      authorized_host_count: number;
      authorized_cloud_count: number;
      authorized_github_count?: number;
    }[];
  };
};

const BRAND_LABEL: Record<string, string> = {
  chatgpt: 'ChatGPT / OpenAI',
  antigravity: 'Antigravity',
  claude: 'Claude',
  cursor: 'Cursor',
  codex: 'Codex',
  vscode: 'VS Code',
  mcp: 'MCP Client',
};

export function OAuthConsent({
  username,
  onExitToConsole,
}: {
  username?: string | null;
  onExitToConsole: () => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const t = useCallback((a: string, b: string) => (zh ? a : b), [zh]);

  const params = useMemo(() => {
    const sp = new URLSearchParams(window.location.search);
    return {
      client_id: sp.get('client_id') || '',
      redirect_uri: sp.get('redirect_uri') || '',
      response_type: sp.get('response_type') || 'code',
      state: sp.get('state') || '',
      scope: sp.get('scope') || '',
      code_challenge: sp.get('code_challenge') || '',
      code_challenge_method: sp.get('code_challenge_method') || '',
      resource: sp.get('resource') || '',
    };
  }, []);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [data, setData] = useState<InspectPayload | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Binding mode: create dedicated key vs bind existing active client key
  const [bindMode, setBindMode] = useState<'new' | 'existing'>('new');
  const [existingKeyId, setExistingKeyId] = useState('');

  // Dedicated key fields
  const [keyName, setKeyName] = useState('');
  const [workspaceId, setWorkspaceId] = useState('personal');
  const [runMode, setRunMode] = useState<'unattended' | 'manual'>('manual');
  const [days, setDays] = useState('30');
  const [hostPreset, setHostPreset] = useState<HostPreset>('readonly');
  const [selectedHosts, setSelectedHosts] = useState<string[]>([]);
  const [cloudGrants, setCloudGrants] = useState<Record<string, CloudPreset>>({});
  const [githubGrants, setGithubGrants] = useState<Record<string, CloudPreset>>({});
  const [guardrails, setGuardrails] = useState<{
    delete_cloud: GuardrailVal;
    force_container: GuardrailVal;
    dangerous_shell: GuardrailVal;
  }>({
    delete_cloud: 'approval',
    force_container: 'approval',
    dangerous_shell: 'approval',
  });

  useEffect(() => {
    if (!params.client_id || !params.redirect_uri) {
      setError(
        t(
          '缺少必要的 OAuth 参数（client_id 或 redirect_uri），请从 AI 客户端重新发起连接。',
          'Missing required OAuth parameters (client_id or redirect_uri). Restart login from your AI client.',
        ),
      );
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError('');
    request<InspectPayload>('/oauth/authorize/inspect', {
      method: 'POST',
      body: JSON.stringify(params),
    })
      .then((res) => {
        if (cancelled) return;
        setData(res);
        setKeyName(`${res.client.client_name} · MCP`);
        setExistingKeyId('');
        setSelectedHosts([]);
        setCloudGrants({});
        setGithubGrants({});
        setRunMode('manual');
        setHostPreset('readonly');
      })
      .catch((e) => {
        if (cancelled) return;
        setError(e instanceof ApiError ? e.message : String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [params, t]);

  const wsHosts = useMemo(() => {
    if (!data) return [];
    return data.overview.hosts.filter((h) => h.workspace_ids.includes(workspaceId));
  }, [data, workspaceId]);

  const wsClouds = useMemo(() => {
    if (!data) return [];
    return data.overview.cloud_accounts.filter((c) =>
      c.visible_in_workspaces.some((v) => v.workspace_id === workspaceId),
    );
  }, [data, workspaceId]);

  const scope = data?.client.requested_scope || '';
  const permits = (name: string) => scope === 'mcp:tools' || scope.split(' ').includes(name);
  const canSelectCloud = permits('cloud.read');
  const githubAccounts = workspaceId === 'personal' && permits('github.read')
    ? data?.overview.github_accounts || []
    : [];
  const hostTools = data?.overview.host_presets?.[hostPreset]?.tools || [];
  const activeClientKeys = useMemo(
    () => (data?.overview.keys || []).filter((k) => k.kind === 'client' && k.status === 'active'
      && k.host_tags.length === 0
      && (k.authorized_cloud_count === 0 || k.cloud_scope_mode === 'explicit')
      && (k.workspace_id === 'personal' || !k.authorized_github_count)
      && k.scopes.some((s) => data?.client.requested_scope === 'mcp:tools'
        || data?.client.requested_scope.split(' ').includes(s))),
    [data],
  );

  const existingKey = activeClientKeys.find((k) => k.id === existingKeyId);
  const selectedResourceCount =
    selectedHosts.length + Object.keys(cloudGrants).length + Object.keys(githubGrants).length;

  const hasUnverifiedUnattendedHost = useMemo(() => {
    if (bindMode !== 'new' || runMode !== 'unattended') return false;
    return wsHosts.some(
      (h) => selectedHosts.includes(h.id) && h.fingerprint_status !== 'verified',
    );
  }, [bindMode, runMode, wsHosts, selectedHosts]);

  const canApprove = bindMode === 'existing' ? Boolean(existingKey) :
    selectedResourceCount > 0 && !hasUnverifiedUnattendedHost
      && (selectedHosts.length === 0 || hostTools.length > 0)
      && Number.isInteger(Number(days)) && Number(days) >= 1 && Number(days) <= 365;

  async function submitDecision(approved: boolean) {
    if (!data || submitting || (approved && !canApprove)) return;
    setSubmitting(true);
    setError('');
    try {
      const payload: Record<string, unknown> = {
        ...params,
        approved,
      };
      if (approved) {
        if (bindMode === 'existing') {
          payload.existing_key_id = existingKeyId;
          payload.existing_key_version = existingKey?.version;
        } else {
          const hostRoles: Record<string, { preset: HostPreset; tools: string[] }> = {};
          for (const hid of selectedHosts) {
            hostRoles[hid] = { preset: hostPreset, tools: [] };
          }
          payload.new_key = {
            name: keyName.trim() || `${data.client.client_name} · MCP`,
            note: `OAuth 2.1 (${data.client.client_name})`,
            workspace_id: workspaceId,
            days: Number(days),
            direct: false,
            run_mode: runMode,
            host_ids: selectedHosts,
            host_preset: hostPreset,
            host_roles: hostRoles,
            cloud_grants: Object.entries(cloudGrants).map(([account_id, preset]) => ({
              account_id,
              permission_preset: preset === 'read_write' ? 'custom' : preset,
              allow_read: true,
              allow_write: preset !== 'read',
              allow_delete: preset === 'delete_approval' ? 'approval' : 'deny',
            })),
            github_grants: Object.entries(githubGrants).map(([account_id, preset]) => ({
              account_id,
              permission_preset: preset === 'read_write' ? 'custom' : preset,
              allow_read: true,
              allow_write: preset !== 'read',
              allow_delete: preset === 'delete_approval' ? 'approval' : 'deny',
              repo_allowlist: [],
            })),
            guardrails,
          };
        }
      }
      const res = await request<{ approved: boolean; redirect_to: string }>(
        '/oauth/authorize/decision',
        {
          method: 'POST',
          body: JSON.stringify(payload),
        },
      );
      window.location.assign(res.redirect_to);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
      setSubmitting(false);
    }
  }

  return (
    <div className="oauth-consent-page">
      <header className="oauth-consent-header">
        <Brand />
        <div className="ui-inline-md">
          {username && <span className="ac-mono-chip">{username}</span>}
          <ThemeLangSwitcher />
          <Button size="sm" variant="ghost" onClick={onExitToConsole}>
            {t('进入控制台', 'Open Console')}
          </Button>
        </div>
      </header>

      <main className="oauth-consent-main">
        <section className="oauth-consent-card">
          {loading ? (
            <div style={{ padding: 24 }}>
              <Skeleton rows={5} />
            </div>
          ) : !data ? (
            <div style={{ padding: 24, display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div className="ui-inline-md">
                <XCircle size={20} className="ui-text-danger" />
                <h1 style={{ margin: 0, fontSize: 'var(--font-lg)' }}>
                  {t('无法验证授权请求', 'Invalid Authorization Request')}
                </h1>
              </div>
              <ErrorBanner message={error} />
              <div>
                <Button variant="secondary" onClick={onExitToConsole}>
                  {t('返回 OpsLink 面板', 'Back to OpsLink')}
                </Button>
              </div>
            </div>
          ) : (
            <>
              <div className="oauth-consent-hero">
                <div className="oauth-consent-brand-icon">
                  <Bot size={22} />
                </div>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="ui-inline-md" style={{ flexWrap: 'wrap' }}>
                    <h1 style={{ margin: 0, fontSize: 'var(--font-lg)', fontWeight: 700 }}>
                      {t(
                        `授权「${data.client.client_name}」访问 OpsLink MCP`,
                        `Authorize "${data.client.client_name}" for OpsLink MCP`,
                      )}
                    </h1>
                    <StatusBadge
                      tone="info"
                      dot={false}
                      label={BRAND_LABEL[data.client.brand] || 'MCP Client'}
                    />
                    {data.client.pkce_enabled && (
                      <StatusBadge tone="success" dot={false} label="PKCE S256" />
                    )}
                  </div>
                  <p className="ac-subtitle" style={{ marginTop: 4 }}>
                    {t(
                      '请核对回调地址和请求范围。可在「授权中心」撤销授权，密钥轮换或更改权限后需要重新授权。',
                      'Review the redirect and requested scope. Revoke access in Access Center. Rotating the key or changing permissions requires new consent.',
                    )}
                  </p>
                </div>
              </div>

              <div className="oauth-consent-meta">
                <div>
                  <span>{t('回调地址 (Redirect URI)', 'Redirect URI')}</span>
                  <code dir="ltr">{data.client.redirect_uri}</code>
                </div>
                <div>
                  <span>{t('目标 MCP 资源', 'MCP Resource')}</span>
                  <code dir="ltr">{data.client.resource}</code>
                  <span>{t('请求范围', 'Requested scope')}</span>
                  <code dir="ltr">{data.client.requested_scope}</code>
                </div>
                <div>
                  <span>{t('注册方式 / Client ID', 'Registration / Client ID')}</span>
                  <code dir="ltr">
                    {data.client.registration_source.toUpperCase()} · {data.client.client_id}
                  </code>
                </div>
              </div>

              {error && (
                <div style={{ padding: '0 20px' }}>
                  <ErrorBanner message={error} onDismiss={() => setError('')} />
                </div>
              )}

              <div className="oauth-consent-body">
                {/* Binding mode toggle */}
                <div className="ac-segmented" role="tablist">
                  <button
                    type="button"
                    aria-pressed={bindMode === 'new'}
                    onClick={() => setBindMode('new')}
                  >
                    <ShieldCheck size={14} />
                    {t('新建专属授权（推荐）', 'Create dedicated access (Recommended)')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={bindMode === 'existing'}
                    disabled={activeClientKeys.length === 0}
                    onClick={() => setBindMode('existing')}
                  >
                    <KeyRound size={14} />
                    {t(`复用已有密钥 (${activeClientKeys.length})`, `Use existing key (${activeClientKeys.length})`)}
                  </button>
                </div>

                {bindMode === 'existing' ? (
                  <FormField
                    label={t('选择已有客户端密钥', 'Select an existing Access Key')}
                    hint={t(
                      '仅授予所选密钥与请求范围重合的权限。密钥的护栏和运行模式继续生效。',
                      'Only permissions shared by the key and requested scope are granted. Guardrails and run mode remain in effect.',
                    )}
                  >
                    <Select value={existingKeyId} onChange={(e) => setExistingKeyId(e.target.value)}>
                      <option value="">{t('请选择密钥', 'Select a key')}</option>
                      {activeClientKeys.map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.name} ({k.hint}… · {k.run_mode === 'unattended' ? t('后台独立', 'Unattended') : t('仅解锁', 'Manual')} ·{' '}
                          {k.authorized_host_count}H / {k.authorized_cloud_count}C / {k.authorized_github_count || 0}GH)
                        </option>
                      ))}
                    </Select>
                    {existingKey && (
                      <div style={{ overflowWrap: 'anywhere' }}>
                        <strong>{existingKey.workspace_name}</strong>
                        <p>{existingKey.scopes.filter(permits).join(', ')}</p>
                        {existingKey.scopes.some((s) => permits(s) && !s.startsWith('cloud.') && !s.startsWith('github.')) &&
                          <p>{data.overview.hosts.filter((h) => existingKey.host_ids.includes(h.id)).map((h) => h.name).join(', ')}</p>}
                        {permits('cloud.read') && <p>{data.overview.cloud_accounts.filter((c) => existingKey.cloud_grants.some((g) => g.account_id === c.account_id)).map((c) => c.name).join(', ')}</p>}
                        {permits('github.read') && <p>{data.overview.github_accounts?.filter((g) => existingKey.github_grants.some((x) => x.account_id === g.account_id)).map((g) => g.label).join(', ')}</p>}
                      </div>
                    )}
                  </FormField>
                ) : (
                  <div className="oauth-consent-form">
                    <div className="ac-form-grid">
                      <FormField label={t('授权名称', 'Authorization name')} required>
                        <Input
                          value={keyName}
                          maxLength={100}
                          onChange={(e) => setKeyName(e.target.value)}
                          placeholder="ChatGPT · MCP"
                        />
                      </FormField>
                      <FormField label={t('作用域空间', 'Workspace scope')}>
                        <Select
                          aria-label={t('作用域空间', 'Workspace scope')}
                          value={workspaceId}
                          onChange={(e) => {
                            setWorkspaceId(e.target.value);
                            setSelectedHosts([]);
                            setCloudGrants({});
                            setGithubGrants({});
                            setHostPreset('readonly');
                          }}
                        >
                          {data.overview.workspaces.map((w) => (
                            <option key={w.id} value={w.id}>
                              {w.kind === 'personal' ? t('个人空间 · ', 'Personal · ') : `${w.organization} / `}
                              {w.name}
                            </option>
                          ))}
                        </Select>
                      </FormField>
                      <FormField label={t('运行模式', 'Run mode')}>
                        <Select
                          value={runMode}
                          onChange={(e) => setRunMode(e.target.value as 'unattended' | 'manual')}
                        >
                          <option value="unattended" disabled={!data.overview.unattended.ready}>
                            {t('后台独立运行（锁库/重启后仍可用）', 'Unattended (works when vault locked)')}
                            {!data.overview.unattended.ready ? ` · ${t('未就绪', 'Not configured')}` : ''}
                          </option>
                          <option value="manual">
                            {t('仅手动解锁时运行', 'Manual (vault must be unlocked)')}
                          </option>
                        </Select>
                      </FormField>
                      <FormField label={t('授权有效期（天）', 'Validity (days)')}>
                        <Input
                          type="number"
                          min={1}
                          max={365}
                          value={days}
                          onChange={(e) => setDays(e.target.value)}
                        />
                      </FormField>
                    </div>

                    {/* Hosts */}
                    <div className="oauth-consent-section">
                      <div className="ui-flex-between" style={{ gap: 8, flexWrap: 'wrap' }}>
                        <strong className="ui-inline">
                          <Server size={14} />
                          {t(`主机访问 (${selectedHosts.length}/${wsHosts.length})`, `Hosts (${selectedHosts.length}/${wsHosts.length})`)}
                        </strong>
                        <div className="ui-inline-md">
                          <Select
                            selectSize="sm"
                            aria-label={t('主机权限预设', 'Host permission preset')}
                            value={hostPreset}
                            onChange={(e) => setHostPreset(e.target.value as HostPreset)}
                            className="ui-w-auto"
                          >
                            <option value="readonly">{t('只读监控', 'Read-only')}</option>
                            <option value="standard">{t('标准运维', 'Standard Ops')}</option>
                            <option value="full">{t('完整执行', 'Full Execution')}</option>
                          </Select>
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={!hostTools.length && !selectedHosts.length}
                            onClick={() =>
                              setSelectedHosts(
                                selectedHosts.length === wsHosts.length ? [] : wsHosts.map((h) => h.id),
                              )
                            }
                          >
                            {selectedHosts.length === wsHosts.length ? t('全不选', 'Clear') : t('全选', 'Select all')}
                          </Button>
                        </div>
                      </div>
                      <small className="ui-text-muted" style={{ overflowWrap: 'anywhere' }}>
                        {hostTools.length > 0
                          ? t('此预设允许的工具', 'Allowed tools') + ' · ' + hostTools.join(', ')
                          : t('此预设与请求范围没有共同工具', 'No tools in this preset match the requested scope')}
                      </small>
                      {wsHosts.length === 0 ? (
                        <small className="ui-text-muted">{t('该空间暂无主机', 'No hosts in this workspace')}</small>
                      ) : (
                        <div className="oauth-consent-checklist">
                          {wsHosts.map((h) => {
                            const checked = selectedHosts.includes(h.id);
                            return (
                              <label key={h.id} className="oauth-consent-checkitem">
                                <input
                                  type="checkbox"
                                  disabled={!hostTools.length && !checked}
                                  checked={checked}
                                  onChange={(e) => {
                                    setSelectedHosts((prev) =>
                                      e.target.checked ? [...prev, h.id] : prev.filter((id) => id !== h.id),
                                    );
                                  }}
                                />
                                <span className="truncate" style={{ fontWeight: 600 }}>
                                  {h.name}
                                </span>
                                <small className="ui-text-muted truncate">{h.hostname}</small>
                                <StatusBadge
                                  tone={h.fingerprint_status === 'verified' ? 'success' : 'warning'}
                                  dot={false}
                                  label={h.fingerprint_status === 'verified' ? t('已验指纹', 'Verified') : t('未验指纹', 'Unverified')}
                                />
                              </label>
                            );
                          })}
                        </div>
                      )}
                      {hasUnverifiedUnattendedHost && (
                        <div className="ui-inline" style={{ fontSize: 'var(--font-xs)', color: 'var(--color-warning)' }}>
                          <AlertTriangle size={13} />
                          {t(
                            '后台独立运行模式需要已确认 SSH 指纹；未确认主机请先在主机页验证或切回「仅手动解锁」。',
                            'Unattended mode requires verified SSH fingerprints. Verify unverified hosts first or use Manual mode.',
                          )}
                        </div>
                      )}
                    </div>

                    {/* Cloud Accounts */}
                    {canSelectCloud && wsClouds.length > 0 && (
                      <div className="oauth-consent-section">
                        <strong className="ui-inline">
                          <Cloud size={14} />
                          {t(`云账户 (${Object.keys(cloudGrants).length}/${wsClouds.length})`, `Cloud accounts (${Object.keys(cloudGrants).length}/${wsClouds.length})`)}
                        </strong>
                        <div className="oauth-consent-checklist">
                          {wsClouds.map((c) => {
                            const preset = cloudGrants[c.account_id];
                            return (
                              <div key={c.account_id} className="oauth-consent-checkitem">
                                <input
                                  type="checkbox"
                                  aria-label={c.name}
                                  checked={Boolean(preset)}
                                  onChange={(e) => {
                                    setCloudGrants((prev) => {
                                      const next = { ...prev };
                                      if (e.target.checked) next[c.account_id] = 'read';
                                      else delete next[c.account_id];
                                      return next;
                                    });
                                  }}
                                />
                                <span className="truncate" style={{ fontWeight: 600 }}>
                                  {c.name}
                                </span>
                                <small className="ui-text-muted">{c.provider}</small>
                                {preset && (
                                  <Select
                                    selectSize="sm"
                                    value={preset}
                                    onChange={(e) =>
                                      setCloudGrants((prev) => ({
                                        ...prev,
                                        [c.account_id]: e.target.value as CloudPreset,
                                      }))
                                    }
                                    className="ui-w-auto"
                                  >
                                    <option value="read">{t('只读', 'Read')}</option>
                                    {permits('cloud.write') && c.visible_in_workspaces.some((v) => v.workspace_id === workspaceId && v.allow_write) && (
                                      <>
                                        <option value="read_write">{t('读写，禁止删除', 'Read/write, no delete')}</option>
                                        <option value="delete_approval">{t('读写，删除需审批', 'Read/write, approval for delete')}</option>
                                      </>
                                    )}
                                  </Select>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {/* GitHub Accounts */}
                    {githubAccounts.length > 0 && (
                      <div className="oauth-consent-section">
                        <strong className="ui-inline">
                          <GitBranch size={14} />
                          {t(`GitHub 账户 (${Object.keys(githubGrants).length}/${githubAccounts.length})`, `GitHub accounts (${Object.keys(githubGrants).length}/${githubAccounts.length})`)}
                        </strong>
                        <div className="oauth-consent-checklist">
                          <small>{t('仅在个人空间授权。所选账户的所有可访问仓库均在范围内。', 'Personal workspace only. Includes all repositories accessible to each selected account.')}</small>
                          {githubAccounts.map((g) => {
                            const preset = githubGrants[g.account_id];
                            return (
                              <div key={g.account_id} className="oauth-consent-checkitem">
                                <input
                                  type="checkbox"
                                  aria-label={g.label}
                                  checked={Boolean(preset)}
                                  onChange={(e) => {
                                    setGithubGrants((prev) => {
                                      const next = { ...prev };
                                      if (e.target.checked) next[g.account_id] = 'read';
                                      else delete next[g.account_id];
                                      return next;
                                    });
                                  }}
                                />
                                <span className="truncate" style={{ fontWeight: 600 }}>
                                  {g.label}
                                </span>
                                {g.github_login && <small className="ui-text-muted">@{g.github_login}</small>}
                                {preset && (
                                  <Select
                                    selectSize="sm"
                                    value={preset}
                                    onChange={(e) =>
                                      setGithubGrants((prev) => ({
                                        ...prev,
                                        [g.account_id]: e.target.value as CloudPreset,
                                      }))
                                    }
                                    className="ui-w-auto"
                                  >
                                    <option value="read">{t('只读', 'Read')}</option>
                                    {permits('github.write') && (
                                      <>
                                        <option value="read_write">{t('读写，禁止删除', 'Read/write, no delete')}</option>
                                        <option value="delete_approval">{t('读写，删除需审批', 'Read/write, approval for delete')}</option>
                                      </>
                                    )}
                                  </Select>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {/* High-risk Guardrails */}
                    <div className="oauth-consent-section">
                      <strong className="ui-inline">
                        <ShieldAlert size={14} />
                        {t('高危操作护栏', 'High-risk Guardrails')}
                      </strong>
                      <div className="ac-form-grid">
                        {(
                          [
                            ['dangerous_shell', t('危险 Shell 命令', 'Dangerous shell')],
                            ['force_container', t('强删/停止容器', 'Force container ops')],
                            ['delete_cloud', t('删除云/GitHub资源', 'Delete cloud/GitHub')],
                          ] as const
                        ).map(([field, label]) => (
                          <FormField key={field} label={label}>
                            <Select
                              selectSize="sm"
                              value={guardrails[field]}
                              onChange={(e) =>
                                setGuardrails((p) => ({
                                  ...p,
                                  [field]: e.target.value as GuardrailVal,
                                }))
                              }
                            >
                              <option value="approval">{t('OpsLink 面板审批', 'Require approval')}</option>
                              <option value="deny">{t('禁止执行', 'Deny')}</option>
                              <option value="allow">{t('直接放行', 'Allow')}</option>
                            </Select>
                          </FormField>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <footer className="oauth-consent-footer">
                <div className="ui-inline" style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
                  {runMode === 'unattended' && bindMode === 'new' ? <Unlock size={13} /> : <Lock size={13} />}
                  {bindMode === 'new'
                    ? t(
                        `已选 ${selectedHosts.length} 主机 · ${Object.keys(cloudGrants).length} 云 · ${Object.keys(githubGrants).length} GitHub`,
                        `${selectedHosts.length} hosts · ${Object.keys(cloudGrants).length} clouds · ${Object.keys(githubGrants).length} GitHub`,
                      )
                    : t('仅批准所选密钥与请求范围的交集', 'Grant only the intersection with the selected key')}
                </div>
                <div className="ui-inline-md">
                  <Button
                    variant="secondary"
                    disabled={submitting}
                    onClick={() => void submitDecision(false)}
                  >
                    {t('拒绝', 'Deny')}
                  </Button>
                  <Button
                    variant="primary"
                    loading={submitting}
                    disabled={submitting || !canApprove}
                    icon={<Check size={15} />}
                    onClick={() => void submitDecision(true)}
                  >
                    {t('批准并授权连接', 'Approve & Authorize')}
                  </Button>
                </div>
              </footer>
            </>
          )}
        </section>
      </main>
    </div>
  );
}
