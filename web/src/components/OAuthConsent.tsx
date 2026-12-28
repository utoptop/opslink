import { useEffect, useId, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronRight,
  Cloud,
  GitBranch,
  KeyRound,
  Server,
  ShieldAlert,
  ShieldCheck,
  UserRound,
  XCircle,
} from 'lucide-react';
import { ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Brand } from './Sidebar';
import { ThemeLangSwitcher } from './ThemeLangSwitcher';
import { Button, ErrorBanner, FormField, Input, Select, Skeleton } from '../ui';
import './oauth-consent.css';

type GuardrailVal = 'allow' | 'approval' | 'deny';
type HostPreset = 'readonly' | 'standard' | 'full';
type CloudPreset = 'read' | 'read_write' | 'delete_approval';
type AccountGrant = {
  account_id: string;
  allow_read: boolean;
  allow_write: boolean;
  allow_delete: GuardrailVal;
  repo_allowlist?: string[];
};

function effectiveAccounts(grants: AccountGrant[], scopes: string[], provider: 'cloud' | 'github') {
  return grants.flatMap((grant) => {
    const read = grant.allow_read && scopes.includes(provider + '.read');
    const write = grant.allow_write && scopes.includes(provider + '.write');
    return read || write ? [{ grant, read, write }] : [];
  });
}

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
    host_presets: Record<HostPreset, { tools: string[]; effective_tools?: string[] }>;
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
      visible_in_workspaces?: { workspace_id: string; allow_write: boolean }[];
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
      direct?: boolean;
      status: string;
      version: number;
      scopes: string[];
      host_tags: string[];
      host_ids: string[];
      effective_tools: string[];
      cloud_scope_mode: string;
      cloud_grants: AccountGrant[];
      github_grants: AccountGrant[];
      authorized_host_count: number;
      authorized_cloud_count: number;
      authorized_github_count?: number;
    }[];
  };
};

function AccountRow({
  name, detail, writable, grants, setGrants, id, provider,
}: {
  provider: 'cloud' | 'github';
  name: string;
  detail: string;
  writable: boolean;
  grants: Record<string, CloudPreset>;
  setGrants: React.Dispatch<React.SetStateAction<Record<string, CloudPreset>>>;
  id: string;
}) {
  const zh = useI18n().locale === 'zh';
  const inputId = useId();
  const preset = grants[id];
  return (
    <div className="oc-row">
      <input
        id={inputId}
        type="checkbox"
        checked={Boolean(preset)}
        onChange={(e) => {
          const checked = e.target.checked;
          setGrants((prev) => {
            const next = { ...prev };
            if (checked) next[id] = 'read';
            else delete next[id];
            return next;
          });
        }}
      />
      <label htmlFor={inputId} id={inputId + '-label'}>
        <bdi>{name}</bdi>
        {detail && <small>{detail}</small>}
      </label>
      {preset && (
        <Select
          selectSize="sm"
          aria-label={zh ? '账户权限' : 'Account permissions'}
          aria-describedby={inputId + '-label'}
          value={preset}
          onChange={(e) => {
            const value = e.target.value as CloudPreset;
            setGrants((prev) => ({ ...prev, [id]: value }));
          }}
        >
          <option value="read">{zh ? '只读' : 'Read only'}</option>
          {writable && (
            <>
              <option value="read_write">
                {provider === 'github'
                  ? (zh ? '读写，禁止 DELETE' : 'Read/write, no DELETE')
                  : (zh ? '读写，禁高危删除' : 'Read/write, block high-risk deletes')}
              </option>
              {provider === 'cloud' && (
                <option value="delete_approval">
                  {zh ? '读写，高危删除审批' : 'Read/write, review high-risk deletes'}
                </option>
              )}
            </>
          )}
        </Select>
      )}
    </div>
  );
}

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
  const t = (a: string, b: string) => (zh ? a : b);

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
  const missingParams = !params.client_id || !params.redirect_uri;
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
    if (missingParams) {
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
  }, [params, missingParams]);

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
  const githubAccounts = permits('github.read')
    ? (data?.overview.github_accounts || []).filter((account) =>
      account.visible_in_workspaces?.some((v) => v.workspace_id === workspaceId) ?? workspaceId === 'personal')
    : [];
  const preset = data?.overview.host_presets?.[hostPreset];
  const hostTools = preset?.effective_tools ?? preset?.tools ?? [];
  const activeClientKeys = useMemo(
    () => (data?.overview.keys || []).filter((k) => k.kind === 'client' && k.status === 'active'
      && k.host_tags.length === 0
      && (k.authorized_cloud_count === 0 || k.cloud_scope_mode === 'explicit')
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

  const validDays = Number.isInteger(Number(days)) && Number(days) >= 1 && Number(days) <= 365;
  const canApprove = bindMode === 'existing' ? Boolean(existingKey) :
    selectedResourceCount > 0 && !hasUnverifiedUnattendedHost
      && (selectedHosts.length === 0 || hostTools.length > 0) && validDays;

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
              // GitHub's legacy "approval" policy only blocks high-risk DELETEs.
              // A dedicated OAuth grant must never silently enable other DELETEs.
              permission_preset: preset === 'read_write' ? 'custom' : 'read',
              allow_read: true,
              allow_write: preset === 'read_write',
              allow_delete: 'deny',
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

  const client = data?.client;
  const keyScopes = existingKey?.scopes.filter(permits) ?? [];
  const keyHosts = existingKey && keyScopes.some((s) => !s.startsWith('cloud.') && !s.startsWith('github.'))
    ? data?.overview.hosts.filter((h) => existingKey.host_ids.includes(h.id)).map((h) => h.name)
    : [];
  const keyClouds = effectiveAccounts(existingKey?.cloud_grants ?? [], keyScopes, 'cloud');
  const keyGitHub = effectiveAccounts(existingKey?.github_grants ?? [], keyScopes, 'github');
  const accessLabel = (read: boolean, write: boolean) =>
    !write ? t('只读', 'Read only') : read ? t('读写', 'Read/write') : t('仅写入', 'Write only');
  const githubDeleteLabel = (policy: GuardrailVal) => {
    if (policy === 'deny') return t('禁止 DELETE', 'DELETE blocked');
    if (policy === 'approval') return t(
      '仅拦截高危 DELETE，其他 DELETE 可直接执行',
      'High-risk DELETE requests are blocked. Other DELETE requests can run directly.',
    );
    return t('允许 DELETE', 'DELETE allowed');
  };
  const runLabel = (mode: 'manual' | 'unattended') => mode === 'manual'
    ? t('仅手动解锁时运行', 'Only when the vault is unlocked')
    : t('后台独立运行', 'Unattended');
  const hostCount = selectedHosts.length;
  const cloudCount = Object.keys(cloudGrants).length;
  const githubCount = Object.keys(githubGrants).length;
  const clearHosts = hostCount > 0 && (hostCount === wsHosts.length || !hostTools.length);
  const resourceSummary = (hosts: number, clouds: number, github: number) => t(
    `主机 ${hosts} · 云账户 ${clouds} · GitHub ${github}`,
    `Hosts ${hosts} · Cloud ${clouds} · GitHub ${github}`,
  );

  return (
    <div className="oc-page" lang={zh ? 'zh' : 'en'}>
      <header className="oc-header">
        <Brand />
        <div>
          <Button size="sm" variant="ghost" disabled={submitting} onClick={onExitToConsole}>
            {t('进入控制台', 'Console')} <ArrowUpRight size={14} />
          </Button>
          <ThemeLangSwitcher compact />
        </div>
      </header>

      <main className="oc-main">
        {loading ? (
          <div className="oc-panel oc-state" role="status" aria-label={t('验证授权请求', 'Checking request')}>
            <Skeleton rows={5} />
          </div>
        ) : !data || !client ? (
          <section className="oc-panel oc-state">
            <h1><XCircle size={20} /> {t('无法验证授权请求', 'Invalid authorization request')}</h1>
            <ErrorBanner message={missingParams ? t(
              '缺少 client_id 或 redirect_uri，请从 AI 客户端重新发起连接。',
              'Missing client_id or redirect_uri. Restart the connection from your AI client.',
            ) : error} />
            <Button onClick={onExitToConsole}>{t('返回 OpsLink 面板', 'Back to OpsLink')}</Button>
          </section>
        ) : (
          <>
            <div className="oc-heading">
              <h1>
                {t(
                  `授权「${client.client_name}」访问 OpsLink MCP`,
                  `Authorize "${client.client_name}" for OpsLink MCP`,
                )}
              </h1>
              <p>{t('核对回调地址和请求范围，只授予客户端所需的权限。', 'Check the redirect URI and scope. Grant only the access this client needs.')}</p>
            </div>
            <div className="oc-columns">
              <aside className="oc-request">
                <div className="oc-line">
                  <h2>{t('OAuth 2.1 授权请求', 'OAuth 2.1 request')}</h2>
                  {client.pkce_enabled && <span className="oc-pkce"><ShieldCheck size={14} />PKCE S256</span>}
                </div>
                <dl>
                  {username && (
                    <div>
                      <dt>{t('当前账号', 'Signed in as')}</dt>
                      <dd><UserRound size={14} /> <bdi>{username}</bdi></dd>
                    </div>
                  )}
                  <div>
                    <dt>{t('客户端类型（推测）', 'Detected client type')}</dt>
                    <dd>{BRAND_LABEL[client.brand] || 'MCP Client'}</dd>
                  </div>
                  <div>
                    <dt>{t('回调地址', 'Redirect URI')}</dt>
                    <dd><code dir="ltr">{client.redirect_uri}</code></dd>
                  </div>
                  <div>
                    <dt>{t('目标 MCP 资源', 'MCP resource')}</dt>
                    <dd><code dir="ltr">{client.resource}</code></dd>
                  </div>
                  <div>
                    <dt>{t('请求范围', 'Requested scope')}</dt>
                    <dd><code dir="ltr">{client.requested_scope}</code></dd>
                  </div>
                  <div>
                    <dt>{t('注册方式 / 客户端 ID', 'Registration / Client ID')}</dt>
                    <dd><code dir="ltr">{client.registration_source.toUpperCase()} · {client.client_id}</code></dd>
                  </div>
                </dl>
                <p>{t(
                  '可在授权中心撤销连接。轮换密钥或更改权限后需重新授权。',
                  'Revoke access in Access Center. Key rotation or permission changes require new consent.',
                )}</p>
              </aside>

              <div className="oc-panel">
                <fieldset disabled={submitting}>
                  <div className="oc-switch" role="group" aria-label={t('授权方式', 'Access method')}>
                    <button
                      type="button"
                      aria-pressed={bindMode === 'new'}
                      onClick={() => {
                        setExistingKeyId('');
                        setBindMode('new');
                      }}
                    >
                      <ShieldCheck size={15} />{t('新建专属授权', 'Dedicated access')}
                    </button>
                    <button
                      type="button"
                      aria-pressed={bindMode === 'existing'}
                      disabled={!activeClientKeys.length}
                      onClick={() => setBindMode('existing')}
                    >
                      <KeyRound size={15} />
                      {t('复用已有密钥', 'Existing key')} ({activeClientKeys.length})
                    </button>
                  </div>

                  {bindMode === 'existing' ? (
                    <section>
                      <FormField
                        htmlFor="oc-existing"
                        label={t('选择已有客户端密钥', 'Select an existing access key')}
                        hint={t(
                          '仅授予密钥与请求范围重合的权限，沿用密钥的运行模式和护栏。',
                          'Only permissions shared by the key and requested scope apply. Run mode and guardrails stay in effect.',
                        )}
                      >
                        <Select id="oc-existing" value={existingKeyId} onChange={(e) => setExistingKeyId(e.target.value)}>
                          <option value="">{t('请选择密钥', 'Select a key')}</option>
                          {activeClientKeys.map((k) => (
                            <option key={k.id} value={k.id}>
                              {k.name} ({k.hint}… · {runLabel(k.run_mode)} · {k.workspace_name})
                            </option>
                          ))}
                        </Select>
                      </FormField>
                      {existingKey && (
                        <>
                          <dl className="oc-key" aria-live="polite">
                            <div><dt>{t('密钥', 'Key')}</dt><dd><bdi>{existingKey.name}</bdi> <code>({existingKey.hint}…)</code></dd></div>
                            <div><dt>{t('工作空间', 'Workspace')}</dt><dd>{existingKey.workspace_name}</dd></div>
                            <div><dt>{t('运行模式', 'Run mode')}</dt><dd>{runLabel(existingKey.run_mode)}</dd></div>
                            <div><dt>{t('授权范围', 'Granted scopes')}</dt><dd><code>{keyScopes.join(', ')}</code></dd></div>
                            {!!existingKey.effective_tools?.length && <div><dt>{t('工具', 'Tools')}</dt><dd><code>{existingKey.effective_tools.join(', ')}</code></dd></div>}
                            {!!keyHosts?.length && <div><dt>{t('主机', 'Hosts')}</dt><dd>{keyHosts.join(', ')}</dd></div>}
                            {keyClouds.map(({ grant, read, write }) => (
                              <div key={'cloud-' + grant.account_id}>
                                <dt>{t('云账户', 'Cloud account')}</dt>
                                <dd>
                                  <bdi>{data.overview.cloud_accounts.find((c) => c.account_id === grant.account_id)?.name || grant.account_id}</bdi>
                                  {' · '}{accessLabel(read, write)}
                                </dd>
                              </div>
                            ))}
                            {keyGitHub.map(({ grant, read, write }) => (
                              <div key={'github-' + grant.account_id}>
                                <dt>{t('GitHub 账户', 'GitHub account')}</dt>
                                <dd>
                                  <bdi>{data.overview.github_accounts?.find((g) => g.account_id === grant.account_id)?.label || grant.account_id}</bdi>
                                  {' · '}{accessLabel(read, write)}
                                  {write && ' · ' + githubDeleteLabel(grant.allow_delete)}
                                  <p>{grant.repo_allowlist?.length ? grant.repo_allowlist.join(', ') : t('所有可访问仓库', 'All accessible repositories')}</p>
                                </dd>
                              </div>
                            ))}
                          </dl>
                          {existingKey.direct && (
                            <p className="oc-caution"><AlertTriangle size={14} />{t('此密钥已启用直接执行。', 'Direct execution is enabled for this key.')}</p>
                          )}
                        </>
                      )}
                    </section>
                  ) : (
                    <>
                      <section className="oc-grid">
                        <FormField htmlFor="oc-name" label={t('授权名称', 'Authorization name')}>
                          <Input
                            id="oc-name"
                            value={keyName}
                            maxLength={100}
                            onChange={(e) => setKeyName(e.target.value)}
                            placeholder={client.client_name + ' · MCP'}
                          />
                        </FormField>
                        <FormField htmlFor="oc-workspace" label={t('作用域空间', 'Workspace scope')}>
                          <Select
                            id="oc-workspace"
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
                                {w.kind === 'personal' ? t('个人空间 · ', 'Personal · ') : w.organization + ' / '}
                                {w.name}
                              </option>
                            ))}
                          </Select>
                        </FormField>
                        <FormField htmlFor="oc-mode" label={t('运行模式', 'Run mode')}>
                          <Select
                            id="oc-mode"
                            value={runMode}
                            onChange={(e) => setRunMode(e.target.value as 'unattended' | 'manual')}
                          >
                            <option value="manual">{runLabel('manual')}</option>
                            <option value="unattended" disabled={!data.overview.unattended.ready}>
                              {runLabel('unattended')}
                              {!data.overview.unattended.ready ? t(' · 未就绪', ' · Not configured') : ''}
                            </option>
                          </Select>
                        </FormField>
                        <FormField
                          htmlFor="oc-days"
                          label={t('授权有效期（天）', 'Validity (days)')}
                          error={!validDays && t('请输入 1 到 365 之间的整数', 'Enter a whole number from 1 to 365')}
                        >
                          <Input
                            id="oc-days"
                            type="number"
                            min={1}
                            max={365}
                            value={days}
                            invalid={!validDays}
                            onChange={(e) => setDays(e.target.value)}
                          />
                        </FormField>
                        {runMode === 'unattended' && (
                          <p className="oc-caution">
                            <AlertTriangle size={14} />
                            {t('后台独立运行允许客户端在锁库或重启后继续访问。', 'Unattended access continues after vault lock or restart.')}
                          </p>
                        )}
                      </section>

                      <section>
                        <div className="oc-line">
                          <h2><Server size={16} />{t('主机访问', 'Hosts')} <small>{hostCount} / {wsHosts.length}</small></h2>
                          <div>
                            <Select
                              selectSize="sm"
                              aria-label={t('主机权限预设', 'Host permission preset')}
                              value={hostPreset}
                              onChange={(e) => setHostPreset(e.target.value as HostPreset)}
                            >
                              <option value="readonly">{t('只读监控', 'Read-only')}</option>
                              <option value="standard">{t('标准运维', 'Standard Ops')}</option>
                              <option value="full">{t('完整执行', 'Full Execution')}</option>
                            </Select>
                            {wsHosts.length > 0 && (
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={!hostTools.length && !hostCount}
                                onClick={() => setSelectedHosts(clearHosts ? [] : wsHosts.map((h) => h.id))}
                              >
                                {clearHosts ? t('全不选', 'Clear') : t('全选', 'Select all')}
                              </Button>
                            )}
                          </div>
                        </div>
                        {!wsHosts.length ? (
                          <p>{t('该空间暂无主机', 'No hosts in this workspace')}</p>
                        ) : (
                          <>
                            {hostTools.length > 0 ? (
                              <details className="oc-tools">
                                <summary>
                                  <ChevronRight size={14} />
                                  {t('此预设允许的工具', 'Allowed tools')} ({hostTools.length})
                                </summary>
                                <code>{hostTools.join(', ')}</code>
                              </details>
                            ) : (
                              <p>{t('此预设与请求范围没有共同工具', 'No tools in this preset match the requested scope')}</p>
                            )}
                            <div className="oc-list">
                              {wsHosts.map((h) => {
                                const checked = selectedHosts.includes(h.id);
                                return (
                                  <label key={h.id} className="oc-row">
                                    <input
                                      type="checkbox"
                                      disabled={!hostTools.length && !checked}
                                      checked={checked}
                                      onChange={(e) => {
                                        const next = e.target.checked;
                                        setSelectedHosts((prev) => next ? [...prev, h.id] : prev.filter((id) => id !== h.id));
                                      }}
                                    />
                                    <span>
                                      <bdi>{h.name}</bdi>
                                      <small dir="ltr">{h.hostname}:{h.port}</small>
                                    </span>
                                    <small data-fingerprint={h.fingerprint_status}>
                                      {h.fingerprint_status === 'verified' ? t('已验指纹', 'Verified')
                                        : h.fingerprint_status === 'changed' ? t('指纹已变更', 'Key changed')
                                          : t('未验指纹', 'Unverified')}
                                    </small>
                                  </label>
                                );
                              })}
                            </div>
                          </>
                        )}
                        {hasUnverifiedUnattendedHost && (
                          <p className="oc-caution" role="alert">
                            <AlertTriangle size={14} />
                            {t(
                              '请先在主机页验证 SSH 指纹，或改为仅手动解锁时运行。',
                              'Verify SSH fingerprints on the Hosts page or use manual mode.',
                            )}
                          </p>
                        )}
                      </section>

                      {canSelectCloud && wsClouds.length > 0 && (
                        <section>
                          <h2><Cloud size={16} />{t('云账户', 'Cloud accounts')} <small>{cloudCount} / {wsClouds.length}</small></h2>
                          <div className="oc-list">
                            {wsClouds.map((c) => (
                              <AccountRow
                                provider="cloud"
                                key={c.account_id}
                                id={c.account_id}
                                name={c.name}
                                detail={c.provider}
                                writable={permits('cloud.write') && c.visible_in_workspaces.some((v) => v.workspace_id === workspaceId && v.allow_write)}
                                grants={cloudGrants}
                                setGrants={setCloudGrants}
                              />
                            ))}
                          </div>
                        </section>
                      )}

                      {githubAccounts.length > 0 && (
                        <section>
                          <h2><GitBranch size={16} />{t('GitHub 账户', 'GitHub accounts')} <small>{githubCount} / {githubAccounts.length}</small></h2>
                          <p>{t(
                            '授权包括所选账户可访问的全部仓库，读写权限受工作空间限制。',
                            'Includes every repository the selected accounts can access, subject to workspace permissions.',
                          )}</p>
                          <div className="oc-list">
                            {githubAccounts.map((g) => (
                              <AccountRow
                                provider="github"
                                key={g.account_id}
                                id={g.account_id}
                                name={g.label}
                                detail={g.github_login ? '@' + g.github_login : ''}
                                writable={permits('github.write') && (g.visible_in_workspaces?.some(
                                  (v) => v.workspace_id === workspaceId && v.allow_write) ?? workspaceId === 'personal')}
                                grants={githubGrants}
                                setGrants={setGithubGrants}
                              />
                            ))}
                          </div>
                        </section>
                      )}

                      <section>
                        <h2><ShieldAlert size={16} />{t('高危操作护栏', 'High-risk operations')}</h2>
                        <div className="oc-grid oc-guardrails">
                          {([
                            ['dangerous_shell', t('危险 Shell 命令', 'Dangerous shell commands')],
                            ['force_container', t('强删或停止容器', 'Force remove or stop containers')],
                            ['delete_cloud', t('高危云资源删除', 'High-risk cloud deletes')],
                          ] as const).map(([field, label]) => (
                            <FormField key={field} htmlFor={'oc-' + field} label={label}>
                              <Select
                                id={'oc-' + field}
                                selectSize="sm"
                                value={guardrails[field]}
                                onChange={(e) => {
                                  const value = e.target.value as GuardrailVal;
                                  setGuardrails((prev) => ({ ...prev, [field]: value }));
                                }}
                              >
                                <option value="approval">{t('面板审批', 'Require approval')}</option>
                                <option value="deny">{t('禁止执行', 'Deny')}</option>
                                <option value="allow">{t('直接放行', 'Allow')}</option>
                              </Select>
                            </FormField>
                          ))}
                        </div>
                        {Object.values(guardrails).includes('allow') && (
                          <p className="oc-caution"><AlertTriangle size={14} />
                            {t('部分高危操作已设为直接放行，请确认权限。', 'Review high-risk operations set to Allow before approving.')}
                          </p>
                        )}
                      </section>
                    </>
                  )}
                </fieldset>

                <footer>
                  {(bindMode === 'existing' ? keyGitHub.some((a) => a.write) : Object.values(githubGrants).includes('read_write')) && (
                    <p className="oc-caution oc-github-warning">
                      <AlertTriangle size={14} />
                      {t(
                        'GitHub 写入可直接执行，不受云资源删除护栏控制。',
                        'GitHub writes can run directly. Cloud deletion rules do not apply to GitHub.',
                      )}
                    </p>
                  )}
                  {error && <ErrorBanner message={error} onDismiss={() => setError('')} />}
                  <div className="oc-line">
                    <p role="status">
                      {bindMode === 'new'
                        ? !selectedResourceCount
                          ? t('请至少选择一项资源', 'Select at least one resource')
                          : resourceSummary(hostCount, cloudCount, githubCount)
                        : existingKey
                          ? t('密钥版本 ', 'Key version ') + existingKey.version
                          : t('请选择密钥', 'Select a key')}
                    </p>
                    <div>
                      <Button disabled={submitting} onClick={() => void submitDecision(false)}>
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
                  </div>
                </footer>
              </div>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
