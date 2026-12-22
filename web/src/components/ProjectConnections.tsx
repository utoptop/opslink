import { useState, type FormEvent } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  ExternalLink,
  GitBranch,
  KeyRound,
  LockKeyhole,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Trash2,
  Unplug,
} from 'lucide-react';
import { Button, ConfirmModal, ErrorBanner, Input, Modal } from '../ui';
import { request } from '../lib/api';
import {
  date,
  keyType,
  post,
  useText,
  type Catalog,
  type Kind,
  type KeyInfo,
  type Mutation,
  type Overview,
} from './projectModel';
type Props = Mutation & { data: Overview; useKey: (id: string) => void };
function goBack(host: string) {
  sessionStorage.setItem('opslink.view', 'projects');
  sessionStorage.setItem('opslink.github.host', host);
}
function githubURL(value: string) {
  const dest = new URL(value);
  if (dest.origin !== 'https://github.com' || dest.password || dest.username)
    throw new Error('Invalid GitHub destination');
  return dest;
}
type GitProps = Props & { config: Catalog['github']; host: string; secrets: () => void };
export function GitSources({ config, host, data, busy, act, tell, useKey, secrets }: GitProps) {
  const t = useText();
  const [org, setOrg] = useState(false);
  const [name, setName] = useState('');
  const app = data.github_app;
  const installed = app?.installations ?? [];
  const accounts = data.keys.filter((k) => k.kind === 'github');
  const [chosen, choose] = useState<string>();
  function create(e: FormEvent) {
    e.preventDefault();
    void act(async () => {
      const result = await post<{ url: string; manifest: object }>(
        '/github/manifest',
        org ? { organization: name.trim() } : {},
      );
      const dest = githubURL(result.url);
      if (
        !/^\/(?:organizations\/[\w.-]+\/)?settings\/apps\/new\/?$/.test(dest.pathname) ||
        !dest.searchParams.has('state')
      )
        throw new Error('Invalid GitHub App destination');
      const form = document.createElement('form');
      form.method = 'post';
      form.action = dest.href;
      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = 'manifest';
      input.value = JSON.stringify(result.manifest);
      form.append(input);
      document.body.append(form);
      goBack(host);
      form.submit();
      form.remove();
    });
  }
  function connect() {
    void act(async () => {
      const result = await post<{ url: string }>('/github/connect');
      const dest = githubURL(result.url);
      if (dest.pathname !== '/login/oauth/authorize') throw new Error('Invalid GitHub destination');
      goBack(host);
      location.assign(dest.href);
    });
  }
  function attach(id: number) {
    void act(async () => {
      const result = await post<{ id: string }>('/github/install', { installation_id: id });
      choose(result.id);
      tell(
        t('已连接 GitHub App，请选择授权仓库。', 'GitHub App connected. Select an authorized repository.'),
      );
    });
  }
  const install =
    app?.install_url &&
    /^https:\/\/github\.com\/apps\/[-a-z0-9_]+\/installations\/new(?:\?.*)?$/i.test(app.install_url)
      ? app.install_url
      : null;
  return (
    <div className="proj-grid">
      <section className="proj-box proj-git-app">
        <header>
          <span className="proj-icon">
            <GitBranch />
          </span>
          <div>
            <h2>GitHub App</h2>
            <p>
              {t(
                '仅连接用于部署的仓库。账号登录不授予仓库权限。',
                'Sign-in never grants repository access. Connect repositories separately.',
              )}
            </p>
          </div>
        </header>
        <div className="proj-step" data-done={!!app?.enabled}>
          <span>{app?.enabled ? <Check /> : 1}</span>
          <div>
            <h3>
              {app?.enabled ? t('应用已配置', 'App configured') : t('创建 GitHub App', 'Create a GitHub App')}
            </h3>
            {!!app?.enabled ? (
              <p>
                {config?.source === 'file' ? 'opslink.toml' : t('OpsLink 凭据库', 'OpsLink vault')} ·{' '}
                {config?.origin}
              </p>
            ) : config?.can_create ? (
              <form onSubmit={create}>
                <fieldset disabled={busy}>
                  <p>
                    {t(
                      '私有 GitHub App 只能安装在创建它的个人账号或组织下。仓库属于组织时，请在此选择「组织」。',
                      'A private GitHub App can only be installed on the account that owns it. For an organization repository, select Organization here.',
                    )}
                  </p>
                  <div className="proj-pick">
                    <button type="button" aria-pressed={!org} onClick={() => setOrg(false)}>
                      {t('个人账号', 'Personal account')}
                    </button>
                    <button type="button" aria-pressed={org} onClick={() => setOrg(true)}>
                      {t('组织', 'Organization')}
                    </button>
                  </div>
                  {org && (
                    <label>
                      {t('组织名称', 'Organization name')}
                      <input
                        required
                        autoComplete="off"
                        placeholder="my-org"
                        value={name}
                        maxLength={39}
                        pattern="[a-zA-Z0-9\-]+"
                        onChange={(e) => setName(e.target.value)}
                      />
                    </label>
                  )}
                  <p>
                    {config.origin} ·{' '}
                    {t('将在 GitHub 确认应用名称与权限。', 'Review the app name and permissions on GitHub.')}
                  </p>
                  <button type="submit" className="proj-primary">
                    <Plus />
                    {t('创建 GitHub App', 'Create GitHub App')}
                    <ArrowUpRight />
                  </button>
                </fieldset>
              </form>
            ) : (
              <p className="proj-attention">
                {t(
                  '在 opslink.toml 的 [server] 中设置 HTTPS 的 public_url 后可创建 GitHub App。也可在部署密钥库添加细粒度令牌。',
                  'Configure an HTTPS [server] public_url in opslink.toml to create an app, or add a fine-grained token in Secrets.',
                )}
              </p>
            )}
          </div>
        </div>
        <div className="proj-step">
          <span>2</span>
          <div>
            <h3>{t('安装并选择仓库', 'Install and select repositories')}</h3>
            <p>
              {t(
                '在 GitHub 选择账号或组织，只授权需要部署的仓库。安装后回到此页。',
                'Choose an account or organization on GitHub. Grant only the repositories you need, then return here.',
              )}
            </p>
            {install && (
              <a className="proj-install" target="_blank" rel="noopener noreferrer" href={install}>
                {t('安装 GitHub App', 'Install GitHub App')}
                <ExternalLink />
              </a>
            )}
          </div>
        </div>
        <div className="proj-step">
          <span>3</span>
          <div>
            <h3>{t('关联安装实例', 'Link installation')}</h3>
            <p>
              {t(
                '授权读取你可管理的安装实例，然后选择一个来源用于部署。',
                'Authorize access to your installations, then select a source to deploy from.',
              )}
            </p>
            {app?.enabled && (
              <button
                disabled={busy}
                type="button"
                className={installed.length ? '' : 'proj-primary'}
                onClick={connect}
              >
                {installed.length ? <RefreshCw /> : <GitBranch />}
                {installed.length
                  ? t('重新授权或换账号', 'Reconnect or switch accounts')
                  : t('授权并获取安装列表', 'Authorize and list installations')}
                <ArrowUpRight />
              </button>
            )}
            {installed.map((i) => (
              <button
                key={i.id}
                className="proj-install-item"
                type="button"
                disabled={busy}
                onClick={() => attach(i.id)}
              >
                <Server />
                <span>
                  {i.login}
                  <small>
                    {i.selection === 'all'
                      ? t('全部仓库', 'All repositories')
                      : t('指定仓库', 'Selected repositories')}{' '}
                    · #{i.id}
                  </small>
                </span>
                {t('连接', 'Connect')}
                <ArrowRight />
              </button>
            ))}
          </div>
        </div>
      </section>
      <section className="proj-box">
        <header>
          <div>
            <h2>
              {t('仓库来源', 'Repository sources')} · {accounts.length}
            </h2>
            <p>{t('管理员共享的部署凭据', 'Deployment credentials shared by administrators')}</p>
          </div>
          <button type="button" onClick={secrets} disabled={busy}>
            <KeyRound />
            {t('管理密钥', 'Manage keys')}
          </button>
        </header>
        {!accounts.length && (
          <div className="proj-empty">
            <Unplug />
            <h3>{t('尚未连接仓库', 'No Git sources yet')}</h3>
            <p>
              {t(
                '连接 GitHub App，或在部署密钥库添加 GitHub 令牌。',
                'Link a GitHub App or add a GitHub token in Secrets.',
              )}
            </p>
          </div>
        )}
        {accounts.map((k) => (
          <article className="proj-source-row" data-picked={chosen === k.id} key={k.id}>
            <span className="proj-icon">
              <GitBranch />
            </span>
            <div>
              <b>{k.label}</b>
              <p>
                {keyType(k)} ·{' '}
                {k.oauth
                  ? t('旧版授权', 'Legacy connection')
                  : k.verified
                    ? t('已验证', 'Verified')
                    : t('待验证', 'Untested')}
              </p>
            </div>
            <button
              disabled={busy}
              type="button"
              className={chosen === k.id ? 'proj-primary' : ''}
              onClick={() => useKey(k.id)}
            >
              {t('选择仓库', 'Repositories')}
              <ArrowRight />
            </button>
          </article>
        ))}
        <p className="proj-info">
          <LockKeyhole />
          {t(
            '凭据加密保存。部署时，访问令牌不会发送到 SSH 主机。',
            'Encrypted credentials. Tokens stay off the SSH host.',
          )}
        </p>
        <a href="https://github.com/settings/installations" target="_blank" rel="noopener noreferrer">
          {t('在 GitHub 管理安装权限', 'Manage installations on GitHub')} <ExternalLink />
        </a>
      </section>
    </div>
  );
}

export function SecretLibrary({ busy, act, data, tell, useKey }: Props) {
  const t = useText();
  const [editing, edit] = useState<KeyInfo | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [kind, setKind] = useState<Kind>('github');
  const [removingKey, setRemovingKey] = useState<KeyInfo | null>(null);
  const [typedName, setTypedName] = useState('');
  const [resealNotice, setResealNotice] = useState<{
    accountId: string;
    label: string;
    keys: { key_kind: string; key_id: string; name: string }[];
  } | null>(null);
  const [resealing, setResealing] = useState(false);
  function open(item: KeyInfo | null) {
    edit(item);
    setKind(item?.kind || 'github');
    setModalOpen(true);
  }
  const [query, set] = useState('');
  const rows = data.keys.filter((k) =>
    (k.label + ' ' + keyType(k)).toLowerCase().includes(query.trim().toLowerCase()),
  );
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = e.currentTarget;
    const token = fields.elements.namedItem('token') as HTMLInputElement;
    const label = (fields.elements.namedItem('label') as HTMLInputElement).value.trim();
    const value = token.value;
    token.value = '';
    setModalOpen(false);
    void act(async () => {
      const res = await post<{
        id: string;
        affected_unattended_keys?: { key_kind: string; key_id: string; name: string }[];
      }>('/keys', { kind, label, token: value, id: editing?.id, version: editing?.version });
      if (res.affected_unattended_keys && res.affected_unattended_keys.length > 0) {
        setResealNotice({
          accountId: res.id,
          label,
          keys: res.affected_unattended_keys,
        });
      }
      tell(t('凭据已加密保存', 'Credential saved in the vault'));
    });
  }
  async function resealGithub() {
    if (!resealNotice || resealing) return;
    setResealing(true);
    try {
      const res = await request<{ resealed: number }>('/access-center/github-reseal', {
        method: 'POST',
        body: JSON.stringify({ account_id: resealNotice.accountId }),
      });
      tell(
        t(
          `已为 ${res.resealed} 个后台独立运行密钥重新签发 GitHub 托付`,
          `Re-sealed GitHub unattended grants for ${res.resealed} key(s)`,
        ),
      );
      setResealNotice(null);
    } catch (err) {
      tell(err instanceof Error ? err.message : String(err));
    } finally {
      setResealing(false);
    }
  }
  function remove(k: KeyInfo) {
    setTypedName('');
    setRemovingKey(k);
  }
  function confirmRemoveKey() {
    if (!removingKey) return;
    const k = removingKey;
    setRemovingKey(null);
    setTypedName('');
    void act(async () => {
      await post('/keys/' + encodeURIComponent(k.id), { version: k.version, confirm: k.label }, 'DELETE');
      tell(t('本地凭据已移除', 'Local credential removed'));
    });
  }
  return (
    <>
      <header className="proj-title">
        <div>
          <h2>{t('部署密钥库', 'Deployment secrets')}</h2>
          <p>
            {t(
              '安全保管 Git / 部署凭据。保存后仅显示名称与验证时间。Cloudflare、阿里云、腾讯云、Netcup 等上游云凭据请统一在「工作空间 → 云账户」管理。',
              'Deployment credentials only (Git / registry). Manage Cloudflare, Aliyun, Tencent and Netcup credentials centrally under Workspaces → Cloud accounts.',
            )}
          </p>
        </div>
        <button className="proj-primary" disabled={busy} onClick={() => open(null)}>
          <Plus />
          {t('添加密钥', 'Add key')}
        </button>
      </header>
      <section className="proj-box proj-key-list">
        {data.github_sso && (
          <div style={{ padding: '10px 14px 0' }}>
            <ErrorBanner
              tone="info"
              title={t('SSO 登录授权与仓库访问授权相互独立', 'GitHub SSO vs Repository Access')}
              message={t(
                `${data.github_sso.note}${data.github_sso.linked_users.length ? `（SSO 已绑定：${data.github_sso.linked_users.map((u) => u.username).join('、')}）` : ''}`,
                'GitHub SSO is for sign-in identity only and never grants repository access. Manage bound PAT / GitHub App accounts here and authorize keys in Access Center.',
              )}
            />
          </div>
        )}
        {resealNotice && (
          <div style={{ padding: '10px 14px 0' }}>
            <ErrorBanner
              tone="warning"
              title={t(
                `凭据「${resealNotice.label}」已轮换，影响 ${resealNotice.keys.length} 个后台独立运行密钥`,
                `Credential "${resealNotice.label}" rotated — ${resealNotice.keys.length} unattended key(s) affected`,
              )}
              message={t(
                `受影响密钥：${resealNotice.keys.map((k) => k.name).join('、')}。点击右侧按钮立即使用新凭据重新签发后台托付。`,
                `Affected keys: ${resealNotice.keys.map((k) => k.name).join(', ')}. Re-seal unattended grants now while the vault is unlocked.`,
              )}
              onRetry={() => void resealGithub()}
              retryLabel={resealing ? t('签发中…', 'Re-sealing…') : t('一键重新签发后台托付', 'Re-seal unattended grants')}
              onDismiss={() => setResealNotice(null)}
            />
          </div>
        )}
        <header>
          <input
            type="search"
            value={query}
            onChange={(e) => set(e.target.value)}
            placeholder={t('搜索名称、服务商…', 'Search credentials…')}
          />
          <span className="proj-info">
            <ShieldCheck />
            {t('加密存储', 'Encrypted')}
          </span>
        </header>
        {!rows.length && (
          <div className="proj-empty">
            <KeyRound />
            <h3>
              {query ? t('没有匹配结果', 'No matching keys') : t('还没有服务密钥', 'No credentials yet')}
            </h3>
          </div>
        )}
        {rows.map((k) => (
          <article className="proj-key" key={k.id}>
            <span className="proj-icon"><GitBranch /></span>
            <div className="proj-name">
              <b>
                {k.label}
                {k.github_login ? ` (@${k.github_login})` : ''}
              </b>
              <p>
                {keyType(k)} · v{k.version} · {date(k.updated)}
                {k.private_repos_access ? ` · ${t('私有仓库', 'Private repos')}` : ''}
                {k.orgs && k.orgs.length > 0 ? ` · ${t('组织', 'Orgs')}: ${k.orgs.slice(0, 3).join(', ')}` : ''}
                {(k.unattended_keys_count || 0) > 0
                  ? ` · ${k.unattended_keys_count} ${t('个后台独立密钥', 'unattended key(s)')}`
                  : ''}
              </p>
              {k.last_error && (
                <p style={{ color: 'var(--danger)' }}>{k.last_error}</p>
              )}
            </div>
            <small
              data-status={k.verified ? 'success' : 'new'}
              title={k.verified ? new Date(k.verified * 1000).toLocaleString() : ''}
            >
              {k.verified ? t('已验证', 'Verified') : t('未验证', 'Untested')}
            </small>
            <div className="proj-row">
              {k.kind === 'github' && (
                <button disabled={busy} onClick={() => useKey(k.id)}>
                  {t('用于项目', 'Use for a project')}
                  <ArrowRight />
                </button>
              )}
              <button
                disabled={busy}
                onClick={() =>
                  void act(async () => {
                    await post('/keys/' + encodeURIComponent(k.id) + '/verify');
                    tell(t('服务商验证通过', 'Verified with provider'));
                  })
                }
              >
                <ShieldCheck />
                {t('验证', 'Verify')}
              </button>
              {!(k.app || k.oauth) && (
                <button disabled={busy} onClick={() => open(k)}>
                  {t('轮换', 'Rotate')}
                </button>
              )}
              <button
                className="proj-delete"
                aria-label={
                  (k.app || k.oauth ? t('断开', 'Disconnect') : t('移除', 'Remove')) + ' ' + k.label
                }
                disabled={busy}
                onClick={() => remove(k)}
              >
                <Trash2 />
              </button>
            </div>
          </article>
        ))}
      </section>
      <Modal
        open={modalOpen}
        title={editing ? t('轮换部署凭据', 'Rotate deploy credential') : t('添加部署凭据', 'Add deploy credential')}
        busy={busy}
        onClose={() => setModalOpen(false)}
      >
        <form className="proj-modal-form" onSubmit={save} key={editing?.id || 'new'}>
          <fieldset disabled={busy}>
            <label>
              {t('服务商', 'Provider')}
              <select disabled={!!editing} value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
                <option value="github">GitHub</option>
              </select>
            </label>
            <label>
              {t('凭据名称', 'Credential name')}
              <input
                name="label"
                required
                maxLength={60}
                defaultValue={editing?.label}
                autoComplete="off"
                placeholder="GitHub · Production"
              />
            </label>
            <label>
              {editing ? t('新令牌', 'New token') : 'API Token'}
              <input
                name="token"
                required
                type="password"
                minLength={8}
                maxLength={4096}
                autoComplete="new-password"
              />
            </label>
            <p>
              {t(
                '推荐细粒度令牌，仅授予目标仓库 Contents 读取权限。上游云厂商凭据请前往「工作空间 → 云账户」配置。',
                'Use a fine-grained token with Contents read on selected repositories. Configure cloud provider credentials under Workspaces → Cloud accounts.',
              )}
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <Button variant="secondary" disabled={busy} onClick={() => setModalOpen(false)}>
                {t('取消', 'Cancel')}
              </Button>
              <Button type="submit" variant="primary" loading={busy} icon={<LockKeyhole size={14} />}>
                {t('加密保存', 'Save encrypted')}
              </Button>
            </div>
          </fieldset>
        </form>
      </Modal>
      {removingKey && (removingKey.app || removingKey.oauth) && (
        <ConfirmModal
          open
          danger
          busy={busy}
          title={t(`断开本地连接「${removingKey.label}」`, `Disconnect "${removingKey.label}"`)}
          impacts={[
            t('仅移除 OpsLink 本地保存的连接记录，不会自动撤销 GitHub 端授权', 'Removes the local connection only; revoke the GitHub grant separately if needed'),
            t('依赖该连接的项目将无法拉取仓库，直到重新授权', 'Projects using this connection cannot pull until reconnected'),
          ]}
          confirmLabel={t('确认断开', 'Disconnect')}
          onCancel={() => setRemovingKey(null)}
          onConfirm={confirmRemoveKey}
        />
      )}
      {removingKey && !(removingKey.app || removingKey.oauth) && (
        <Modal
          open
          busy={busy}
          title={t(`移除本地部署凭据「${removingKey.label}」`, `Remove credential "${removingKey.label}"`)}
          onClose={() => setRemovingKey(null)}
          footer={
            <>
              <Button variant="secondary" disabled={busy} onClick={() => setRemovingKey(null)}>
                {t('取消', 'Cancel')}
              </Button>
              <Button
                variant="danger-solid"
                loading={busy}
                disabled={typedName.trim() !== removingKey.label}
                onClick={confirmRemoveKey}
              >
                {t('确认移除', 'Remove')}
              </Button>
            </>
          }
        >
          <div className="ui-impact-box">
            <strong>{t('影响范围', 'Impact scope')}</strong>
            <ul>
              <li>{t('仅移除本地部署密钥库中的凭据，不撤销远端服务商令牌', 'Removes local vault copy only; remote provider token is unchanged')}</li>
              <li>{t('引用此凭据的部署任务需改选其他有效凭据', 'Deployments referencing this credential must select another credential')}</li>
            </ul>
          </div>
          <label style={{ display: 'grid', gap: 6, marginTop: 12 }}>
            <span>
              {t('请输入凭据名称以确认移除：', 'Type the credential name to confirm:')}{' '}
              <code>{removingKey.label}</code>
            </span>
            <Input
              autoFocus
              value={typedName}
              onChange={(e) => setTypedName(e.target.value)}
              placeholder={removingKey.label}
            />
          </label>
        </Modal>
      )}
    </>
  );
}
