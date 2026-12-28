import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  Blocks,
  BookMarked,
  Check,
  KeyRound,
  LockKeyhole,
  Plus,
  ShieldCheck,
} from 'lucide-react';
import { post, useText, type Catalog } from '../components/projectModel';
import { request } from '../lib/api';
import { Button, EmptyState, ErrorBanner, Input, Modal, Select, Skeleton, useToast } from '../ui';
import { accountPath, errorText, time, useRead, type Account, type Accounts, type AppCheck } from './model';
import { AccountState, NoRows, Pages, SearchField } from './Shared';
import { GitAppSetup } from './GitAppSetup';

export type Change =
  | { mode: 'new' | 'oauth' }
  | { mode: 'app'; selecting?: boolean; appId?: string; check?: AppCheck }
  | { mode: 'detail' | 'rotate' | 'remove' | 'status' | 'reauthorize' | 'uninstall'; account: Account };
type Saved = { id: string; affected_unattended_keys?: { name: string }[] };
const method = (a: Account) =>
  a.auth_kind === 'github_app' ? 'GitHub App' : a.auth_kind === 'pat' ? 'PAT' : 'OAuth';
function installationURL(account: Account) {
  const personal = 'https://github.com/settings/installations';
  const org = account.account_type === 'Organization' && account.github_login;
  const base =
    org && /^[a-z0-9-]+$/i.test(org)
      ? 'https://github.com/organizations/' + org + '/settings/installations'
      : personal;
  return base + (account.installation_id ? '/' + account.installation_id : '');
}

function InstallationInfo({ account }: { account: Account }) {
  const t = useText();
  if (account.auth_kind !== 'github_app') return null;
  return (
    <div>
      <dt>App ID · {t('安装 ID', 'Installation ID')}</dt>
      <dd>
        {account.app_id || '—'} / {account.installation_id || '—'}
      </dd>
    </div>
  );
}

export function AccountsList({
  data,
  selected,
  manage,
  browse,
  access,
}: {
  data: Accounts;
  selected?: string;
  manage: (c: Change) => void;
  browse: (id: string) => void;
  access: () => void;
}) {
  const t = useText();
  const [search, query] = useState('');
  const [kind, filter] = useState('');
  const [status, setStatus] = useState('');
  const [index, setPage] = useState(1);
  const rows = data.accounts.filter(
    (a) =>
      (!kind || kind === a.auth_kind) &&
      (!status || status === a.status) &&
      [a.label, a.github_login, a.github_id, a.app_id, a.installation_id, a.orgs?.join(' '), method(a)]
        .join(' ')
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  );
  const page = Math.max(1, Math.min(index, Math.ceil(rows.length / 8)));
  return (
    <div className="gh-stack">
      <div className="gh-toolbar">
        <SearchField
          label={t('搜索账号、组织或 ID', 'Search accounts, organizations or IDs')}
          value={search}
          set={(s) => {
            query(s);
            setPage(1);
          }}
        />
        <Select
          aria-label={t('授权方式', 'Connection type')}
          value={kind}
          onChange={(e) => {
            filter(e.target.value);
            setPage(1);
          }}
        >
          <option value="">{t('全部方式', 'All methods')}</option>
          <option value="github_app">GitHub App</option>
          <option value="pat">PAT</option>
          <option value="oauth">OAuth</option>
        </Select>
        <Select
          aria-label={t('连接状态', 'Connection status')}
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(1);
          }}
        >
          <option value="">{t('全部状态', 'All statuses')}</option>
          <option value="verified">{t('已验证', 'Verified')}</option>
          <option value="unverified">{t('未验证', 'Unverified')}</option>
          <option value="disabled">{t('已停用', 'Disabled')}</option>
          <option value="expired">{t('已过期', 'Expired')}</option>
          <option value="error">{t('异常', 'Error')}</option>
        </Select>
      </div>
      {!data.accounts.length ? (
        <EmptyState
          icon={<BookMarked size={23} />}
          title={t('还没有连接 GitHub 账号', 'No GitHub accounts connected')}
          description={t(
            '通过 GitHub App 选择仓库，或使用细粒度个人访问令牌。',
            'Choose repositories with a GitHub App or use a fine-grained personal access token.',
          )}
          actions={
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => manage({ mode: 'app' })}>
              {t('连接第一个账号', 'Connect your first account')}
            </Button>
          }
        />
      ) : !rows.length ? (
        <NoRows />
      ) : (
        <div className="gh-account-grid">
          {rows.slice((page - 1) * 8, page * 8).map((a) => (
            <article className="gh-account" key={a.id}>
              <header>
                <span className="gh-monogram" aria-hidden>
                  {(a.github_login || a.label).slice(0, 2).toUpperCase()}
                </span>
                <div className="gh-name">
                  <strong>
                    <bdi>{a.label}</bdi>
                  </strong>
                  <small>
                    {a.github_login ? '@' + a.github_login + ' · ' : ''}
                    {method(a)}
                  </small>
                </div>
                <AccountState account={a} />
              </header>
              <dl className="gh-data">
                <InstallationInfo account={a} />
                <div>
                  <dt>{t('仓库权限', 'Repository access')}</dt>
                  <dd>
                    {a.repository_selection === 'selected'
                      ? t('指定仓库', 'Selected repositories')
                      : a.private_repos_access
                        ? t('包括私有仓库', 'Includes private repositories')
                        : t('按上游授权', 'As granted by GitHub')}
                  </dd>
                </div>
                <div>
                  <dt>{t('最近验证', 'Last verified')}</dt>
                  <dd>{time(a.verified_at || a.verified)}</dd>
                </div>
                <div>
                  <dt>{t('剩余请求', 'Rate limit left')}</dt>
                  <dd>
                    {a.rate_limit_remaining ?? '—'}
                    {a.rate_limit_limit ? ' / ' + a.rate_limit_limit : ''}
                  </dd>
                </div>
              </dl>
              {a.last_error && <p className="gh-error">{a.last_error}</p>}
              <footer>
                <Button size="sm" onClick={() => manage({ mode: 'detail', account: a })}>
                  {t('权限与设置', 'Permissions & settings')}
                </Button>
                {selected === a.id && (
                  <span className="gh-selected">
                    <Check size={13} />
                    {t('当前', 'Current')}
                  </span>
                )}
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={a.status === 'disabled' || a.status === 'expired'}
                  onClick={() => browse(a.id)}
                >
                  {t('查看仓库', 'Repositories')}
                  <ArrowRight size={14} />
                </Button>
              </footer>
            </article>
          ))}
        </div>
      )}
      <Pages page={page} more={page * 8 < rows.length} set={setPage} />
      <aside className="gh-hint">
        <ShieldCheck size={17} />
        <p>
          {t(
            'GitHub 单点登录仅用于身份验证。已连接账号可用于项目部署，AI 客户端访问需单独授权。',
            'GitHub SSO only signs you in. Linked accounts can deploy projects. AI clients need a separate grant.',
          )}
        </p>
        <Button size="sm" variant="ghost" onClick={access}>
          {t('授权中心', 'Access Center')} <ArrowUpRight size={14} />
        </Button>
      </aside>
    </div>
  );
}

export function AccountDialog({
  action,
  data,
  close,
  change,
  appSaved,
  saved,
}: {
  action: Change;
  data: Accounts;
  close: () => void;
  change: (c: Change) => void;
  appSaved: (appId: string, check?: AppCheck) => void;
  saved: (result: Saved) => void;
}) {
  const t = useText();
  const toast = useToast();
  const a = 'account' in action ? action.account : null;
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const [error, setError] = useState('');
  const errorBox = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (error) errorBox.current?.scrollIntoView({ block: 'nearest' });
  }, [error]);
  const [confirm, typed] = useState('');
  const { mode } = action;
  const config = useRead<Catalog>(mode === 'app' ? '/projects/catalog' : null);
  const disabled = a?.status === 'disabled';
  const installation =
    a?.auth_kind === 'github_app' && a.app_id && a.installation_id
      ? a.app_id + '/' + a.installation_id
      : null;
  const [privateRepos, setPrivateRepos] = useState(false);
  const oauth = useRead<{ enabled: boolean; redirect_uri?: string }>(
    mode === 'oauth' || mode === 'reauthorize' ? '/github/oauth' : null,
  );
  const toggle = disabled ? t('启用账号', 'Enable account') : t('停用账号', 'Disable account');
  const title = {
    new: t('连接 GitHub 账号', 'Connect GitHub account'),
    app: t('连接 GitHub 账号', 'Connect GitHub account'),
    detail: t('权限与设置', 'Permissions & settings'),
    status: toggle,
    remove: t('断开 GitHub 账号', 'Disconnect GitHub account'),
    uninstall: t('卸载 GitHub App', 'Uninstall GitHub App'),
    rotate: t('轮换个人访问令牌', 'Rotate personal access token'),
    oauth: t('连接 GitHub 账号', 'Connect GitHub account'),
    reauthorize: t('重新授权', 'Reauthorize') + ' · ' + a?.label,
  }[mode];
  const tell = (msg: string) => toast.push(msg, 'success');
  async function act(work: () => Promise<void>) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setError('');
    try {
      await work();
    } catch (err) {
      setError(errorText(err));
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  function tokenSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = new FormData(e.currentTarget);
    const token = e.currentTarget.elements.namedItem('token') as HTMLInputElement;
    token.value = '';
    void act(async () => {
      const res = await request<Saved>('/github/accounts', {
        method: 'POST',
        body: JSON.stringify({
          id: a?.id,
          version: a?.version,
          verify: true,
          label: String(fields.get('label')).trim(),
          token: String(fields.get('token')).trim(),
        }),
      });
      saved(res);
      tell(t('凭据已验证并加密保存', 'Verified and saved in the vault'));
    });
  }
  return (
    <Modal open busy={busy} title={title} onClose={close}>
      <div className="gh-stack">
        {(mode === 'new' || mode === 'app' || mode === 'oauth') && (
          <div className="gh-segment">
            <button disabled={busy} aria-pressed={mode === 'app'} onClick={() => change({ mode: 'app' })}>
              <Blocks size={15} />
              GitHub App
            </button>
            <button disabled={busy} aria-pressed={mode === 'oauth'} onClick={() => change({ mode: 'oauth' })}>
              OAuth
            </button>
            <button disabled={busy} aria-pressed={mode === 'new'} onClick={() => change({ mode: 'new' })}>
              <KeyRound size={15} />
              Personal access token
            </button>
          </div>
        )}
        {error && (
          <div ref={errorBox}>
            <ErrorBanner message={error} />
          </div>
        )}
        {(mode === 'oauth' || mode === 'reauthorize') && (
          <>
            <p>
              {t(
                '此授权用于 GitHub 仓库，与 SSO 登录分离。默认请求 read:user 读取 GitHub 个人资料，仓库仅读取公开内容。',
                'Repository authorization is independent of SSO. The default read:user scope reads your GitHub profile. Only public repository content is accessible by default.',
              )}
            </p>
            {oauth.loading ? (
              <Skeleton rows={2} />
            ) : oauth.error ? (
              <ErrorBanner message={oauth.error} />
            ) : !oauth.value?.enabled ? (
              <p>{t('请先配置独立的 GitHub OAuth 应用。', 'Configure a separate GitHub OAuth app first.')}</p>
            ) : (
              <>
                <label className="gh-check">
                  <input
                    type="checkbox"
                    checked={privateRepos}
                    disabled={busy}
                    onChange={(e) => setPrivateRepos(e.target.checked)}
                  />
                  {t(
                    '申请 repo 权限，完整读写私有仓库',
                    'Request repo scope for full read/write access to private repositories',
                  )}
                </label>
                {privateRepos && (
                  <ErrorBanner
                    tone="warning"
                    message={t(
                      'repo 包含可访问仓库的写权限。若只需部分仓库，请使用 GitHub App。',
                      'The repo scope includes write access. Use a GitHub App to select individual repositories.',
                    )}
                  />
                )}
                <Button
                  variant="primary"
                  loading={busy}
                  icon={<ArrowUpRight size={14} />}
                  onClick={() =>
                    void act(async () => {
                      const result = await request<{ url: string }>('/github/oauth', {
                        method: 'POST',
                        body: JSON.stringify({
                          private_repos: privateRepos,
                          account_id: a?.id,
                          version: a?.version,
                        }),
                      });
                      const url = new URL(result.url);
                      if (
                        url.origin !== 'https://github.com' ||
                        url.username ||
                        url.password ||
                        url.pathname !== '/login/oauth/authorize' ||
                        !url.searchParams.get('state')
                      )
                        throw new Error('Invalid GitHub destination');
                      location.assign(url.href);
                    })
                  }
                >
                  {t('前往 GitHub 授权', 'Authorize on GitHub')}
                </Button>
              </>
            )}
          </>
        )}
        {mode === 'app' && (
          <div className="proj gh-setup">
            {config.loading ? (
              <Skeleton rows={3} />
            ) : config.error ? (
              <ErrorBanner message={config.error} />
            ) : (
              <GitAppSetup
                config={config.value?.github}
                app={data.github_app}
                apps={data.github_apps}
                requestedId={action.appId}
                check={action.check}
                selecting={action.selecting}
                appSaved={appSaved}
                clearError={() => setError('')}
                busy={busy}
                act={act}
                tell={tell}
                linked={(id) => saved({ id })}
              />
            )}
          </div>
        )}
        {(mode === 'new' || mode === 'rotate') && (
          <form onSubmit={tokenSubmit}>
            <fieldset className="gh-form" disabled={busy}>
              <label>
                {t('凭据名称', 'Credential name')}
                <Input
                  required
                  autoComplete="off"
                  name="label"
                  maxLength={60}
                  defaultValue={a?.label}
                  placeholder="GitHub · Production"
                />
              </label>
              <label>
                {a ? t('新令牌', 'New token') : 'Personal access token'}
                <Input
                  name="token"
                  type="password"
                  autoComplete="new-password"
                  minLength={8}
                  maxLength={4096}
                  required
                />
              </label>
              <p>
                {a
                  ? t(
                      '请使用同一个 GitHub 账号的新令牌。轮换会使原有后台托付失效。',
                      'Use a new token for the same GitHub identity. Rotation invalidates previous unattended grants.',
                    )
                  : t(
                      '建议使用细粒度令牌，仅授权需要的仓库。令牌验证后加密保存，无法再次查看。',
                      'Use a fine-grained token limited to required repositories. Tokens are verified, encrypted and never displayed again.',
                    )}
              </p>
              <div className="gh-row">
                <a
                  href="https://github.com/settings/personal-access-tokens/new"
                  target="_blank"
                  rel="noreferrer"
                  className="gh-link"
                >
                  {t('生成令牌', 'Generate token')} <ArrowUpRight size={14} />
                </a>
                <Button type="submit" variant="primary" loading={busy} icon={<LockKeyhole size={14} />}>
                  {t('验证并加密保存', 'Verify & save')}
                </Button>
              </div>
            </fieldset>
          </form>
        )}
        {a && mode === 'detail' && (
          <>
            <div className="gh-row">
              <b>{a.label}</b>
              <AccountState account={a} />
            </div>
            <dl className="gh-data">
              <div>
                <dt>GitHub ID</dt>
                <dd>
                  {a.github_login ? '@' + a.github_login + ' · ' : ''}
                  {a.github_id || '—'}
                </dd>
              </div>
              <div>
                <dt>{t('授权方式', 'Method')}</dt>
                <dd>
                  {method(a)} · v{a.version}
                </dd>
              </div>
              <InstallationInfo account={a} />
              <div>
                <dt>{t('组织', 'Organizations')}</dt>
                <dd>{a.orgs?.join(', ') || '—'}</dd>
              </div>
              <div>
                <dt>{t('授权范围', 'Scopes')}</dt>
                <dd>{a.scopes?.join(', ') || t('上游未返回范围', 'Not reported')}</dd>
              </div>
              {Object.entries(a.permissions || {}).map(([k, v]) => (
                <div key={k}>
                  <dt>{k}</dt>
                  <dd>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd>
                </div>
              ))}
              <div>
                <dt>{t('过期时间', 'Expiry')}</dt>
                <dd>{time(a.expires_at)}</dd>
              </div>
              <div>
                <dt>{t('限流重置', 'Rate limit reset')}</dt>
                <dd>{time(a.rate_limit_reset)}</dd>
              </div>
              <div>
                <dt>{t('后台托付', 'Unattended grants')}</dt>
                <dd>{a.unattended_keys_count || 0}</dd>
              </div>
            </dl>
            {a.auth_kind === 'github_app' && (
              <div className="gh-wrap gh-installation-tools">
                <a className="gh-link" href={installationURL(a)} target="_blank" rel="noopener noreferrer">
                  {t('在 GitHub 管理安装', 'Manage installation on GitHub')} <ArrowUpRight size={14} />
                </a>
                {a.app_id && (
                  <Button size="sm" disabled={busy} onClick={() => change({ mode: 'app', appId: a.app_id! })}>
                    {t('管理应用', 'Manage app')}
                  </Button>
                )}
                {installation && !disabled && (
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy}
                    onClick={() => change({ mode: 'uninstall', account: a })}
                  >
                    {t('卸载应用', 'Uninstall app')}
                  </Button>
                )}
              </div>
            )}
            <div className="gh-wrap">
              <Button
                loading={busy}
                disabled={disabled}
                icon={<ShieldCheck size={15} />}
                onClick={() =>
                  void act(async () => {
                    const r = await request<Partial<Saved>>(accountPath(a.id) + '/verify', {
                      method: 'POST',
                    });
                    tell(t('已验证 GitHub 连接', 'GitHub connection verified'));
                    saved({ id: a.id, affected_unattended_keys: r?.affected_unattended_keys });
                  })
                }
              >
                {t('验证连接', 'Verify connection')}
              </Button>
              {a.auth_kind === 'oauth' && (
                <Button disabled={busy} onClick={() => change({ mode: 'reauthorize', account: a })}>
                  {t('重新授权', 'Reauthorize')}
                </Button>
              )}
              {a.auth_kind === 'pat' && (
                <Button disabled={busy} onClick={() => change({ mode: 'rotate', account: a })}>
                  {t('轮换令牌', 'Rotate token')}
                </Button>
              )}
              <Button disabled={busy} onClick={() => change({ mode: 'status', account: a })}>
                {toggle}
              </Button>
              <Button disabled={busy} variant="danger" onClick={() => change({ mode: 'remove', account: a })}>
                {t('断开连接', 'Disconnect')}
              </Button>
            </div>
          </>
        )}
        {a && mode === 'uninstall' && installation && (
          <>
            <strong>
              {a.label} · @{a.github_login || '—'} · v{a.version}
            </strong>
            <ErrorBanner
              tone="warning"
              message={t(
                '将从 GitHub 卸载整个安装实例，所有关联仓库、项目、工作空间和客户端都会失去访问权限。即使 GitHub 卸载失败，本地账号也会先停用。若只需停止本地访问，请取消后选择停用账号。',
                'This removes the entire installation on GitHub. All associated repositories, projects, workspaces and clients will lose access. The local account is disabled first, even if GitHub fails. To stop local access only, cancel and choose Disable account.',
              )}
            />
            <label className="gh-field">
              {t('输入以下 App ID/安装 ID 以确认', 'Type the App ID/installation ID to confirm')}
              <code>{installation}</code>
              <Input
                autoComplete="off"
                disabled={busy}
                value={confirm}
                onChange={(e) => typed(e.target.value)}
              />
            </label>
            <div className="gh-row">
              <Button disabled={busy} onClick={close}>
                {t('取消', 'Cancel')}
              </Button>
              <Button
                loading={busy}
                disabled={confirm !== installation}
                variant="danger-solid"
                onClick={() =>
                  void act(async () => {
                    try {
                      const response = await post<{ uninstalled: boolean }>('/github/apps/uninstall', {
                        account_id: a.id,
                        app_id: a.app_id,
                        installation_id: a.installation_id,
                        version: a.version,
                        confirm,
                      });
                      if (response?.uninstalled !== true)
                        throw new Error(t('服务未确认执行结果。', 'Missing confirmation from the server.'));
                      tell(t('GitHub App 已卸载', 'GitHub App uninstalled'));
                    } catch (err) {
                      toast.push(
                        t(
                          '未确认卸载成功。请检查本地账号状态及 GitHub 安装。',
                          'Uninstall not confirmed. Check local account status and GitHub installation.',
                        ) +
                          ' ' +
                          errorText(err),
                        'danger',
                      );
                    } finally {
                      saved({ id: a.id });
                    }
                  })
                }
              >
                {t('确认卸载', 'Confirm uninstall')}
              </Button>
            </div>
          </>
        )}
        {a && (mode === 'remove' || mode === 'status') && (
          <>
            <strong>
              {a.label} · v{a.version}
            </strong>
            <p>
              {mode === 'remove'
                ? t(
                    '将移除本地凭据。请单独在 GitHub 撤销授权。依赖此账号的项目需要重新连接。',
                    'Removes the local credential. Revoke access separately on GitHub. Dependent projects will need a new connection.',
                  )
                : disabled
                  ? t(
                      '恢复此账号的访问权限。请重新检查后台托付。',
                      'Restores access to this account. Review unattended grants after enabling.',
                    )
                  : t(
                      '使用此账号的部署和客户端将无法访问 GitHub，后台托付将失效。',
                      'Projects and clients will lose access. Unattended grants will be invalidated.',
                    )}
            </p>
            {mode === 'remove' && (
              <label className="gh-field">
                {t('输入账号名称以确认', 'Type the account label to confirm')}
                <Input value={confirm} onChange={(e) => typed(e.target.value)} placeholder={a.label} />
              </label>
            )}
            <div className="gh-row">
              <Button disabled={busy} onClick={close}>
                {t('取消', 'Cancel')}
              </Button>
              <Button
                loading={busy}
                disabled={mode === 'remove' && confirm !== a.label}
                variant={disabled && mode === 'status' ? 'primary' : 'danger-solid'}
                onClick={() =>
                  void act(async () => {
                    if (mode === 'remove') {
                      await request(accountPath(a.id), {
                        method: 'DELETE',
                        body: JSON.stringify({ version: a.version, confirm }),
                      });
                      saved({ id: '' });
                    } else {
                      const r = await request<Saved>(accountPath(a.id) + '/status', {
                        method: 'POST',
                        body: JSON.stringify({ version: a.version, disabled: !disabled }),
                      });
                      saved(disabled ? r : { id: a.id });
                    }
                    tell(t('账号配置已更新', 'Account settings updated'));
                  })
                }
              >
                {mode === 'remove' ? t('确认断开', 'Disconnect') : toggle}
              </Button>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
