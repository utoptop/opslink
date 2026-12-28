import { useState, type FormEvent } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  ExternalLink,
  GitBranch,
  Plus,
  RefreshCw,
  Server,
} from 'lucide-react';
import { post, useText, type Catalog, type Mutation, type Overview } from '../components/projectModel';
import { AppURLs, GitAppCredentials } from './GitAppCredentials';
import type { AppCheck, GitHubApp } from './model';
import '../components/projects.css';

function githubURL(value: string) {
  const dest = new URL(value);
  if (dest.origin !== 'https://github.com' || dest.password || dest.username)
    throw new Error('Invalid GitHub destination');
  return dest;
}
type AppProps = Mutation & {
  config: Catalog['github'];
  app: Overview['github_app'];
  apps?: GitHubApp[];
  requestedId?: string;
  check?: AppCheck;
  selecting?: boolean;
  appSaved: (id: string, check?: AppCheck) => void;
  clearError: () => void;
  linked: (id: string) => void;
};
type Mode = 'link' | 'create' | 'import' | 'rotate';

export function GitAppSetup({
  config,
  app,
  apps,
  requestedId,
  check,
  selecting,
  busy,
  act,
  tell,
  linked,
  appSaved,
  clearError,
}: AppProps) {
  const t = useText();
  const [org, setOrg] = useState(false);
  const [name, setName] = useState('');
  const [isPublic, setPublic] = useState(false);
  const [selected, setSelected] = useState(requestedId ?? app?.app_id ?? apps?.[0]?.app_id ?? '');
  const current = apps?.find((row) => row.app_id === selected);
  // Older servers only expose one app and do not accept app_id in requests.
  const legacy = apps === undefined && app?.enabled && (!selected || selected === app.app_id);
  const available = !!current || legacy;
  const [mode, setMode] = useState<Mode>(available || selected ? 'link' : 'create');
  const details = current && selected === requestedId ? check : undefined;
  const inFlow = legacy || (!!current && app?.app_id === current.app_id);
  const installed = inFlow ? (app?.installations ?? []) : [];
  const emptySelection = selecting && inFlow && !installed.length;
  const appId = selected ? { app_id: selected } : {};
  function show(next: Mode) {
    clearError();
    setPublic(false);
    setMode(next);
  }
  function verify() {
    void act(async () => {
      const result = await post<AppCheck>('/github/apps/verify', appId);
      appSaved(selected, result);
    });
  }
  function create(e: FormEvent) {
    e.preventDefault();
    void act(async () => {
      const result = await post<{ url: string; manifest: { public: boolean } }>('/github/manifest', {
        ...(org ? { organization: name.trim() } : {}),
        ...(isPublic ? { public: true } : {}),
      });
      const dest = githubURL(result.url);
      if (
        dest.pathname !==
          (org ? '/organizations/' + name.trim() + '/settings/apps/new' : '/settings/apps/new') ||
        !dest.searchParams.get('state') ||
        result.manifest.public !== isPublic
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
      form.submit();
      form.remove();
    });
  }
  function connect() {
    void act(async () => {
      const result = await post<{ url: string }>('/github/connect', appId);
      const dest = githubURL(result.url);
      if (
        dest.pathname !== '/login/oauth/authorize' ||
        !dest.searchParams.get('state') ||
        (current &&
          (dest.searchParams.getAll('client_id').length !== 1 ||
            dest.searchParams.get('client_id') !== current.client_id))
      )
        throw new Error('Invalid GitHub destination');
      location.assign(dest.href);
    });
  }
  function attach(id: number) {
    void act(async () => {
      const result = await post<{ id: string }>('/github/install', { ...appId, installation_id: id });
      linked(result.id);
      tell(
        t('已连接 GitHub App，请查看授权的仓库。', 'GitHub App connected. Select an authorized repository.'),
      );
    });
  }
  const installURL = current ? current.install_url : legacy ? app?.install_url : null;
  const install =
    installURL &&
    /^https:\/\/github\.com\/apps\/[-a-z0-9_]+\/installations\/new(?:\?.*)?$/i.test(installURL) &&
    (!current || installURL.split('/')[4] === (details?.slug ?? current.slug))
      ? installURL
      : null;
  return (
    <section className="proj-box proj-git-app">
      <header>
        <span className="proj-icon">
          <GitBranch />
        </span>
        <div>
          <h2>GitHub App</h2>
          <p>
            {t(
              '按需选择仓库。SSO 登录不会授予仓库权限。',
              'Sign-in never grants repository access. Connect repositories separately.',
            )}
          </p>
        </div>
      </header>
      <div className="proj-row gh-app-switch">
        {apps && apps.length > 0 && (
          <select
            aria-label={t('选择 GitHub App', 'Select GitHub App')}
            value={mode === 'link' && current ? selected : ''}
            disabled={busy}
            onChange={(e) => {
              setSelected(e.target.value);
              show('link');
            }}
          >
            <option value="" disabled>
              {t('选择已有应用', 'Select an existing app')}
            </option>
            {apps.map((row) => (
              <option value={row.app_id} key={row.app_id}>
                {row.slug} · {row.app_id}
              </option>
            ))}
          </select>
        )}
        <button type="button" disabled={busy} aria-pressed={mode === 'create'} onClick={() => show('create')}>
          <Plus />
          {t('新建应用', 'New app')}
        </button>
        <button type="button" disabled={busy} aria-pressed={mode === 'import'} onClick={() => show('import')}>
          {t('导入已有应用', 'Import existing app')}
        </button>
        {mode !== 'link' && available && (
          <button type="button" disabled={busy} onClick={() => show('link')}>
            {t('返回', 'Back')}
          </button>
        )}
      </div>
      {mode === 'link' && !available && (
        <p className="proj-attention" role="alert">
          {t('此应用不可用，请重新选择。', 'This app is unavailable. Select an app again.')}
        </p>
      )}
      {(mode !== 'link' || available) && (
        <div className="proj-step" data-done={mode === 'link'}>
          <span>{mode === 'link' ? <Check /> : 1}</span>
          <div>
            <h3>
              {mode === 'link'
                ? t('应用已配置', 'App configured')
                : mode === 'create'
                  ? t('创建 GitHub App', 'Create a GitHub App')
                  : mode === 'rotate'
                    ? t('轮换应用凭据', 'Rotate app credentials')
                    : t('导入 GitHub App', 'Import a GitHub App')}
            </h3>
            {mode === 'import' || mode === 'rotate' ? (
              <GitAppCredentials
                key={mode + selected}
                current={mode === 'rotate' ? current : undefined}
                origin={config?.origin}
                busy={busy}
                act={act}
                tell={tell}
                saved={appSaved}
              />
            ) : mode === 'link' ? (
              current ? (
                <>
                  <p>
                    <strong>{details?.slug ?? current.slug}</strong> · App ID {current.app_id} · v
                    {current.version} ·{' '}
                    {current.visibility === 'public'
                      ? t('公开', 'Public')
                      : current.visibility === 'private'
                        ? t('私有', 'Private')
                        : t('可见性未知', 'Visibility unknown')}{' '}
                    ·{' '}
                    {current.source === 'file'
                      ? 'opslink.toml'
                      : current.source === 'legacy'
                        ? t('旧版配置', 'Legacy')
                        : t('凭据库', 'Vault')}
                  </p>
                  <details className="gh-app-details" key={selected} open={!!details}>
                    <summary>{t('应用权限与回调地址', 'App permissions and callback URLs')}</summary>
                    <p>
                      Client ID {current.client_id} · Webhook{' '}
                      {current.webhook_configured ? t('已配置', 'configured') : t('未配置', 'not configured')}
                    </p>
                    <AppURLs
                      origin={config?.origin}
                      appId={current.source === 'vault' ? current.app_id : ''}
                    />
                    <div className="gh-app-permissions">
                      {Object.entries(details?.permissions ?? current.permissions ?? {}).map(
                        ([key, access]) => (
                          <code key={key}>
                            {key} · {access}
                          </code>
                        ),
                      )}
                      {!Object.keys(details?.permissions ?? current.permissions ?? {}).length && (
                        <small>{t('暂无权限记录', 'No recorded permissions')}</small>
                      )}
                    </div>
                  </details>
                  <p>
                    {current.source === 'vault'
                      ? t(
                          '检测到变更将停用相关安装，请重新验证。',
                          'Detected changes disable linked installations until verified.',
                        )
                      : t(
                          '只读配置。检测结果仅供本次查看。',
                          'Read-only configuration. Live checks are not saved.',
                        )}
                  </p>
                  {details && (
                    <p role="status" className={details.changed ? 'proj-attention' : undefined}>
                      {details.changed
                        ? t(
                            '应用权限已变更，请核对安装。',
                            'App permissions changed. Review the installations.',
                          )
                        : current.source === 'vault'
                          ? t('已验证，权限未变化。', 'Verified. Permissions unchanged.')
                          : t('已读取 GitHub 当前权限。', 'Loaded current GitHub permissions.')}
                    </p>
                  )}
                  <div className="proj-row">
                    <button type="button" disabled={busy} onClick={verify}>
                      <RefreshCw />
                      {t('重新检测权限', 'Check permissions')}
                    </button>
                    {current.source === 'vault' && (
                      <button type="button" disabled={busy} onClick={() => show('rotate')}>
                        {t('轮换应用凭据', 'Rotate app credentials')}
                      </button>
                    )}
                  </div>
                </>
              ) : (
                <p>
                  {app?.slug && <strong>{app.slug} · </strong>}
                  {config?.source === 'file' ? 'opslink.toml' : t('OpsLink 凭据库', 'OpsLink vault')} ·{' '}
                  {config?.origin}
                </p>
              )
            ) : config?.can_create ? (
              <form onSubmit={create}>
                <fieldset disabled={busy}>
                  <label className="gh-check">
                    <input type="checkbox" checked={isPublic} onChange={(e) => setPublic(e.target.checked)} />
                    {t('创建公开应用', 'Create a public app')}
                  </label>
                  {isPublic ? (
                    <p className="proj-attention">
                      {t(
                        '其他 GitHub 账号也可安装此应用。现有应用的可见性不会变化。',
                        'Other GitHub accounts can install this app. Existing apps keep their visibility.',
                      )}
                    </p>
                  ) : (
                    <p>
                      {t(
                        '私有 GitHub App 只能安装在创建它的个人账号或组织下。仓库属于组织时，请在此选择「组织」。',
                        'A private GitHub App can only be installed on the account that owns it. For an organization repository, select Organization here.',
                      )}
                    </p>
                  )}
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
                  '在 opslink.toml 的 [server] 中设置 HTTPS 的 public_url 后可创建 GitHub App。也可添加细粒度令牌。',
                  'Configure an HTTPS [server] public_url in opslink.toml to create an app, or add a fine-grained token.',
                )}
              </p>
            )}
          </div>
        </div>
      )}
      {mode === 'link' && available && (
        <>
          <div className="proj-step">
            <span>2</span>
            <div>
              <h3>{t('安装并选择仓库', 'Install and select repositories')}</h3>
              <p>
                {current?.visibility === 'public'
                  ? t(
                      '在目标账号安装并仅选择需要的仓库。已安装可直接前往第 3 步。',
                      'Install on the target account and choose only the required repositories. Already installed? Go to step 3.',
                    )
                  : t(
                      '用应用所属账号安装，只选择需要的仓库。已安装可直接前往第 3 步。',
                      'Install on the account that owns the app and select only the repositories you need. Already installed? Go to step 3.',
                    )}
              </p>
              <div className="proj-row">
                {install && (
                  <a className="proj-install" target="_blank" rel="noopener noreferrer" href={install}>
                    {t('安装 GitHub App', 'Install GitHub App')}
                    <ExternalLink />
                  </a>
                )}
                <a target="_blank" rel="noopener noreferrer" href="https://github.com/settings/installations">
                  {t('查看已安装的应用', 'Check installed apps')} <ArrowUpRight />
                </a>
              </div>
              {install && current?.visibility !== 'public' && (
                <details className="gh-install-help" open={emptySelection}>
                  <summary>
                    {t('看到 “is a private GitHub App” 提示？', 'Seeing “is a private GitHub App”?')}
                  </summary>
                  <p>
                    {t(
                      '私有应用无需改为公开。若没有 Install 按钮，请用创建应用的账号打开',
                      'Keep the app private. If Install is missing, sign in as the owner and open ',
                    )}
                    <a target="_blank" rel="noopener noreferrer" href="https://github.com/settings/apps">
                      {t('个人开发者设置', 'personal developer settings')}
                    </a>
                    {t(
                      '，找到该应用，点击 Edit → Install App → Install。组织应用请从组织设置进入 Developer settings → GitHub Apps。安装后回到此页继续授权。',
                      ', find the app and choose Edit → Install App → Install. For an organization app, use the organization’s Settings → Developer settings → GitHub Apps. Return here to authorize.',
                    )}
                  </p>
                </details>
              )}
            </div>
          </div>
          <div className="proj-step">
            <span>3</span>
            <div>
              <h3>{t('关联安装实例', 'Link installation')}</h3>
              <p className={emptySelection ? 'proj-attention' : undefined}>
                {emptySelection
                  ? t(
                      '未找到可用的安装实例。请检查第 2 步是否已完成，再用有权访问该应用的 GitHub 账号重新授权。',
                      'No installations available. Check step 2, then authorize again with a GitHub account that has access.',
                    )
                  : t(
                      '授权读取你可管理的安装实例，然后选择账号。',
                      'Authorize access to your installations, then choose an account.',
                    )}
              </p>
              {app?.enabled || (current && config?.can_create) ? (
                <button
                  disabled={busy}
                  type="button"
                  className={installed.length ? '' : 'proj-primary'}
                  onClick={connect}
                >
                  {installed.length ? <RefreshCw /> : <GitBranch />}
                  {installed.length || emptySelection
                    ? t('重新授权或换账号', 'Reconnect or switch accounts')
                    : t('授权并获取安装列表', 'Authorize and list installations')}
                  <ArrowUpRight />
                </button>
              ) : (
                <p className="proj-attention">
                  {t(
                    '请配置可访问的 HTTPS public_url 以接收授权回调。',
                    'Configure an HTTPS public_url to receive authorization callbacks.',
                  )}
                </p>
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
        </>
      )}
    </section>
  );
}
