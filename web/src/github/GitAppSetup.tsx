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
  linked: (id: string) => void;
};
export function GitAppSetup({ config, app, busy, act, tell, linked }: AppProps) {
  const t = useText();
  const [org, setOrg] = useState(false);
  const [name, setName] = useState('');
  const installed = app?.installations ?? [];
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
      form.submit();
      form.remove();
    });
  }
  function connect() {
    void act(async () => {
      const result = await post<{ url: string }>('/github/connect');
      const dest = githubURL(result.url);
      if (dest.pathname !== '/login/oauth/authorize') throw new Error('Invalid GitHub destination');
      location.assign(dest.href);
    });
  }
  function attach(id: number) {
    void act(async () => {
      const result = await post<{ id: string }>('/github/install', { installation_id: id });
      linked(result.id);
      tell(
        t('已连接 GitHub App，请查看授权的仓库。', 'GitHub App connected. Select an authorized repository.'),
      );
    });
  }
  const install =
    app?.install_url &&
    /^https:\/\/github\.com\/apps\/[-a-z0-9_]+\/installations\/new(?:\?.*)?$/i.test(app.install_url)
      ? app.install_url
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
                '在 opslink.toml 的 [server] 中设置 HTTPS 的 public_url 后可创建 GitHub App。也可添加细粒度令牌。',
                'Configure an HTTPS [server] public_url in opslink.toml to create an app, or add a fine-grained token.',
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
              '授权读取你可管理的安装实例，然后选择账号。',
              'Authorize access to your installations, then choose an account.',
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
  );
}
