import { useEffect, useState } from 'react';
import {
  BookMarked,
  Boxes,
  Building2,
  ClipboardCheck,
  GitFork,
  Plus,
  Settings2,
  ShieldCheck,
  Terminal,
  UsersRound,
  Webhook,
} from 'lucide-react';
import { useText } from '../components/projectModel';
import { request } from '../lib/api';
import { Button, ErrorBanner, Input, Modal, Select, Skeleton, useToast } from '../ui';
import { AccountDialog, AccountsList, type Change } from './Accounts';
import { Events, HistoryPanel } from './Activity';
import { Operation, Review } from './Operations';
import { Records, Repositories, Repository } from './Repository';
import { AccountState, Refresh, Tabs } from './Shared';
import {
  accountCatalog,
  accountPath,
  errorText,
  useRead,
  type Accounts,
  type Capability,
  type Plan,
  type Query,
  type Repo,
  type Scope,
} from './model';
import './github.css';

type Permissions = { revision: number; paused: boolean; branches: string[]; operations: string[] };
function AgentPolicy({ scope, close }: { scope: Scope; close: () => void }) {
  const t = useText();
  const toast = useToast();
  const [error, fail] = useState('');
  const [busy, setBusy] = useState(false);
  const path = accountPath(scope.account.id) + '/policy';
  const read = useRead<Permissions>(path);
  const policy = read.value;
  return (
    <Modal
      open
      busy={busy}
      onClose={close}
      title={t('智能体写入策略', 'Agent write policy') + ' · ' + scope.account.label}
    >
      {read.loading && <Skeleton rows={3} />}
      {(read.error || error) && <ErrorBanner message={read.error || error} />}
      {policy && (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (busy) return;
            const fields = new FormData(e.currentTarget);
            const split = (key: string) =>
              String(fields.get(key) || '')
                .split(',')
                .map((v) => v.trim())
                .filter(Boolean);
            try {
              setBusy(true);
              await request(path, {
                method: 'PUT',
                body: JSON.stringify({
                  revision: policy.revision,
                  paused: fields.has('paused'),
                  branches: split('branches'),
                  operations: split('operations'),
                }),
              });
              toast.push(t('智能体写入策略已更新', 'Agent write policy updated'), 'success');
              close();
            } catch (err) {
              fail(errorText(err));
            } finally {
              setBusy(false);
            }
          }}
        >
          <fieldset className="gh-form" disabled={busy}>
            <label className="gh-check">
              <input type="checkbox" defaultChecked={policy.paused} name="paused" />
              {t('暂停此账号的所有智能体写入', 'Pause all agent writes for this account')}
            </label>
            <label>
              {t('工作分支白名单', 'Allowed work branches')}
              <Input
                name="branches"
                placeholder="feature/ui, release"
                defaultValue={policy.branches.join(', ')}
              />
            </label>
            <label>
              {t('写操作白名单', 'Allowed write operations')}
              <Input
                name="operations"
                placeholder="issues.create, comments.create"
                defaultValue={policy.operations.join(', ')}
              />
            </label>
            <p>
              {t(
                '用英文逗号分隔。操作留空时仅允许 write 类别，admin 和 danger 需显式授权。指定分支后，其他分支和无分支目标的写入均被阻止。更新策略会取消该账号待审批的智能体写入。',
                'Use comma-separated lists. An empty operation list allows only the write category. Admin and danger operations need explicit grants. Listing branches also blocks writes without a branch. Changes cancel pending agent plans for this account.',
              )}
            </p>
            <details>
              <summary>{t('可用写操作', 'Available writes')}</summary>
              <pre>
                {scope.catalog
                  .filter((o) => o.risk !== 'read')
                  .map((o) => o.risk + ' · ' + o.name)
                  .join('\n')}
              </pre>
            </details>
            <label className="gh-check">
              <input type="checkbox" required />
              {t('我已核对此账号的权限变更', 'I reviewed the changes to this account')}
            </label>
            <Button variant="primary" type="submit" loading={busy}>
              {t('保存策略', 'Save policy')}
            </Button>
          </fieldset>
        </form>
      )}
    </Modal>
  );
}

type Props = {
  username: string;
  onAccess: () => void;
  onDeploy: (id: string, fullName: string, branch: string) => void;
};
export default function GitHubCenter({ username, onAccess, onDeploy }: Props) {
  const t = useText();
  const toast = useToast();
  const [seq, update] = useState(0);
  const [revision, bump] = useState(0);
  const accounts = useRead<Accounts>('/github/accounts', seq);
  const catalog = useRead<{ operations: Capability[] }>('/github/operations', seq);
  const data = accounts.value;
  const [callbackParams] = useState(() => new URLSearchParams(location.hash.slice(1)));
  const callback = callbackParams.get('github');
  const callbackApp = callbackParams.get('app_id') ?? undefined;
  const callbackMissing =
    callbackApp !== undefined &&
    data &&
    (!data.github_apps?.some((item) => item.app_id === callbackApp) ||
      (callback === 'select' && data.github_app?.app_id !== callbackApp));
  const [showCallback, setShowCallback] = useState(Boolean(callback));
  const [dialog, manage] = useState<Change | null>(
    callback && !callback.startsWith('oauth_')
      ? { mode: 'app', selecting: callback === 'select', appId: callbackApp }
      : null,
  );
  const [active, switchTo] = useState('');
  const [org, setOrg] = useState('');
  const [pkg, setPkg] = useState('container');
  const [packageOwner, setPackageOwner] = useState('');
  const [query, open] = useState<Query>();
  const [policy, showPolicy] = useState(false);
  const [plan, review] = useState<Plan>();
  const [repo, select] = useState<Repo>();
  const [notice, prompt] = useState<{ id: string; names: string[] }>();
  const [busy, setBusy] = useState(false);
  const tabs = [
    ['accounts', t('账号', 'Accounts'), UsersRound],
    ['repos', t('仓库', 'Repositories'), BookMarked],
    ['orgs', t('组织', 'Organizations'), Building2],
    ['packages', 'Packages', Boxes],
    ['events', t('Webhook 事件', 'Webhook events'), Webhook],
    ['history', t('审批与审计', 'Approvals & audit'), ClipboardCheck],
  ] as const;
  type Tab = (typeof tabs)[number][0];
  const [view, tab] = useState<Tab>('accounts');
  const account = data?.accounts.find((a) => a.id === active) || (!active ? data?.accounts[0] : undefined);
  const disabled = account?.status === 'disabled' || account?.status === 'expired';
  const scope: Scope | undefined = account
    ? {
        account,
        revision,
        catalog: accountCatalog(account, catalog.value?.operations || []),
        repository: repo,
        open,
        refresh: () => bump((i) => i + 1),
      }
    : undefined;
  useEffect(() => {
    if (!callback) return;
    history.replaceState(history.state, '', location.pathname + location.search);
    sessionStorage.removeItem('opslink.github.host');
  }, [callback]);
  useEffect(() => {
    if (account && !active) change(account.id);
    else if (data && !account && active) {
      switchTo('');
      tab('accounts');
      select(undefined);
    }
  }, [account, active, data]);
  function navigate(v: Tab) {
    if (view !== v || v === 'repos') select(undefined);
    tab(v);
  }
  function change(id: string) {
    switchTo(id);
    setOrg('');
    select(undefined);
    const next = data?.accounts.find((row) => row.id === id);
    setPackageOwner(
      next?.auth_kind === 'github_app' && next.account_type === 'Organization' ? next.github_login || '' : '',
    );
    prompt(undefined);
  }
  const refresh = () => {
    update((n) => n + 1);
    bump((n) => n + 1);
  };
  function historyView() {
    review(undefined);
    navigate('history');
    bump((n) => n + 1);
  }
  const error = accounts.error || catalog.error;
  return (
    <main className="gh-shell">
      <div className="gh-page">
        <header className="gh-heading">
          <div>
            <h1>
              <GitFork size={25} />
              GitHub
            </h1>
            <p>
              {t(
                '管理仓库连接、代码变更和自动化事件。',
                'Manage repository access, code changes and automation events.',
              )}
            </p>
          </div>
          <div className="gh-wrap">
            <Refresh run={refresh} busy={accounts.loading || catalog.loading} />
            <Button
              variant="primary"
              disabled={!data}
              icon={<Plus size={15} />}
              onClick={() => manage({ mode: 'app' })}
            >
              {t('连接账号', 'Connect account')}
            </Button>
          </div>
        </header>
        {data?.accounts.length ? (
          <Tabs<Tab>
            items={tabs}
            active={view}
            select={navigate}
            label={t('GitHub 工作区', 'GitHub workspace')}
          />
        ) : null}
        {error && <ErrorBanner message={error} onRetry={refresh} />}
        {showCallback && callback && data && (
          <ErrorBanner
            tone={
              !callbackMissing && ['select', 'created', 'oauth_connected'].includes(callback)
                ? 'info'
                : 'danger'
            }
            onDismiss={() => setShowCallback(false)}
            message={
              callbackMissing
                ? t(
                    '回调与可用应用不匹配，请重新授权。',
                    'Callback does not match an available app. Authorize again.',
                  )
                : callback === 'oauth_connected'
                  ? t('GitHub 仓库账号已连接。', 'GitHub repository account connected.')
                  : callback === 'created'
                    ? t(
                        '已创建应用，请安装并选择仓库。',
                        'GitHub App created. Install and choose repositories.',
                      )
                    : callback === 'select'
                      ? data?.github_app?.installations.length
                        ? t('已完成授权，请选择安装实例。', 'Authorized. Choose an installation.')
                        : t(
                            '没有可用的安装实例，请检查安装状态和 GitHub 账号。',
                            'No installations available. Check your installation and GitHub account.',
                          )
                      : t(
                          'GitHub 授权未完成，请检查回调地址和权限。',
                          'Authorization incomplete. Check the GitHub permissions and callback URL.',
                        )
            }
          />
        )}
        {accounts.loading && <Skeleton rows={4} />}
        {notice && (
          <ErrorBanner
            tone="warning"
            message={
              t('以下密钥需要重新托付凭据', 'Re-seal unattended grants for') + ' · ' + notice.names.join(', ')
            }
            onDismiss={() => prompt(undefined)}
            retryLabel={busy ? t('签发中…', 'Re-sealing…') : t('重新签发后台托付', 'Re-seal grants')}
            onRetry={async () => {
              if (busy) return;
              try {
                setBusy(true);
                const r = await request<{ resealed: number }>('/access-center/github-reseal', {
                  method: 'POST',
                  body: JSON.stringify({ account_id: notice.id }),
                });
                toast.push(t('已签发后台托付', 'Re-sealed grants') + ' · ' + r.resealed, 'success');
                prompt(undefined);
                refresh();
              } catch (e) {
                toast.push(errorText(e), 'danger');
              } finally {
                setBusy(false);
              }
            }}
          />
        )}
        {data && view === 'accounts' && (
          <AccountsList
            data={data}
            manage={manage}
            selected={account?.id}
            access={onAccess}
            browse={(id) => {
              change(id);
              navigate('repos');
            }}
          />
        )}
        {data && scope && account && view !== 'accounts' && (
          <div className="gh-stack" key={account.id}>
            <div className="gh-row gh-account-line">
              <div className="gh-wrap">
                <Select
                  value={account.id}
                  aria-label={t('切换 GitHub 账号', 'Switch GitHub account')}
                  onChange={(e) => change(e.target.value)}
                >
                  {data.accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.label}
                      {a.github_login ? ' · @' + a.github_login : ''}
                    </option>
                  ))}
                </Select>
                <AccountState account={account} />
              </div>
              <div className="gh-wrap">
                <Button
                  size="sm"
                  icon={<Settings2 size={14} />}
                  onClick={() => manage({ mode: 'detail', account })}
                >
                  {t('账号设置', 'Account')}
                </Button>
                <Button size="sm" icon={<ShieldCheck size={14} />} onClick={() => showPolicy(true)}>
                  {t('智能体策略', 'Agent policy')}
                </Button>
                <Button
                  size="sm"
                  icon={<Terminal size={14} />}
                  disabled={disabled || !scope.catalog.length}
                  onClick={() => open({ operation: '' })}
                >
                  {t('全部操作', 'All operations')}
                </Button>
              </div>
            </div>
            {view === 'history' ? (
              <HistoryPanel account={account} revision={revision} view={review} />
            ) : view === 'events' ? (
              <Events account={account} revision={revision} />
            ) : disabled ? (
              <ErrorBanner
                message={t(
                  '此账号已停用或过期。请检查账号设置。',
                  'This account is disabled or expired. Check account settings.',
                )}
              />
            ) : catalog.loading ? (
              <Skeleton rows={4} />
            ) : view === 'repos' ? (
              repo ? (
                <Repository scope={scope} repo={repo} back={() => select(undefined)} deploy={onDeploy} />
              ) : (
                <Repositories scope={scope} user={username} choose={select} org={org} setOrg={setOrg} />
              )
            ) : view === 'orgs' ? (
              account.auth_kind === 'github_app' ? (
                <div className="gh-box gh-row">
                  <strong>{account.github_login || account.label} · GitHub App</strong>
                  <div className="gh-wrap">
                    <Button size="sm" onClick={() => navigate('repos')}>
                      {t('安装范围内的仓库', 'Installed repositories')}
                    </Button>
                    {account.github_login && (
                      <Button
                        size="sm"
                        onClick={() => open({ operation: 'teams.list', owner: account.github_login })}
                      >
                        {t('团队', 'Teams')}
                      </Button>
                    )}
                  </div>
                </div>
              ) : (
                <Records
                  scope={scope}
                  operation="orgs.list"
                  selectOrg={(owner) => {
                    setOrg(owner);
                    navigate('repos');
                  }}
                />
              )
            ) : (
              view === 'packages' && (
                <>
                  <div className="gh-toolbar">
                    <Select
                      aria-label={t('软件包所有者', 'Package owner')}
                      value={packageOwner}
                      onChange={(e) => setPackageOwner(e.target.value)}
                    >
                      <option value="">{t('个人账号', 'Personal account')}</option>
                      {[
                        ...new Set([
                          ...(account.orgs || []),
                          ...(account.auth_kind === 'github_app' && account.github_login
                            ? [account.github_login]
                            : []),
                        ]),
                      ].map((o) => (
                        <option key={o}>{o}</option>
                      ))}
                    </Select>
                    <Select
                      aria-label={t('软件包类型', 'Package type')}
                      value={pkg}
                      onChange={(e) => setPkg(e.target.value)}
                    >
                      {['container', 'npm', 'maven', 'nuget', 'rubygems', 'docker'].map((k) => (
                        <option key={k}>{k}</option>
                      ))}
                    </Select>
                  </div>
                  <Records
                    key={pkg + ':' + packageOwner}
                    scope={scope}
                    operation="packages.list"
                    params={{ package_type: pkg }}
                    owner={packageOwner || undefined}
                    org={packageOwner}
                  />
                </>
              )
            )}
          </div>
        )}
        {dialog && data && (
          <AccountDialog
            key={dialog.mode}
            action={dialog}
            data={data}
            change={manage}
            close={() => manage(null)}
            appSaved={(appId, check) => {
              manage({ mode: 'app', appId, check });
              setShowCallback(false);
              refresh();
            }}
            saved={(result) => {
              manage(null);
              setShowCallback(false);
              change(result.id);
              navigate('accounts');
              if (result.affected_unattended_keys?.length)
                prompt({ id: result.id, names: result.affected_unattended_keys.map((k) => k.name) });
              refresh();
            }}
          />
        )}
        {policy && scope && <AgentPolicy scope={scope} close={() => showPolicy(false)} />}
        {query && scope && (
          <Operation
            scope={scope}
            preset={query}
            close={() => open(undefined)}
            review={(p) => {
              open(undefined);
              review(p);
            }}
          />
        )}
        {plan && scope && (
          <Review
            scope={scope}
            plan={plan}
            close={() => {
              review(undefined);
              bump((n) => n + 1);
            }}
            done={historyView}
          />
        )}
      </div>
    </main>
  );
}
