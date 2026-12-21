import { useState } from 'react';
import { Cloud, Plus } from 'lucide-react';
import {
  Form,
  Sheet,
  GroupSelect,
  Empty,
  Notice,
  Status,
  date,
  value,
  list,
  post,
  useText,
  useRead,
  useWorkspace,
} from './shared';
type Provider = {
  provider: string;
  label: string;
  fields: string[];
  capabilities: string[];
  optional: string[];
};
type Account = {
  service_id?: string;
  interval_secs: number;
  scheduled_at?: number;
  id: string;
  name: string;
  provider: string;
  region: string;
  account_id?: string;
  group_id: string;
  extra: string[];
  delegated: boolean;
  enabled: boolean;
  version: number;
  status: string;
  last_error?: string | null;
  last_sync: number | null;
  next_sync: number;
  expires: number | null;
  count: number;
};
type Catalog = { providers: Provider[]; accounts: Account[] };
type Inventory = {
  account: Account & {
    summary?: {
      counts?: Record<string, number>;
      allocated_disk_gib?: number;
      real_total_cost?: string;
      billing_month?: string;
      billing_ready?: boolean;
      security_groups_max?: number;
      real_balance_fen?: number;
    };
  };
  items: { id: string; name: string; kind: string; external_id: string; state: string; details: unknown }[];
  next_cursor?: string | null;
};
function Items({ account, close }: { account: Account; close: () => void }) {
  const t = useText();
  const [pages, jump] = useState<string[]>([]);
  const snapshot = useRead<Inventory>(
    '/cloud/' +
      encodeURIComponent(account.id) +
      (pages.length ? '?cursor=' + encodeURIComponent(pages[pages.length - 1]) : ''),
  );
  const next = snapshot?.data?.next_cursor;
  const summary = snapshot?.data?.account?.summary;
  return (
    <Sheet title={account.name} close={close}>
      <Notice snapshot={snapshot} />
      {summary && (
        <div className="ws-row">
          {Object.entries(summary.counts || {}).map(([key, n]) => (
            <code key={key}>
              {key} · {n}
            </code>
          ))}
          {summary.allocated_disk_gib != null && (
            <code>
              {t('已分配磁盘', 'Allocated disk')} · {summary.allocated_disk_gib} GiB
            </code>
          )}
          {summary.billing_month && (
            <code>
              {summary.billing_month} ·{' '}
              {summary.billing_ready ? summary.real_total_cost : t('账单未出', 'Pending')}
            </code>
          )}
          {summary.security_groups_max != null && (
            <code>
              {t('安全组上限', 'Security group limit')} · {summary.security_groups_max}
            </code>
          )}
          {summary.real_balance_fen != null && (
            <code>
              {t('余额', 'Balance')} · ¥{(summary.real_balance_fen / 100).toFixed(2)}
            </code>
          )}
        </div>
      )}
      {snapshot?.data?.items.map((item) => (
        <details key={item.id}>
          <summary>
            {item.kind} · {item.name}
          </summary>
          <p>
            {item.external_id} · {item.state}
          </p>
          <pre>{JSON.stringify(item.details, null, 2)}</pre>
        </details>
      ))}
      {snapshot?.data && !snapshot.data.items.length && (
        <Empty>{t('此页暂无云资源，请检查上次同步状态。', 'No items. Check the last sync status.')}</Empty>
      )}
      <div className="ws-actions">
        <button disabled={!pages.length} onClick={() => jump(pages.slice(0, -1))}>
          {t('上一页', 'Previous')}
        </button>
        <button disabled={!next} onClick={() => next && jump([...pages, next])}>
          {t('下一页', 'Next')}
        </button>
      </div>
    </Sheet>
  );
}
export function Clouds() {
  const { url, auth, can, space } = useWorkspace();
  const t = useText();
  const catalog = useRead<Catalog>('/cloud');
  const data = catalog?.data;
  const [dialog, show] = useState<{ account?: Account; action: string }>();
  const [service, delegate] = useState('');
  const [vendor, select] = useState('cloudflare');
  const [serverPanel, setServerPanel] = useState(false);
  const account = dialog?.account;
  const action = dialog?.action || '';
  const provider =
    data?.providers.find((p) => p.provider === (account?.provider ?? vendor)) || data?.providers[0];
  const scp = provider?.provider === 'netcup' && (account ? account.region === 'scp' : serverPanel);
  const manage = auth.role === 'admin' && !auth.workspace_only && can('cloud.manage');
  const labels: Record<string, string> = {
    create: t('添加云账户', 'Add account'),
    test: t('测试 Token', 'Test token'),
    sync: t('验证并同步', 'Verify & sync'),
    grant: t('授权无人值守', 'Allow unattended sync'),
    revoke: t('取消无人值守', 'Revoke unattended sync'),
    disable: t('停用', 'Disable'),
    enable: t('启用', 'Enable'),
    rotate: t('更新凭证', 'Rotate credentials'),
    rename: t('重命名', 'Rename'),
    remove: t('移除', 'Remove'),
  };
  const capabilities: Record<string, string> = {
    zones: t('区域', 'Zones'),
    dns: 'DNS',
    scp_instances: t('SCP 服务器', 'SCP servers'),
    instances: t('实例', 'Instances'),
    attached_networks: t('关联网络', 'Attached networks'),
    r2: 'R2',
    disks: t('云盘', 'Disks'),
    quota: t('配额', 'Quota'),
    balance: t('余额', 'Balance'),
    billing: t('本月账单', 'Monthly billing'),
    budgets: t('预算', 'Budgets'),
  };
  const messages: Record<string, string> = {
    test: t(
      '向云厂商验证当前 Token 有效性（Cloudflare 自动兼容用户级与账户级 Token），不会修改任何云资源。',
      'Verify the current token with the provider (Cloudflare auto-supports user and account tokens). Makes no changes.',
    ),
    sync: t(
      '使用此账户读取云端资源并更新本地清单。此操作会产生云 API 调用。',
      'Read provider resources and update local inventory. This makes real API calls.',
    ),
    grant: t(
      '允许具备 cloud.sync 权限的服务账户在凭据库锁定后调用此账户同步清单。',
      'Allow service identities with cloud.sync to sync after the vault locks.',
    ),
    revoke: t('取消此账户的服务授权，不影响手动同步。', 'Withdraw the service grant for this cloud account.'),
    remove: t(
      '将移除此账户及相关本地缓存。云端资源不会删除。',
      'Remove the account and its local cache. Cloud resources are unchanged.',
    ),
    disable: t('停用后此账户将无法同步。', 'Disabling this account prevents further sync.'),
    enable: t('允许此账户再次同步。', 'Allow sync for this account again.'),
    rotate: t('更新后原有服务授权需要重新确认。', 'Review unattended access again after rotation.'),
  };
  const region: Record<string, string> = {
    cloudflare: '32 位十六进制 Account ID',
    aliyun: 'cn-hangzhou',
    tencent: 'ap-guangzhou',
    netcup: 'example.org',
  };
  const fieldLabel = (p: string, raw: string) => {
    const key = raw.replace('?', '');
    if (raw.endsWith('?')) return t('STS Token（选填，需设到期时间）', 'STS token (optional, requires expiry)');
    if (p === 'cloudflare' && key === 'token')
      return t('API Token（支持用户级或账户级 cfat_ Token）', 'API Token (User or Account cfat_ token)');
    if (p === 'aliyun') return key === 'key' ? 'AccessKey ID' : 'AccessKey Secret';
    if (p === 'tencent') return key === 'key' ? 'SecretId' : 'SecretKey';
    if (p === 'netcup') {
      if (key === 'customer') return t('客户编号 (Customer Number)', 'Customer Number');
      if (key === 'key') return 'API Key';
      if (key === 'secret') return 'API Password';
      return 'SCP Bearer Token';
    }
    return key;
  };
  const close = () => {
    show(undefined);
    delegate('');
    setServerPanel(false);
  };
  function submit(f: FormData) {
    const name = value(f, 'name');
    const expires = value(f, 'expires');
    const path = url + '/cloud';
    const credential = Object.fromEntries(
      ['customer', 'key', 'secret', 'token']
        .filter((k) => f.has(k) && value(f, k))
        .map((k) => [k, value(f, k)]),
    );
    const secrets = { credential, expires: expires ? Math.floor(new Date(expires).getTime() / 1000) : null };
    const isCf = (account?.provider ?? provider?.provider) === 'cloudflare';
    const cfAccountId = value(f, 'account_id');
    return account
      ? post(path + '/' + encodeURIComponent(account.id), {
          action,
          version: account.version,
          ...(action === 'rename' ? { name } : {}),
          ...(action === 'grant' && service
            ? { service_id: service, interval_secs: Number(f.get('interval_secs')) }
            : {}),
          ...(action === 'rotate' ? { ...secrets, ...(isCf ? { account_id: cfAccountId } : {}) } : {}),
        })
      : post(path, {
          name,
          provider: provider?.provider,
          group_id: value(f, 'group_id'),
          ...(isCf ? { account_id: cfAccountId, region: '' } : { region: scp ? 'scp' : value(f, 'region') }),
          extra: list(f, 'extra'),
          ...secrets,
        });
  }
  return (
    <>
      <Notice snapshot={catalog} />
      {data && (
        <>
          <section className="ws-card">
            <div className="ws-head">
              <h2>
                <Cloud size={19} />
                {t('云服务与 API 网关', 'Cloud accounts & API gateway')}
              </h2>
              {manage && (
                <button
                  className="ws-primary"
                  disabled={!space.groups.length || !auth.vault_unlocked}
                  onClick={() => show({ action: 'create' })}
                >
                  <Plus size={15} />
                  {labels.create}
                </button>
              )}
            </div>
            <p>
              {manage && (!space.groups.length || !auth.vault_unlocked)
                ? t('请先创建资源组并解锁凭据库。', 'Create a group and unlock the vault first.')
                : t(
                    '所有上游云厂商（Cloudflare、阿里云、腾讯云、Netcup）统一在此配置；凭证仅写入加密库，供资源同步与 MCP cloud_api_call 统一调用。',
                    'Manage all cloud providers (Cloudflare, Aliyun, Tencent, Netcup) here. Credentials are vault-encrypted and shared by inventory sync and MCP cloud_api_call.',
                  )}
            </p>
            <div className="ws-tiles">
              {data.providers.map((p) => (
                <div key={p.provider}>
                  <h3>{p.label}</h3>
                  <small>{p.capabilities.map((x) => capabilities[x] || x).join(' · ')}</small>
                </div>
              ))}
            </div>
          </section>
          {!data.accounts.length && <Empty>{t('还没有接入云账户。', 'No cloud accounts connected.')}</Empty>}
          {data.accounts.map((a) => {
            const expired = a.expires && a.expires * 1000 <= Date.now();
            const actions = [
              ...(a.enabled && !expired && a.provider === 'cloudflare' && manage && auth.vault_unlocked
                ? ['test']
                : []),
              ...(a.enabled && !expired && can('cloud.sync') && manage && auth.vault_unlocked
                ? ['sync']
                : []),
              ...(manage
                ? [
                    'rename',
                    'rotate',
                    ...(a.enabled ? [a.delegated ? 'revoke' : 'grant'] : []),
                    a.enabled ? 'disable' : 'enable',
                    'remove',
                  ]
                : []),
            ];
            return (
              <section className="ws-card" key={a.id}>
                <div className="ws-head">
                  <div>
                    <h2>
                      {a.name}
                      <Status value={a.enabled ? (expired ? 'expired' : a.status) : 'disabled'} />
                    </h2>
                    <p>
                      {a.provider} · {space.groups.find((g) => g.id === a.group_id)?.name || a.group_id}
                      {a.provider === 'cloudflare' && a.account_id ? ` · Account ID: ${a.account_id}` : ''}
                      {a.provider !== 'cloudflare' && a.region ? ` · ${a.region}` : ''}
                      {a.extra?.length ? ` · ${a.extra.join(' · ')}` : ''}
                    </p>
                  </div>
                  <button onClick={() => show({ action: 'items', account: a })}>
                    {t('云资源', 'Resources')} · {a.count}
                  </button>
                </div>
                {a.last_error && (
                  <p role="alert" style={{ color: 'var(--danger, #e5534b)', margin: '0.35rem 0 0.5rem', fontSize: '0.88rem' }}>
                    {t('最近同步失败原因：', 'Last sync error: ')}
                    {a.last_error}
                  </p>
                )}
                <div className="ws-facts">
                  <div>
                    {t('上次同步', 'Last sync')}
                    <strong>{date(a.last_sync)}</strong>
                  </div>
                  <div>
                    {t('无人值守', 'Unattended')}
                    <strong>{a.delegated ? t('已授权', 'Granted') : t('未授权', 'Off')}</strong>
                  </div>
                  {a.interval_secs > 0 && (
                    <div>
                      {t('下次自动同步', 'Next scheduled sync')}
                      <strong>{date(a.scheduled_at)}</strong>
                    </div>
                  )}
                  <div>
                    {t('凭证到期', 'Expiry')}
                    <strong>{date(a.expires)}</strong>
                  </div>
                </div>
                <div className="ws-row">
                  {actions.map((x) => (
                    <button
                      key={x}
                      disabled={x === 'sync' && a.next_sync > Date.now() / 1000}
                      onClick={() => show({ action: x, account: a })}
                    >
                      {labels[x]}
                    </button>
                  ))}
                </div>
              </section>
            );
          })}
        </>
      )}
      {account && action === 'items' && <Items account={account} close={close} />}
      {dialog && action !== 'items' && provider && (
        <Form
          close={close}
          submit={submit}
          title={labels[action] + (account ? ' · ' + account.name : '')}
          danger={['remove', 'grant', 'disable'].includes(action)}
        >
          {messages[action] && <p>{messages[action]}</p>}
          {action === 'grant' && account && (
            <>
              <label>
                {t('自动同步', 'Scheduled sync')}
                <select name="service_id" value={service} onChange={(e) => delegate(e.target.value)}>
                  <option value="">{t('关闭定时同步，仅按需授权', 'Off · on demand only')}</option>
                  {space.services
                    .filter(
                      (s) =>
                        !s.disabled &&
                        s.permissions.includes('cloud.sync') &&
                        s.group_ids.includes(account.group_id),
                    )
                    .map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name}
                      </option>
                    ))}
                </select>
              </label>
              {service && (
                <label>
                  {t('同步周期（秒）', 'Interval, seconds')}
                  <input
                    type="number"
                    required
                    min={300}
                    max={86400}
                    name="interval_secs"
                    defaultValue={3600}
                  />
                </label>
              )}
            </>
          )}
          {(!account || action === 'rename') && (
            <label>
              {t('账户名称', 'Account name')}
              <input required name="name" maxLength={48} defaultValue={account?.name} />
            </label>
          )}
          {!account && (
            <>
              <GroupSelect />
              <label>
                {t('云平台', 'Provider')}
                <select value={provider.provider} onChange={(e) => select(e.target.value)}>
                  {data?.providers.map((p) => (
                    <option key={p.provider} value={p.provider}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </label>
            </>
          )}
          {(!account || action === 'rotate') && (
            <div key={provider.provider} className="ws-stack">
              {provider.provider === 'cloudflare' && (
                <label>
                  {t(
                    'Cloudflare Account ID（选填；账户级 cfat_ Token 与 R2 必填，也可用于限定域名范围）',
                    'Cloudflare Account ID (optional; required for account-owned cfat_ tokens and R2)',
                  )}
                  <input
                    name="account_id"
                    defaultValue={account?.account_id || ''}
                    placeholder={region.cloudflare}
                    pattern="^$|^[0-9a-fA-F]{32}$"
                    autoComplete="off"
                  />
                </label>
              )}
              {!account && (
                <>
                  {provider.provider === 'netcup' && (
                    <label>
                      {t('接入类型', 'Connection type')}
                      <select value={scp ? 'scp' : 'ccp'} onChange={(e) => setServerPanel(e.target.value === 'scp')}>
                        <option value="ccp">CCP · DNS</option>
                        <option value="scp">{t('SCP · 服务器', 'SCP · Servers')}</option>
                      </select>
                    </label>
                  )}
                  {!scp && provider.provider !== 'cloudflare' && (
                    <label>
                      {provider.provider === 'netcup' ? t('域名', 'Domain') : t('区域', 'Region')}
                      <input name="region" placeholder={region[provider.provider]} required />
                    </label>
                  )}
                  {!!provider.optional?.length && (
                    <fieldset>
                      <legend>{t('额外读取权限', 'Optional inventory')}</legend>
                      <div className="ws-checks">
                        {provider.optional.map((x) => (
                          <label key={x}>
                            <input type="checkbox" name="extra" value={x} />
                            {capabilities[x] || x}
                          </label>
                        ))}
                      </div>
                    </fieldset>
                  )}
                </>
              )}
              {scp && <p>{t('使用 SCP 的短期 Bearer Access Token，并填写实际到期时间。','Use a short-lived SCP bearer access token with its actual expiry.')}</p>}
              {(scp ? ['token'] : provider.fields).map((raw) => {
                const key = raw.replace('?', '');
                return (
                  <label key={raw}>
                    {fieldLabel(provider.provider, raw)}
                    <input
                      type="password"
                      autoComplete="new-password"
                      name={key}
                      required={!raw.endsWith('?')}
                      maxLength={4096}
                    />
                  </label>
                );
              })}
              <label>
                {t('凭证到期时间（本地时间）', 'Expiry (local time)')}
                <input type="datetime-local" name="expires" required={scp && !account} />
              </label>
            </div>
          )}
        </Form>
      )}
    </>
  );
}
