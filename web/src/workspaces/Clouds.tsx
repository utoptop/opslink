import { useEffect, useState } from 'react';
import { ArrowUpRight, Cloud, Plus, RefreshCw, Share2 } from 'lucide-react';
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
  type Detail,
  type Space,
} from './shared';
import { request } from '../lib/api';
import { Button, EmptyState, ErrorBanner, Pagination, SearchInput, Select, useToast } from '../ui';

type Provider = {
  provider: string;
  label: string;
  fields: string[];
  capabilities: string[];
  optional: string[];
  modes?: {
    id: string;
    fields: string[];
    capabilities: string[];
    optional: string[];
    workspace_writes: string[];
    expiry: 'required' | 'optional' | 'with_token';
  }[];
};
type CloudShare = {
  target_ws: string;
  target_group_id: string;
  allow_write: boolean;
  granted_by: string;
  created_at: number;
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
  shared?: boolean;
  source_ws?: string | null;
  shared_allow_write?: boolean | null;
  shares?: CloudShare[];
};
type CfPermProbe = { readable: boolean; detail: string };
type CfVerifyResult = {
  ok: boolean;
  sync_ready?: boolean;
  provider?: string;
  token?: {
    valid: boolean;
    token_type: string;
    token_id?: string | null;
    status: string;
    endpoint: string;
    detail?: string | null;
  };
  permissions?: {
    zones: CfPermProbe;
    dns: CfPermProbe;
    r2?: CfPermProbe | null;
  };
  summary?: string;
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

function CfVerifyPanel({ result }: { result: CfVerifyResult }) {
  const t = useText();
  const tok = result.token;
  const perms = result.permissions;
  const badgeStyle = (ok: boolean) => ({
    display: 'inline-block',
    padding: '0.1rem 0.45rem',
    borderRadius: '4px',
    fontSize: '0.78rem',
    fontWeight: 600,
    background: ok ? 'rgba(46,160,67,0.16)' : 'rgba(229,83,75,0.16)',
    color: ok ? 'var(--ok, #2ea043)' : 'var(--danger, #e5534b)',
  });
  return (
    <div
      role="status"
      style={{
        border: '1px solid var(--border, rgba(128,128,128,0.3))',
        borderRadius: '8px',
        padding: '0.75rem',
        display: 'grid',
        gap: '0.5rem',
        fontSize: '0.86rem',
      }}
    >
      {tok && (
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
            <strong>{t('① Token 本身状态', '1. Token validity')}</strong>
            <span style={badgeStyle(tok.valid)}>
              {tok.valid ? t('有效', 'Valid') : t('无效', 'Invalid')}
            </span>
            <code>{tok.token_type === 'account' ? 'Account Token (cfat_)' : 'User Token'}</code>
            <code>{tok.endpoint}</code>
          </div>
          {tok.token_id && (
            <p style={{ margin: '0.25rem 0 0', opacity: 0.85 }}>
              {t('验证返回的 Token ID（仅标识令牌，切勿当作 Cloudflare Account ID 保存）：', 'Returned Token ID (identifies the token only, NOT your Cloudflare Account ID): ')}{' '}
              <code>{tok.token_id}</code>
            </p>
          )}
          {tok.detail && (
            <p className="ws-error-text">{tok.detail}</p>
          )}
        </div>
      )}
      {perms && (
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', marginBottom: '0.25rem' }}>
            <strong>{t('② 实际资源访问权限', '2. Resource permissions')}</strong>
            <span style={badgeStyle(Boolean(result.sync_ready))}>
              {result.sync_ready ? t('同步就绪', 'Sync ready') : t('权限受限', 'Restricted')}
            </span>
          </div>
          <ul style={{ margin: 0, paddingLeft: '1.15rem', display: 'grid', gap: '0.2rem' }}>
            <li>
              <strong>Zones</strong>:{' '}
              <span style={badgeStyle(perms.zones.readable)}>
                {perms.zones.readable ? t('可读', 'OK') : t('受限', 'Denied')}
              </span>{' '}
              {perms.zones.detail}
            </li>
            <li>
              <strong>DNS</strong>:{' '}
              <span style={badgeStyle(perms.dns.readable)}>
                {perms.dns.readable ? t('可读', 'OK') : t('受限', 'Denied')}
              </span>{' '}
              {perms.dns.detail}
            </li>
            {perms.r2 && (
              <li>
                <strong>R2</strong>:{' '}
                <span style={badgeStyle(perms.r2.readable)}>
                  {perms.r2.readable ? t('可读', 'OK') : t('受限', 'Denied')}
                </span>{' '}
                {perms.r2.detail}
              </li>
            )}
          </ul>
        </div>
      )}
      {result.summary && <small style={{ opacity: 0.85 }}>{result.summary}</small>}
    </div>
  );
}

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
  const { url, auth, can, space, reload, onOpenAccessCenter } = useWorkspace();
  const t = useText();
  const toast = useToast();
  const catalog = useRead<Catalog>('/cloud');
  const data = catalog?.data;
  const [dialog, show] = useState<{ account?: Account; action: string; targetWs?: string }>();
  const [rotateReseal, setRotateReseal] = useState<{
    accountId: string;
    accountName: string;
    ownerWs: string;
    affectedKeys: Array<{ key_kind: string; key_id: string; workspace_id: string; name: string; hint: string }>;
  } | null>(null);
  const [resealBusy, setResealBusy] = useState(false);
  const [vendor, select] = useState('cloudflare');
  const [cfTokenType, setCfTokenType] = useState<'user' | 'account'>('user');
  const [cfTestBusy, setCfTestBusy] = useState(false);
  const [cfTestResult, setCfTestResult] = useState<CfVerifyResult | null>(null);
  const [cfTestError, setCfTestError] = useState('');
  const [verifySheet, setVerifySheet] = useState<{ account: Account; result: CfVerifyResult } | null>(null);
  const [serverPanel, setServerPanel] = useState(false);
  const [otherSpaces, setOtherSpaces] = useState<Space[]>([]);
  const [shareWs, setShareWs] = useState('');
  const [shareGroups, setShareGroups] = useState<{ id: string; name: string }[]>([]);
  const [query, setQuery] = useState('');
  const [providerFilter, setProviderFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [sortBy, setSortBy] = useState<'name' | 'provider' | 'resources'>('name');
  const [page, setPage] = useState(1);
  const pageSize = 8;
  const account = dialog?.account;
  const action = dialog?.action || '';
  const provider =
    data?.providers.find((p) => p.provider === (account?.provider ?? vendor)) || data?.providers[0];
  const scp = provider?.provider === 'netcup' && (account ? account.region === 'scp' : serverPanel);
  const modeId = provider?.provider === 'netcup' ? (scp ? 'netcup_scp' : 'netcup_ccp') : provider?.provider;
  const connector = provider?.modes?.find((m) => m.id === modeId);
  const optional = connector?.optional ?? provider?.optional ?? [];
  const manage = auth.role === 'admin' && !auth.workspace_only && can('cloud.manage');

  useEffect(() => {
    if (action !== 'share') return;
    let alive = true;
    request<{ spaces: Space[] }>('/workspaces')
      .then((res) => {
        if (!alive) return;
        const list = res.spaces.filter((s) => s.id !== space.id && s.permissions.includes('cloud.manage'));
        setOtherSpaces(list);
        if (list.length && !shareWs) setShareWs(list[0].id);
      })
      .catch(() => {
        if (alive) setOtherSpaces([]);
      });
    return () => {
      alive = false;
    };
  }, [action, space.id, shareWs]);

  useEffect(() => {
    if (action !== 'share' || !shareWs) return;
    let alive = true;
    request<Detail>('/workspaces/' + encodeURIComponent(shareWs))
      .then((res) => {
        if (alive) setShareGroups(res.groups || []);
      })
      .catch(() => {
        if (alive) setShareGroups([]);
      });
    return () => {
      alive = false;
    };
  }, [action, shareWs]);

  const labels: Record<string, string> = {
    create: t('添加云账户', 'Add account'),
    test: t('测试 Token 与权限', 'Test token & permissions'),
    sync: t('验证并同步', 'Verify & sync'),
    share: t('跨空间共享', 'Share to workspace'),
    unshare: t('取消共享', 'Unshare'),
    disable: t('停用', 'Disable'),
    enable: t('启用', 'Enable'),
    rotate: t('更新凭据', 'Rotate credentials'),
    rename: t('重命名', 'Rename'),
    remove: t('移除', 'Remove'),
  };
  const capabilities: Record<string, string> = {
    zones: t('区域', 'Zones'),
    dns: 'DNS',
    scp_instances: t('SCP 主机', 'SCP servers'),
    instances: t('实例', 'Instances'),
    attached_networks: t('关联网络', 'Attached networks'),
    r2: 'R2',
    disks: t('云盘', 'Disks'),
    quota: t('配额', 'Quota'),
    balance: t('余额', 'Balance'),
    billing: t('本月账单', 'Monthly billing'),
    budgets: t('预算', 'Budgets'),
    dns_create: t('新增 DNS 记录', 'Create DNS record'),
    dns_update: t('修改 DNS 记录', 'Edit DNS record'),
    dns_delete: t('删除 DNS 记录', 'Delete DNS record'),
    instance_start: t('开机', 'Start'),
    instance_stop: t('关机', 'Stop'),
    instance_reboot: t('重启', 'Reboot'),
  };
  const messages: Record<string, string> = {
    test: t(
      '拆分验证 ① Token 有效性（自动按类型请求 /user/tokens/verify 或 /accounts/{account_id}/tokens/verify）与 ② Zones/DNS/R2 实际只读权限，不修改任何云资源。',
      'Verifies (1) token validity via the matching endpoint and (2) actual Zones/DNS/R2 read permissions without changing resources.',
    ),
    sync: t(
      '使用此云账户读取云端资源并更新本地清单。此操作会产生云 API 调用。',
      'Read provider resources and update local inventory. This makes real API calls.',
    ),
    share: t(
      '仅以引用方式授权目标工作空间访问此云账户，不复制存储密钥。目标工作空间必须同时具备 cloud.manage 权限。',
      'Share this cloud account by reference with zero credential duplication. Requires cloud.manage in both workspaces.',
    ),
    unshare: t(
      '取消共享后，目标工作空间将立即失去对此云账户的访问权限。',
      'The target workspace will immediately lose access to this shared cloud account.',
    ),
    remove: t(
      '将移除此云账户、所有跨空间引用及相关本地缓存。云端资源不会删除。',
      'Remove this account, its cross-workspace references, and local cache. Cloud resources are unchanged.',
    ),
    disable: t('停用后此云账户将无法同步或被 API 调用。', 'Disabling this account blocks sync and API calls.'),
    enable: t('允许此云账户再次被同步与调用。', 'Allow sync and API calls for this account again.'),
    rotate: t(
      '更新凭据后，授权中心中关联的后台独立运行密钥将提示一键重新签发托付副本。',
      'After rotating credentials, you can re-seal affected unattended keys in one click or review them in Access Center.',
    ),
  };
  const region: Record<string, string> = {
    cloudflare: '32 位十六进制 Account ID（非 Token ID）',
    aliyun: 'cn-hangzhou',
    tencent: 'ap-guangzhou',
    netcup: 'example.org',
  };
  const fieldLabel = (p: string, raw: string) => {
    const key = raw.replace('?', '');
    if (raw.endsWith('?')) return t('STS Token（选填，需设到期时间）', 'STS token (optional, requires expiry)');
    if (p === 'cloudflare' && key === 'token')
      return t('API Token（用户级或账户级 cfat_ Token）', 'API Token (User or Account cfat_ token)');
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
    setServerPanel(false);
    setCfTokenType('user');
    setCfTestResult(null);
    setCfTestError('');
    setShareWs('');
  };
  async function runPreSaveCfTest(formEl: HTMLFormElement | null) {
    if (!formEl || cfTestBusy) return;
    const f = new FormData(formEl);
    const token = value(f, 'token');
    const accountId = value(f, 'account_id');
    if (!token) {
      setCfTestError(t('请先填写 Cloudflare API Token', 'Enter a Cloudflare API Token first'));
      return;
    }
    if (cfTokenType === 'account' && !/^[0-9a-fA-F]{32}$/.test(accountId)) {
      setCfTestError(
        t(
          '账户级 Token (cfat_) 必须填写 32 位十六进制 Cloudflare Account ID',
          'Account tokens (cfat_) require a 32-hex Cloudflare Account ID',
        ),
      );
      return;
    }
    setCfTestBusy(true);
    setCfTestError('');
    setCfTestResult(null);
    try {
      const res = await request<CfVerifyResult>(url + '/cloud/test', {
        method: 'POST',
        body: JSON.stringify({
          provider: 'cloudflare',
          token_type: cfTokenType,
          account_id: accountId,
          extra: list(f, 'extra'),
          credential: { token },
        }),
        signal: AbortSignal.timeout(30000),
      });
      setCfTestResult(res);
    } catch (e) {
      setCfTestError(String(e));
    } finally {
      setCfTestBusy(false);
    }
  }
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
          ...(action === 'rotate' ? { ...secrets, ...(isCf ? { account_id: cfAccountId } : {}) } : {}),
          ...(action === 'share'
            ? {
                target_ws: value(f, 'target_ws'),
                target_group_id: value(f, 'target_group_id'),
                allow_write: f.get('allow_write') === 'on',
              }
            : {}),
          ...(action === 'unshare' ? { target_ws: dialog?.targetWs || value(f, 'target_ws') } : {}),
        })
      : post(path, {
          name,
          provider: provider?.provider,
          group_id: value(f, 'group_id'),
          ...(isCf
            ? { account_id: cfAccountId, token_type: cfTokenType, region: '' }
            : { region: scp ? 'scp' : value(f, 'region') }),
          extra: list(f, 'extra'),
          ...secrets,
        });
  }
  async function runOneClickReseal() {
    if (!rotateReseal || resealBusy) return;
    setResealBusy(true);
    try {
      const res = await request<{ ok: boolean; resealed: number }>('/access-center/cloud-reseal', {
        method: 'POST',
        body: JSON.stringify({
          owner_ws: rotateReseal.ownerWs,
          account_id: rotateReseal.accountId,
        }),
      });
      toast.push(
        t(
          `已为 ${res.resealed} 个后台独立运行密钥重新签发云托付`,
          `Re-sealed unattended delegation for ${res.resealed} key(s)`,
        ),
        'success',
      );
      setRotateReseal(null);
      reload();
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), 'danger');
    } finally {
      setResealBusy(false);
    }
  }
  return (
    <>
      <Notice snapshot={catalog} />
      {rotateReseal && (
        <section className="ws-card ws-reseal-banner" role="status">
          <ErrorBanner
            tone="warning"
            title={t(
              `云账户「${rotateReseal.accountName}」凭据已更新 · ${rotateReseal.affectedKeys.length} 个后台独立运行密钥待重签托付`,
              `Rotated "${rotateReseal.accountName}" · ${rotateReseal.affectedKeys.length} unattended key(s) need re-sealing`,
            )}
            message={
              t('受影响密钥：', 'Affected keys: ') +
              rotateReseal.affectedKeys.map((k) => `${k.name}${k.hint ? ` (${k.hint}…)` : ''}`).join(' · ')
            }
            onDismiss={() => setRotateReseal(null)}
          />
          <div className="ws-row" style={{ marginTop: 10 }}>
            <Button
              variant="primary"
              size="sm"
              icon={<RefreshCw size={14} />}
              loading={resealBusy}
              disabled={!auth.vault_unlocked}
              onClick={() => void runOneClickReseal()}
            >
              {t('一键重新签发后台托付', 'Re-seal unattended delegation')}
            </Button>
            {onOpenAccessCenter && (
              <Button
                variant="secondary"
                size="sm"
                icon={<ArrowUpRight size={14} />}
                onClick={() => onOpenAccessCenter(rotateReseal.affectedKeys[0]?.workspace_id || space.id)}
              >
                {t('前往授权中心复核', 'Review in Access Center')}
              </Button>
            )}
          </div>
        </section>
      )}
      {data && (
        <>
          <section className="ws-card">
            <div className="ws-head">
              <h2>
                <Cloud size={19} />
                {t('云服务中心与 API 网关', 'Cloud service center & API gateway')}
              </h2>
              <div className="ws-row">
                {onOpenAccessCenter && (
                  <button type="button" onClick={() => onOpenAccessCenter(space.id)}>
                    <ArrowUpRight size={15} />
                    {t('去授权中心分配调用权限', 'Manage key access')}
                  </button>
                )}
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
            </div>
            <p>
              {manage && (!space.groups.length || !auth.vault_unlocked)
                ? t('请先创建资源组并解锁凭据库。', 'Create a group and unlock the vault first.')
                : t(
                    '此页面仅负责云凭据本身（添加、验活、同步、跨空间引用共享、轮换、停用与删除）。客户端 API Key 对云账户的读写/删除权限与后台独立运行托付，请在「授权中心」按密钥统一配置。',
                    'Manage cloud credentials here (add, verify, sync, cross-workspace share, rotate, disable/remove). Configure per-key permissions and unattended delegation in the Access Center.',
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
          {!data.accounts.length && (
            <EmptyState
              icon={<Cloud size={22} />}
              title={t('还没有接入云账户', 'No cloud accounts connected')}
              description={t(
                '添加 Cloudflare、阿里云、腾讯云或 Netcup 云账户，即可同步云资源并通过 MCP cloud_api_call 统一调用。',
                'Connect Cloudflare, Aliyun, Tencent, or Netcup accounts to sync inventory and call cloud APIs via MCP.',
              )}
              actions={
                manage ? (
                  <Button
                    variant="primary"
                    icon={<Plus size={15} />}
                    disabled={!space.groups.length || !auth.vault_unlocked}
                    onClick={() => show({ action: 'create' })}
                  >
                    {labels.create}
                  </Button>
                ) : undefined
              }
            />
          )}
          {data.accounts.length > 0 && (() => {
            const filteredAccounts = data.accounts
              .filter((a) => {
                const q = query.trim().toLowerCase();
                if (q && ![a.name, a.provider, a.account_id, a.region, a.id].join(' ').toLowerCase().includes(q)) {
                  return false;
                }
                if (providerFilter && a.provider !== providerFilter) return false;
                if (statusFilter === 'enabled' && !a.enabled) return false;
                if (statusFilter === 'disabled' && a.enabled) return false;
                if (statusFilter === 'shared' && !a.shared) return false;
                return true;
              })
              .sort((a, b) => {
                if (sortBy === 'provider') return a.provider.localeCompare(b.provider) || a.name.localeCompare(b.name);
                if (sortBy === 'resources') return b.count - a.count || a.name.localeCompare(b.name);
                return a.name.localeCompare(b.name);
              });
            const safePage = Math.min(page, Math.max(1, Math.ceil(filteredAccounts.length / pageSize)));
            const visibleAccounts = filteredAccounts.slice((safePage - 1) * pageSize, safePage * pageSize);
            return (
              <>
                <div className="ui-toolbar">
                  <SearchInput
                    value={query}
                    onChange={(v) => {
                      setQuery(v);
                      setPage(1);
                    }}
                    placeholder={t('搜索账户名、云厂商、Account ID 或区域', 'Search account name, provider, ID, or region')}
                  />
                  <Select
                    aria-label={t('按云厂商筛选', 'Filter by provider')}
                    value={providerFilter}
                    onChange={(e) => {
                      setProviderFilter(e.target.value);
                      setPage(1);
                    }}
                    className="ui-w-auto"
                  >
                    <option value="">{t('全部厂商', 'All providers')}</option>
                    {data.providers.map((p) => (
                      <option key={p.provider} value={p.provider}>
                        {p.label}
                      </option>
                    ))}
                  </Select>
                  <Select
                    aria-label={t('按状态筛选', 'Filter by status')}
                    value={statusFilter}
                    onChange={(e) => {
                      setStatusFilter(e.target.value);
                      setPage(1);
                    }}
                    className="ui-w-auto"
                  >
                    <option value="">{t('全部状态', 'All states')}</option>
                    <option value="enabled">{t('已启用', 'Enabled')}</option>
                    <option value="disabled">{t('已停用', 'Disabled')}</option>
                    <option value="shared">{t('跨空间共享', 'Shared references')}</option>
                  </Select>
                  <Select
                    aria-label={t('排序方式', 'Sort accounts')}
                    value={sortBy}
                    onChange={(e) => setSortBy(e.target.value as 'name' | 'provider' | 'resources')}
                    className="ui-w-auto"
                  >
                    <option value="name">{t('按名称排序', 'Sort by name')}</option>
                    <option value="provider">{t('按厂商排序', 'Sort by provider')}</option>
                    <option value="resources">{t('按资源数排序', 'Sort by resources')}</option>
                  </Select>
                </div>
                {!filteredAccounts.length && (
                  <EmptyState
                    title={t('无匹配的云账户', 'No matching cloud accounts')}
                    description={t('请调整搜索关键字或筛选条件。', 'Try adjusting your search or filters.')}
                    actions={
                      <Button
                        onClick={() => {
                          setQuery('');
                          setProviderFilter('');
                          setStatusFilter('');
                          setPage(1);
                        }}
                      >
                        {t('重置筛选', 'Reset filters')}
                      </Button>
                    }
                  />
                )}
                {visibleAccounts.map((a) => {
            const expired = a.expires && a.expires * 1000 <= Date.now();
            const isShared = Boolean(a.shared);
            const actions = isShared
              ? []
              : [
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
                        ...(a.enabled ? ['share'] : []),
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
                      {isShared && (
                        <code style={{ marginLeft: '0.4rem', fontSize: '0.78rem' }}>
                          {t('共享引用 · 来自', 'Shared from')} {a.source_ws} (
                          {a.shared_allow_write ? t('读写', 'R/W') : t('只读', 'Read-only')})
                        </code>
                      )}
                    </h2>
                    <p>
                      {a.provider} · {space.groups.find((g) => g.id === a.group_id)?.name || a.group_id}
                      {' · '}
                      {t('内部 UUID', 'Internal UUID')}: <code>{a.id.slice(0, 8)}…</code>
                      {a.provider === 'cloudflare' && a.account_id ? (
                        <>
                          {' · '}CF Account ID: <code>{a.account_id}</code>
                        </>
                      ) : null}
                      {a.provider !== 'cloudflare' && a.region ? ` · ${a.region}` : ''}
                      {a.extra?.length ? ` · ${a.extra.join(' · ')}` : ''}
                    </p>
                  </div>
                  {!isShared && (
                    <button onClick={() => show({ action: 'items', account: a })}>
                      {t('云资源', 'Resources')} · {a.count}
                    </button>
                  )}
                </div>
                {a.last_error && (
                  <p role="alert" className="ws-error-text">
                    {t('最近同步失败原因：', 'Last sync error: ')}
                    {a.last_error}
                  </p>
                )}
                {!isShared && !!a.shares?.length && (
                  <div className="ws-row" style={{ margin: '0.35rem 0', alignItems: 'center' }}>
                    <small>
                      <Share2 size={13} style={{ verticalAlign: 'middle', marginRight: '0.25rem' }} />
                      {t('已引用共享至：', 'Shared with:')}
                    </small>
                    {a.shares.map((s) => (
                      <span
                        key={s.target_ws}
                        style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', fontSize: '0.82rem' }}
                      >
                        <code>
                          {s.target_ws} ({s.allow_write ? t('读写', 'R/W') : t('只读', 'RO')})
                        </code>
                        {manage && (
                          <button
                            type="button"
                            onClick={() => show({ action: 'unshare', account: a, targetWs: s.target_ws })}
                          >
                            {labels.unshare}
                          </button>
                        )}
                      </span>
                    ))}
                  </div>
                )}
                <div className="ws-facts">
                  <div>
                    {t('上次同步', 'Last sync')}
                    <strong>{date(a.last_sync)}</strong>
                  </div>
                  {a.interval_secs > 0 && (
                    <div>
                      {t('下次自动同步', 'Next scheduled sync')}
                      <strong>{date(a.scheduled_at)}</strong>
                    </div>
                  )}
                  <div>
                    {t('凭据到期', 'Expiry')}
                    <strong>{date(a.expires)}</strong>
                  </div>
                </div>
                {actions.length > 0 && (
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
                )}
              </section>
            );
          })}
                <Pagination
                  page={safePage}
                  pageSize={pageSize}
                  total={filteredAccounts.length}
                  onPageChange={setPage}
                />
              </>
            );
          })()}
        </>
      )}
      {account && action === 'items' && <Items account={account} close={close} />}
      {verifySheet && (
        <Sheet
          title={`${t('Cloudflare 校验结果', 'Cloudflare verification')} · ${verifySheet.account.name}`}
          close={() => setVerifySheet(null)}
        >
          <CfVerifyPanel result={verifySheet.result} />
        </Sheet>
      )}
      {dialog && action !== 'items' && provider && (
        <Form
          close={close}
          submit={submit}
          done={(res) => {
            if (action === 'test' && account && res) {
              setVerifySheet({ account, result: res as unknown as CfVerifyResult });
            }
            if (action === 'rotate' && account && res) {
              const affected = (
                res as unknown as {
                  affected_unattended_keys?: Array<{
                    key_kind: string;
                    key_id: string;
                    workspace_id: string;
                    name: string;
                    hint: string;
                  }>;
                }
              ).affected_unattended_keys;
              if (affected && affected.length > 0) {
                setRotateReseal({
                  accountId: account.id,
                  accountName: account.name,
                  ownerWs: space.id,
                  affectedKeys: affected,
                });
              }
            }
            reload();
          }}
          title={labels[action] + (account ? ' · ' + account.name : '')}
          danger={['remove', 'disable', 'unshare'].includes(action)}
          impacts={
            action === 'remove' && account
              ? [
                  t(`移除云账户：${account.name} (${account.provider})`, `Remove cloud account: ${account.name} (${account.provider})`),
                  t(`清除关联的 ${account.count} 条本地资源缓存与 ${account.shares?.length ?? 0} 条跨空间引用`, `Delete ${account.count} cached resources and ${account.shares?.length ?? 0} workspace shares`),
                  t('不会删除云端真实资源，但所有依赖该云账户的 API 调用将失效', 'Remote cloud resources remain intact, but API calls using this account will fail'),
                ]
              : action === 'disable' && account
                ? [
                    t(`立即停用 ${account.name}，阻止同步与 MCP / REST API 调用`, `Disable ${account.name}, blocking sync and MCP / REST calls`),
                    t('将自动回收所有已签发给客户端密钥的独立托付副本', 'Automatically revokes sealed unattended copies across all keys'),
                  ]
                : action === 'unshare' && dialog.targetWs
                  ? [
                      t(`工作空间 ${dialog.targetWs} 将立即失去对此云账户的访问权`, `Workspace ${dialog.targetWs} immediately loses access`),
                    ]
                  : undefined
          }
        >
          {messages[action] && <p>{messages[action]}</p>}
          {action === 'share' && account && (
            <>
              <label>
                {t('目标工作空间', 'Target workspace')}
                <select
                  name="target_ws"
                  required
                  value={shareWs}
                  onChange={(e) => setShareWs(e.target.value)}
                >
                  {!otherSpaces.length && (
                    <option value="">{t('暂无可共享的其他工作空间', 'No eligible target workspace')}</option>
                  )}
                  {otherSpaces.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.id})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                {t('目标资源组', 'Target group')}
                <select name="target_group_id" required>
                  {shareGroups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <input type="checkbox" name="allow_write" />
                {t('允许目标工作空间执行写操作（默认只读）', 'Allow write operations in target workspace (default read-only)')}
              </label>
            </>
          )}
          {action === 'unshare' && dialog.targetWs && (
            <p>
              {t('即将取消对工作空间的引用共享：', 'Revoking shared reference for workspace:')}{' '}
              <code>{dialog.targetWs}</code>
            </p>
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
                <select
                  value={provider.provider}
                  onChange={(e) => {
                    select(e.target.value);
                    setCfTestResult(null);
                    setCfTestError('');
                  }}
                >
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
                <>
                  {!account && (
                    <label>
                      {t('Cloudflare Token 类型', 'Cloudflare Token type')}
                      <select
                        value={cfTokenType}
                        onChange={(e) => setCfTokenType(e.target.value as 'user' | 'account')}
                      >
                        <option value="user">
                          {t('用户级 User Token（校验 /user/tokens/verify）', 'User Token (/user/tokens/verify)')}
                        </option>
                        <option value="account">
                          {t(
                            '账户级 Account Token (cfat_，校验 /accounts/{account_id}/tokens/verify)',
                            'Account Token (cfat_, /accounts/{account_id}/tokens/verify)',
                          )}
                        </option>
                      </select>
                    </label>
                  )}
                  <label>
                    {cfTokenType === 'account'
                      ? t(
                          'Cloudflare 32 位十六进制 Account ID（必填，切勿填入验证返回的 Token ID）',
                          'Cloudflare 32-hex Account ID (required; do NOT enter the verify Token ID)',
                        )
                      : t(
                          'Cloudflare 32 位十六进制 Account ID（选填；启用 R2 或限定账号范围时填写，切勿填入 Token ID）',
                          'Cloudflare 32-hex Account ID (optional; required for R2; do NOT enter Token ID)',
                        )}
                    <input
                      name="account_id"
                      defaultValue={account?.account_id || ''}
                      placeholder={region.cloudflare}
                      required={cfTokenType === 'account'}
                      pattern={cfTokenType === 'account' ? '^[0-9a-fA-F]{32}$' : '^$|^[0-9a-fA-F]{32}$'}
                      autoComplete="off"
                    />
                  </label>
                </>
              )}
              {!account && (
                <>
                  {provider.provider === 'netcup' && (
                    <label>
                      {t('接入类型', 'Connection type')}
                      <select value={scp ? 'scp' : 'ccp'} onChange={(e) => setServerPanel(e.target.value === 'scp')}>
                        <option value="ccp">CCP · DNS</option>
                        <option value="scp">{t('SCP · 主机', 'SCP · Servers')}</option>
                      </select>
                    </label>
                  )}
                  {!scp && provider.provider !== 'cloudflare' && (
                    <label>
                      {provider.provider === 'netcup' ? t('域名', 'Domain') : t('区域', 'Region')}
                      <input name="region" placeholder={region[provider.provider]} required />
                    </label>
                  )}
                  {!!optional.length && (
                    <fieldset>
                      <legend>{t('额外读取权限', 'Optional inventory')}</legend>
                      <div className="ws-checks">
                        {optional.map((x) => (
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
              {scp && (
                <p>
                  {t(
                    '使用 SCP 的短期 Bearer Access Token，并填写实际到期时间。',
                    'Use a short-lived SCP bearer access token with its actual expiry.',
                  )}
                </p>
              )}
              {connector && (
                <div role="status" className="ws-stack">
                  <small>{t('支持同步', 'Available inventory')} · {connector.capabilities.map((x) => capabilities[x] || x).join(' / ')}</small>
                  <small>
                    {t('工作空间可申请的变更', 'Available workspace changes')} · {' '}
                    {connector.workspace_writes.map((x) => capabilities[x] || x).join(' / ') || t('无', 'None')}
                  </small>
                  <small>{t('实际操作还需工作空间授权和云账号权限。', 'Operations require workspace and provider permissions.')}</small>
                </div>
              )}
              {(connector?.fields ?? (scp ? ['token'] : provider.fields)).map((raw) => {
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
                      onChange={(e) => {
                        if (provider.provider === 'cloudflare' && key === 'token' && e.target.value.startsWith('cfat_')) {
                          setCfTokenType('account');
                        }
                      }}
                    />
                  </label>
                );
              })}
              {provider.provider === 'cloudflare' && !account && (
                <div>
                  <button
                    type="button"
                    disabled={cfTestBusy}
                    onClick={(e) => void runPreSaveCfTest(e.currentTarget.form)}
                  >
                    {cfTestBusy
                      ? t('正在校验 Token 与权限…', 'Verifying token & permissions…')
                      : t('保存前测试 Token 与权限', 'Test token & permissions before saving')}
                  </button>
                  {cfTestError && (
                    <p role="alert" className="ws-error-text">
                      {cfTestError}
                    </p>
                  )}
                  {cfTestResult && (
                    <div style={{ marginTop: '0.5rem' }}>
                      <CfVerifyPanel result={cfTestResult} />
                    </div>
                  )}
                </div>
              )}
              <label>
                {t('凭据到期时间（本地时间）', 'Expiry (local time)')}
                <input type="datetime-local" name="expires" required={(connector ? connector.expiry === 'required' : scp) && !account} />
              </label>
            </div>
          )}
        </Form>
      )}
    </>
  );
}
