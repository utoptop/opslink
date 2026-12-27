import { useMemo, useState, type ReactNode } from 'react';
import {
  ArrowUpRight,
  Bot,
  Check,
  ChevronRight,
  Cloud,
  Copy,
  GitBranch,
  KeyRound,
  Link2,
  LockKeyhole,
  Server,
  SquareTerminal,
  Zap,
} from 'lucide-react';
import { Button, EmptyState, Pagination, SearchInput, Select } from '../ui';
import { useI18n } from '../lib/i18n';
import type { AccessKeyItem, OverviewPayload } from './AccessCenter';

type Tab<T> = { id: T; icon: ReactNode; label: string; count?: number };
export function AccessTabs<T extends string>({
  label,
  items,
  active,
  onChange,
  panel,
}: {
  label: string;
  items: Tab<T>[];
  active: T;
  onChange: (id: T) => void;
  panel: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="ac-view-tabs">
      {items.map(({ id, icon, label: title, count }, index) => (
        <button
          key={id}
          type="button"
          role="tab"
          id={panel + '-' + id}
          aria-controls={panel}
          aria-selected={id === active}
          tabIndex={active === id ? 0 : -1}
          onClick={() => onChange(id)}
          onKeyDown={(event) => {
            const next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: items.length - 1 }[event.key];
            if (next === undefined) return;
            event.preventDefault();
            const target = items[(next + items.length) % items.length].id;
            onChange(target);
            document.getElementById(panel + '-' + target)?.focus();
          }}
        >
          {icon}
          {title}
          {count !== undefined && <span className="ac-count">{count}</span>}
        </button>
      ))}
    </div>
  );
}

export function KeyStatus({ status }: { status: AccessKeyItem['status'] }) {
  const zh = useI18n().locale === 'zh';
  const labels = zh
    ? { active: '有效', disabled: '已停用', expired: '已过期', revoked: '已撤销' }
    : { active: 'Active', disabled: 'Disabled', expired: 'Expired', revoked: 'Revoked' };
  return (
    <span className="ac-key-status" data-status={status}>
      {labels[status] || (zh ? '未知' : 'Unknown')}
    </span>
  );
}

// The paths end at the MCP connector. The diagram is decorative, never a connection status.
function McpMark() {
  return (
    <svg className="ac-mcp-mark" aria-hidden="true" viewBox="0 0 346 136" fill="none">
      <g stroke="currentColor">
        <path d="M0 16h94c34 0 31 40 65 40h174M0 119h120c31 0 27-39 56-39h185M0 92h88c27 0 29-24 55-24h218" />
        <path d="M63 0h50c41 0 35 43 73 43h80c35 0 31-28 68-28h24M54 136h93c27 0 25-41 56-41h57c33 0 30 25 61 25h40" />
        <circle cx="113" cy="68" r="3" fill="currentColor" />
        <circle cx="163" cy="36" r="3" fill="currentColor" />
        <circle cx="318" cy="120" r="3" fill="currentColor" />
      </g>
      <g fill="var(--color-success)">
        <circle cx="88" cy="92" r="2.5" />
        <circle cx="268" cy="43" r="2.5" />
        <circle cx="178" cy="80" r="2.5" />
      </g>
      <rect x="195" y="29" width="78" height="78" rx="20" fill="var(--bg-panel)" stroke="currentColor" />
      <rect x="201" y="35" width="66" height="66" rx="15" fill="var(--bg-elevated)" stroke="currentColor" />
      <g
        transform="translate(214 48) scale(1.65)"
        stroke="var(--text-primary)"
        strokeWidth="1.65"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path d="M2 11.4 10.4 3a4.1 4.1 0 0 1 5.8 5.8l-6 6M5 14.4l8.4-8.45a4.1 4.1 0 0 1 5.8 5.8l-6.6 6.6a.9.9 0 0 0 0 1.3l2.6 2.6" />
        <path d="m11.5 7.9-5 5a4.1 4.1 0 1 0 5.8 5.8l8.5-8.5" />
      </g>
    </svg>
  );
}

const pageSize = 12;
export function AccessDirectory({
  data,
  wsFilter,
  setWsFilter,
  openKey,
  copyUrl,
  copied,
  openGuide,
}: {
  data: OverviewPayload;
  wsFilter: string;
  setWsFilter: (id: string) => void;
  openKey: (key: AccessKeyItem) => void;
  copyUrl: (url: string) => void;
  copied: boolean;
  openGuide: () => void;
}) {
  const zh = useI18n().locale === 'zh';
  const t = (a: string, b: string) => (zh ? a : b);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [source, setSource] = useState('');
  const [page, setPage] = useState(1);
  const keys = useMemo(() => {
    const q = search.trim().toLowerCase();
    return data.keys.filter(
      (k) =>
        (!wsFilter || k.workspace_id === wsFilter) &&
        (!status || k.status === status) &&
        (!source || (k.oauth ? 'oauth' : 'apikey') === source) &&
        (!q ||
          [k.name, k.note, k.hint, k.workspace_name, k.run_mode, k.oauth?.client_name, k.service_name, ...k.scopes]
            .join(' ')
            .toLowerCase()
            .includes(q)),
    );
  }, [data.keys, search, wsFilter, status, source]);
  const pageIndex = Math.max(0, Math.min(page, Math.ceil(keys.length / pageSize)) - 1);
  const reset = () => {
    setSearch('');
    setStatus('');
    setSource('');
    setWsFilter('');
    setPage(1);
  };
  const mcpUrl = (data.origin || location.origin).replace(/\/$/, '') + '/mcp';
  const needsHttps = !(data.oauth?.public_url_is_https ?? mcpUrl.startsWith('https://'));
  const formatting = new Intl.DateTimeFormat(zh ? 'zh-CN' : 'en-GB', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  return (
    <div className="ac-col--list">
      <section className="ac-endpoint">
        <McpMark />
        <div className="ac-endpoint-body">
          <div className="ac-endpoint-title">
            <h2>{t('MCP 连接地址', 'MCP endpoint')}</h2>
            <span>OAuth 2.1</span>
            <button type="button" onClick={openGuide}>
              {t('直连指南', 'Setup guide')}
              <ArrowUpRight size={14} />
            </button>
          </div>
          <div className="ac-endpoint-url">
            <Link2 size={16} aria-hidden="true" />
            <code dir="ltr" title={mcpUrl}>
              {mcpUrl}
            </code>
            <button type="button" aria-label={t('复制 MCP 地址', 'Copy MCP URL')} onClick={() => copyUrl(mcpUrl)}>
              {copied ? <Check size={15} /> : <Copy size={15} />}
              {copied ? t('已复制', 'Copied') : t('复制', 'Copy')}
            </button>
          </div>
          {needsHttps && (
            <small>{t('云端客户端需要 HTTPS，请先配置 public_url。', 'Set an HTTPS public_url for cloud clients.')}</small>
          )}
        </div>
      </section>

      <section aria-label={t('客户端密钥列表', 'Client keys list')} className="ac-directory">
        <div className="ac-filters">
          <SearchInput
            value={search}
            onChange={(value) => {
              setSearch(value);
              setPage(1);
            }}
            placeholder={t('搜索密钥、前缀或权限…', 'Search keys, prefixes or scopes…')}
          />
          <Select
            aria-label={t('按工作空间筛选', 'Filter by workspace')}
            value={wsFilter}
            onChange={(e) => {
              setWsFilter(e.target.value);
              setPage(1);
            }}
          >
            <option value="">{t('全部空间', 'All spaces')}</option>
            {data.workspaces.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name}
              </option>
            ))}
          </Select>
          <Select
            aria-label={t('按连接方式筛选', 'Filter by connection type')}
            value={source}
            onChange={(e) => {
              setSource(e.target.value);
              setPage(1);
            }}
          >
            <option value="">{t('全部认证方式', 'All auth types')}</option>
            <option value="oauth">OAuth</option>
            <option value="apikey">API Key</option>
          </Select>
          <Select
            aria-label={t('按状态筛选', 'Filter by status')}
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
          >
            <option value="">{t('全部状态', 'All states')}</option>
            <option value="active">{t('有效', 'Active')}</option>
            <option value="disabled">{t('已停用', 'Disabled')}</option>
            <option value="revoked">{t('已撤销', 'Revoked')}</option>
            <option value="expired">{t('已过期', 'Expired')}</option>
          </Select>
        </div>
        {!keys.length ? (
          <div className="ac-empty">
            <EmptyState
              icon={<KeyRound size={21} />}
              title={data.keys.length ? t('无匹配密钥', 'No matching keys') : t('暂无客户端密钥', 'No access keys yet')}
              description={
                data.keys.length
                  ? t('试试其他关键字或清除筛选条件。', 'Try another search or reset the filters.')
                  : t(
                      '点击上方按钮创建第一把客户端密钥，或使用 MCP 地址通过 OAuth 连接。',
                      'Create a key above or use the MCP address to connect with OAuth.',
                    )
              }
              actions={data.keys.length ? <Button onClick={reset}>{t('重置筛选', 'Reset filters')}</Button> : undefined}
            />
          </div>
        ) : (
          <>
            <div className="ac-key-table">
              <div className="ac-key-columns ac-key-head" aria-hidden="true">
                <span>{t('客户端 / 密钥', 'Client / key')}</span>
                <span>{t('工作空间', 'Workspace')}</span>
                <span>{t('授权资源', 'Resources')}</span>
                <span>{t('运行模式', 'Mode')}</span>
                <span>{t('最近调用', 'Last used')}</span>
                <span>{t('状态', 'Status')}</span>
              </div>
              {keys.slice(pageSize * pageIndex, pageSize * (pageIndex + 1)).map((k) => {
                const automated = k.run_mode === 'unattended';
                const Icon = k.oauth ? Bot : k.kind === 'workspace' ? SquareTerminal : KeyRound;
                const resources = [
                  { title: t('主机', 'Hosts'), n: k.authorized_host_count, icon: Server },
                  { title: t('云账户', 'Cloud accounts'), n: k.authorized_cloud_count, icon: Cloud },
                  { title: 'GitHub', n: k.authorized_github_count ?? 0, icon: GitBranch },
                ];
                return (
                  <button
                    type="button"
                    key={k.kind + ':' + k.id}
                    className="ac-key-row ac-key-columns"
                    onClick={() => openKey(k)}
                  >
                    <span className="ac-k-identity">
                      <span className="ac-k-icon" data-kind={k.oauth ? 'oauth' : k.kind}>
                        <Icon size={18} />
                      </span>
                      <span className="ac-k-name">
                        <strong title={k.name}>{k.name}</strong>
                        {k.oauth ? <small>OAuth · {k.oauth.client_name}</small> : <code dir="ltr">{k.hint}…</code>}
                      </span>
                    </span>
                    <span className="ac-k-space" title={k.workspace_name}>
                      {k.workspace_name}
                    </span>
                    <span className="ac-k-resources">
                      {resources.map(({ title, n, icon: Resource }) => (
                        <span key={title} title={title + ' · ' + n} data-empty={!n}>
                          <Resource size={14} aria-hidden="true" />
                          {n}
                          <span className="ac-sr"> {title}</span>
                        </span>
                      ))}
                    </span>
                    <span className="ac-k-mode">
                      {automated ? <Zap size={14} /> : <LockKeyhole size={14} />}
                      {automated ? t('后台独立', 'Unattended') : t('仅解锁', 'Manual')}
                    </span>
                    <span
                      className="ac-k-used"
                      title={k.last_used ? new Date(k.last_used * 1000).toLocaleString() : undefined}
                    >
                      {k.last_used ? formatting.format(k.last_used * 1000) : t('尚未调用', 'Never used')}
                    </span>
                    <KeyStatus status={k.status} />
                    <ChevronRight size={16} className="ac-k-more" aria-hidden="true" />
                  </button>
                );
              })}
            </div>
            <div className="ac-total" role="status">
              {t(`共 ${keys.length} 个授权`, `${keys.length} ${keys.length === 1 ? 'grant' : 'grants'}`)}
              {(wsFilter || search || source || status) && (
                <button type="button" onClick={reset}>
                  {t('重置筛选', 'Reset filters')}
                </button>
              )}
            </div>
            <Pagination page={pageIndex + 1} pageSize={pageSize} total={keys.length} onPageChange={setPage} />
          </>
        )}
      </section>
    </div>
  );
}
