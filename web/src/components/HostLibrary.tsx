import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ChevronDown,
  Folder,
  FolderOpen,
  LayoutGrid,
  List,
  MoreHorizontal,
  Pencil,
  PlugZap,
  Plus,
  Search,
  Server,
  CircleDot,
  GitBranch,
  TriangleAlert,
  RadioTower,
  LayoutDashboard,
  Sparkles,
  Star,
  Terminal,
  Trash2,
  Unplug,
  X,
} from 'lucide-react';
import { useLive } from './useLive';
import { useI18n } from '../lib/i18n';
import type { HostDto } from '../types';
import { Button, EmptyState, ErrorBanner, Pagination, Select, Skeleton, StatusBadge } from '../ui';

function matches(h: HostDto, query: string) {
  return [h.name, h.hostname, h.username, h.port, ...h.tags]
    .join(' ')
    .toLowerCase()
    .includes(query.trim().toLowerCase());
}

interface HostsProps {
  hosts: HostDto[];
  loading?: boolean;
  loadError?: string | null;
  onRetry?: () => void;
  onFocusHostTerminal: (h: HostDto) => void;
  onAddHost: () => void;
  onProjects: (hostId: string) => void;
  testingHostId: string | null;
  testResults: Record<string, { ok: boolean; text: string }>;
  onNewTerminal: (h: HostDto) => void;
  onOpenSftp: (h: HostDto) => void;
  onOpenMonitor: (h: HostDto) => void;
  onOpenAi: (h: HostDto) => void;
  onEditHost: (h: HostDto) => void;
  onDeleteHost: (h: HostDto) => void;
  onBatchDeleteHosts?: (hosts: HostDto[]) => void;
  onTestHost: (h: HostDto) => void;
  onDisconnectHost: (h: HostDto) => void;
}

export function HostLibrary(p: HostsProps) {
  const { locale, t } = useI18n();
  const zh = locale === 'zh';
  const [view, setView] = useState(localStorage.getItem('opslink-view') || 'grid');
  const { data, error } = useLive(p.hosts.length > 0);
  const metrics = useMemo(() => new Map((data?.hosts ?? []).map((h) => [h.id, h])), [data]);
  const [scope, setScope] = useState<'all' | 'live' | 'alerts' | 'stars'>('all');
  const [tag, setTag] = useState('');
  const [query, setQuery] = useState('');
  const [sortBy, setSortBy] = useState<'pinned' | 'name' | 'cpu' | 'status'>('pinned');
  const [page, setPage] = useState(1);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [menu, setMenu] = useState('');
  const pageSize = 12;
  const [stars, setStars] = useState<string[]>(() => {
    try {
      const ids = JSON.parse(localStorage.getItem('opslink-stars') || '[]');
      return Array.isArray(ids) ? ids : [];
    } catch {
      return [];
    }
  });
  const search = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (document.querySelector('dialog[open], [role="dialog"][aria-modal="true"]')) return;
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        search.current?.focus();
      }
      if (e.key === 'Escape') {
        if (document.querySelector('.tile-menu')) {
          setMenu('');
          return;
        }
        setTag('');
        setScope('all');
        setQuery('');
      }
    };
    const close = () => setMenu('');
    document.addEventListener('keydown', key);
    document.addEventListener('click', close);
    return () => {
      document.removeEventListener('keydown', key);
      document.removeEventListener('click', close);
    };
  }, []);
  const { tags, byId, connected } = useMemo(() => {
    const counts = new Map<string, number>();
    const byId = new Map<string, HostDto>();
    let connected = 0;
    for (const h of p.hosts) {
      byId.set(h.id, h);
      if (h.connected) connected++;
      for (const t of new Set(h.tags)) counts.set(t, (counts.get(t) ?? 0) + 1);
    }
    return { tags: [...counts].sort(([a], [b]) => a.localeCompare(b)), byId, connected };
  }, [p.hosts]);
  const pinned = useMemo(() => new Set(stars), [stars]);
  const groups = [
    ['all', LayoutDashboard, zh ? '全部' : 'All', p.hosts.length],
    [
      'live',
      RadioTower,
      zh ? '监控在线' : 'Reporting',
      data ? p.hosts.filter((h) => metrics.get(h.id)?.live).length : '—',
    ],
    [
      'alerts',
      TriangleAlert,
      zh ? '有告警' : 'Alerts',
      data ? p.hosts.filter((h) => (metrics.get(h.id)?.alerts ?? 0) > 0).length : '—',
    ],
    ['stars', Star, zh ? '已置顶' : 'Pinned', p.hosts.filter((h) => pinned.has(h.id)).length],
  ] as const;
  const filtered = p.hosts
    .filter((h) => {
      const status = metrics.get(h.id);
      const included =
        scope === 'all' ||
        (scope === 'live' && status?.live) ||
        (scope === 'alerts' && (status?.alerts ?? 0) > 0) ||
        (scope === 'stars' && pinned.has(h.id));
      return included && (!tag || h.tags.includes(tag)) && matches(h, query);
    })
    .sort((a, b) => {
      if (sortBy === 'name') return a.name.localeCompare(b.name);
      if (sortBy === 'cpu') {
        const ca = metrics.get(a.id)?.cpu ?? -1;
        const cb = metrics.get(b.id)?.cpu ?? -1;
        return cb - ca || a.name.localeCompare(b.name);
      }
      if (sortBy === 'status') {
        const sa = (metrics.get(a.id)?.alerts ? 2 : metrics.get(a.id)?.live ? 1 : 0);
        const sb = (metrics.get(b.id)?.alerts ? 2 : metrics.get(b.id)?.live ? 1 : 0);
        return sb - sa || a.name.localeCompare(b.name);
      }
      return Number(pinned.has(b.id)) - Number(pinned.has(a.id)) || a.name.localeCompare(b.name);
    });
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const visibleHosts = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);
  const selectedSet = useMemo(() => new Set(selectedIds.filter((id) => byId.has(id))), [selectedIds, byId]);
  const selectedHosts = useMemo(
    () => [...selectedSet].map((id) => byId.get(id)!).filter(Boolean),
    [selectedSet, byId],
  );
  const toggleSelect = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  const allVisibleSelected = visibleHosts.length > 0 && visibleHosts.every((h) => selectedSet.has(h.id));
  return (
    <main className="library">
      {p.loadError && (
        <div style={{ marginBottom: 14 }}>
          <ErrorBanner
            title={zh ? '主机列表加载失败' : 'Failed to load hosts'}
            message={p.loadError}
            onRetry={p.onRetry}
          />
        </div>
      )}
      {p.loading && !p.hosts.length && <Skeleton rows={4} label={zh ? '正在加载主机库…' : 'Loading hosts…'} />}
      {!!p.hosts.length && (
        <div className="inventory-filters">
          {groups.map(([k, Icon, label, count]) => (
            <button
              key={k}
              onClick={() => {
                setScope(k);
                setPage(1);
              }}
              disabled={!data && (k === 'alerts' || k === 'live')}
              aria-pressed={scope === k}
              data-warning={k === 'alerts' && !!data && !!count}
            >
              <Icon size={15} />
              {label}
              <b>{count}</b>
            </button>
          ))}
          <span className="ssh-count">
            <CircleDot size={13} />
            {connected} {zh ? '台 SSH 已连接' : 'SSH connections'}
          </span>
        </div>
      )}
      {error && (
        <div style={{ marginBottom: 12 }}>
          <ErrorBanner
            tone="warning"
            message={zh ? '监控状态暂不可用，连接操作仍可用。' : 'Monitoring data unavailable. You can still connect.'}
            onRetry={p.onRetry}
          />
        </div>
      )}
      {!!p.hosts.length && (
        <div className="library-toolbar">
          <div className="search-box">
            <Search size={17} />
            <input
              ref={search}
              aria-label={zh ? '搜索主机' : 'Search hosts'}
              placeholder={zh ? '搜索主机、地址、用户或标签' : 'Search hosts, addresses, users or tags'}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
            />
            {query ? (
              <button
                aria-label={zh ? '清除搜索' : 'Clear search'}
                onClick={() => {
                  setQuery('');
                  setPage(1);
                  search.current?.focus();
                }}
              >
                <X size={15} />
              </button>
            ) : (
              <kbd>⌘ K</kbd>
            )}
          </div>
          {!!tags.length && (
            <label className="host-filters">
              <Folder size={16} />
              <select
                aria-label={zh ? '主机分组' : 'Host group'}
                value={tag}
                onChange={(e) => {
                  setTag(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">{zh ? '所有分组' : 'All groups'}</option>
                {tags.map(([v, n]) => (
                  <option key={v} value={v}>
                    {v} · {n}
                  </option>
                ))}
              </select>
              <ChevronDown size={14} />
            </label>
          )}
          <Select
            aria-label={zh ? '排序方式' : 'Sort hosts'}
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'pinned' | 'name' | 'cpu' | 'status')}
            style={{ width: 'auto' }}
          >
            <option value="pinned">{zh ? '置顶优先' : 'Pinned first'}</option>
            <option value="name">{zh ? '按名称排序' : 'Sort by name'}</option>
            <option value="cpu">{zh ? '按 CPU 负载' : 'Sort by CPU'}</option>
            <option value="status">{zh ? '按告警/状态' : 'Sort by status'}</option>
          </Select>
          <div className="view-switch">
            {(
              [
                ['grid', LayoutGrid],
                ['list', List],
              ] as const
            ).map(([id, Icon]) => (
              <button
                key={id}
                aria-label={id === 'grid' ? (zh ? '网格视图' : 'Grid view') : zh ? '列表视图' : 'List view'}
                data-active={view === id}
                onClick={() => {
                  setView(id);
                  localStorage.setItem('opslink-view', id);
                }}
              >
                <Icon size={17} />
              </button>
            ))}
          </div>
          <Button variant="primary" icon={<Plus size={15} />} onClick={p.onAddHost}>
            {t('sidebar.addHost')}
          </Button>
        </div>
      )}
      {selectedHosts.length > 0 && (
        <div className="ui-batch-bar" role="region" aria-label={zh ? '批量操作' : 'Batch actions'}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={allVisibleSelected}
              onChange={(e) =>
                setSelectedIds(e.target.checked ? visibleHosts.map((h) => h.id) : [])
              }
            />
            <strong>{zh ? `已选择 ${selectedHosts.length} 台主机` : `${selectedHosts.length} host(s) selected`}</strong>
          </label>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            <Button
              size="sm"
              icon={<PlugZap size={13} />}
              onClick={() => {
                selectedHosts.forEach((h) => p.onTestHost(h));
              }}
            >
              {zh ? '批量测试连接' : 'Test selected'}
            </Button>
            {p.onBatchDeleteHosts && (
              <Button
                size="sm"
                variant="danger"
                icon={<Trash2 size={13} />}
                onClick={() => {
                  p.onBatchDeleteHosts!(selectedHosts);
                  setSelectedIds([]);
                }}
              >
                {zh ? '批量删除' : 'Delete selected'}
              </Button>
            )}
            <Button size="sm" variant="ghost" onClick={() => setSelectedIds([])}>
              {zh ? '取消选择' : 'Clear'}
            </Button>
          </div>
        </div>
      )}
      <section>
        <div className={'host-tiles ' + view}>
          {visibleHosts.map((h) => {
            const metric = metrics.get(h.id);
            const star = pinned.has(h.id);
            const test = p.testResults[h.id];
            const jump = h.jump_host_id && byId.get(h.jump_host_id);
            return (
              <article
                key={h.id}
                className="host-tile"
                data-health={metric?.alerts ? 'alert' : metric?.live ? 'active' : 'unknown'}
                style={{ zIndex: menu === h.id ? 3 : undefined }}
              >
                <div className="host-heading">
                  <input
                    type="checkbox"
                    aria-label={(zh ? '选择主机 ' : 'Select host ') + h.name}
                    checked={selectedSet.has(h.id)}
                    onChange={() => toggleSelect(h.id)}
                    style={{ flexShrink: 0, cursor: 'pointer' }}
                  />
                  <button
                    className="host-connect"
                    title={
                      t('sidebar.openTerminal') +
                      ' · ' +
                      (h.auth_type === 'private_key' ? (zh ? '密钥' : 'Key') : zh ? '密码' : 'Password')
                    }
                    onClick={() => p.onFocusHostTerminal(h)}
                  >
                    <span className="machine">
                      <Server size={21} />
                      <i className={'status-dot ' + (h.connected ? 'connected' : '')} />
                    </span>
                    <span>
                      <b>{h.name}</b>
                      <small>
                        {h.username}@{h.hostname}:{h.port}
                      </small>
                    </span>
                  </button>
                  <button
                    className="tile-icon"
                    aria-label={zh ? '置顶' : 'Pin'}
                    aria-pressed={star}
                    onClick={() => {
                      const next = star ? stars.filter((i) => i !== h.id) : [...stars, h.id];
                      setStars(next);
                      localStorage.setItem('opslink-stars', JSON.stringify(next));
                    }}
                  >
                    <Star size={16} fill={star ? 'currentColor' : 'none'} />
                  </button>
                  <button
                    className="tile-icon"
                    aria-label={zh ? '管理' : 'Manage'}
                    onClick={(e) => {
                      e.stopPropagation();
                      setMenu(menu === h.id ? '' : h.id);
                    }}
                  >
                    <MoreHorizontal size={19} />
                  </button>
                  {menu === h.id && (
                    <div className="tile-menu surface-modal">
                      <button onClick={() => p.onProjects(h.id)}>
                        <GitBranch size={15} />
                        {zh ? '从 GitHub 部署' : 'Deploy from GitHub'}
                      </button>
                      <button onClick={() => p.onEditHost(h)}>
                        <Pencil size={15} />
                        {t('common.edit')}
                      </button>
                      <button onClick={() => p.onTestHost(h)} disabled={p.testingHostId === h.id}>
                        <PlugZap size={15} />
                        {t('sidebar.testConn')}
                      </button>
                      {h.connected && (
                        <button onClick={() => p.onDisconnectHost(h)}>
                          <Unplug size={15} />
                          {t('sidebar.disconnect')}
                        </button>
                      )}
                      <button className="text-danger" onClick={() => p.onDeleteHost(h)}>
                        <Trash2 size={15} />
                        {t('common.delete')}
                      </button>
                    </div>
                  )}
                </div>
                {(jump || h.tags.length > 0) && (
                  <div className="host-tags">
                    {jump && (
                      <span className="truncate" title={jump.name}>
                        via {jump.name}
                      </span>
                    )}
                    {h.tags.map((v) => (
                      <button key={v} aria-pressed={tag === v} onClick={() => setTag(tag === v ? '' : v)}>
                        {v}
                      </button>
                    ))}
                  </div>
                )}
                <button
                  type="button"
                  className="node-telemetry"
                  onClick={() => p.onOpenMonitor(h)}
                  title={zh ? '查看主机监控' : 'Open host metrics'}
                  aria-label={(zh ? '打开监控 · ' : 'Open metrics · ') + h.name}
                >
                  {metric?.live ? (
                    (['cpu', 'ram', 'disk'] as const).map((k) => {
                      const v = metric[k];
                      return (
                        <span key={k}>
                          <b>{k === 'disk' ? (zh ? '磁盘' : 'Disk') : k.toUpperCase()}</b>
                          <em>{v == null ? '—' : Math.round(v) + '%'}</em>
                          <i>
                            <i style={{ width: Math.max(0, Math.min(100, v ?? 0)) + '%' }} />
                          </i>
                        </span>
                      );
                    })
                  ) : (
                    <span className="waiting">
                      {error
                        ? zh
                          ? '状态不可用'
                          : 'Unavailable'
                        : !data
                          ? zh
                            ? '同步中…'
                            : 'Loading…'
                          : metric?.time
                            ? zh
                              ? '采样已过期'
                              : 'Stale sample'
                            : zh
                              ? '等待监控数据'
                              : 'Waiting for metrics'}
                    </span>
                  )}
                  <Activity size={15} className="trend-mark" />
                  {!!metric?.alerts && (
                    <strong>
                      <TriangleAlert size={13} />
                      {metric.alerts}
                    </strong>
                  )}
                </button>
                <footer>
                  <button onClick={() => p.onNewTerminal(h)} title={t('sidebar.newTerminal')}>
                    <Terminal size={15} />
                    {t('nav.terminal')}
                  </button>
                  <button onClick={() => p.onOpenSftp(h)} title={t('sidebar.openSftp')}>
                    <FolderOpen size={15} />
                    SFTP
                  </button>
                  <button onClick={() => p.onOpenAi(h)} title={t('nav.ai')}>
                    <Sparkles size={15} />
                    Copilot
                  </button>
                </footer>
                {p.testingHostId === h.id ? (
                  <StatusBadge status="running" label={t('common.testing')} />
                ) : (
                  test && (
                    <StatusBadge
                      status={test.ok ? 'success' : 'failed'}
                      label={test.text}
                    />
                  )
                )}
              </article>
            );
          })}
        </div>
        <Pagination page={safePage} pageSize={pageSize} total={filtered.length} onPageChange={setPage} />
        {!p.loading && !filtered.length && (
          <EmptyState
            icon={<Server size={22} />}
            title={p.hosts.length ? t('sidebar.noMatch') : zh ? '添加第一台主机' : 'Add your first host'}
            description={
              p.hosts.length
                ? zh
                  ? '试试其他关键词或分组筛选条件。'
                  : 'Try another search query or group filter.'
                : zh
                  ? '保存 SSH 连接后，即可打开终端、管理文件、部署项目或查看实时监控。'
                  : 'Save an SSH connection to open terminals, manage files, deploy projects, and monitor resources.'
            }
            actions={
              <Button
                variant="primary"
                icon={p.hosts.length ? undefined : <Plus size={15} />}
                onClick={() => {
                  if (!p.hosts.length) p.onAddHost();
                  else {
                    setQuery('');
                    setScope('all');
                    setTag('');
                    setPage(1);
                  }
                }}
              >
                {p.hosts.length ? (zh ? '清除筛选' : 'Reset filters') : t('sidebar.addHost')}
              </Button>
            }
          />
        )}
      </section>
    </main>
  );
}
