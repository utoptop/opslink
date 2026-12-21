import './fleetTable.css';
import { useMemo, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowDownUp,
  ArrowUp,
  ArrowUpDown,
  Box,
  Clock3,
  Cpu,
  HardDrive,
  MemoryStick,
  Plus,
  RadioTower,
  Search,
  Server,
  Sparkles,
  Terminal,
  TriangleAlert,
  type LucideIcon,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { useTheme } from '../lib/themes';
import type { FleetSummaryResponse, HostDto } from '../types';
import { dockerState, capacity, formatRate, formatSample, formatUptime } from './monitorFormat';
import { Liquid } from './Liquid';

interface Props {
  hosts: HostDto[];
  summary: FleetSummaryResponse | null;
  initial: boolean;
  serverNow: number;
  failedSync: boolean;
  selected: string | null;
  onOpen: (id: string) => void;
  onContainers: (id: string) => void;
  onTerminal: (host: HostDto) => void;
  onDiagnose: (id: string, metric: string) => void;
  onManageAgents?: () => void;
  onAddHost: () => void;
}

const columns = [
  ['name', '系统', 'System', Server],
  ['cpu', 'CPU', 'CPU', Cpu],
  ['ram', '内存', 'RAM', MemoryStick],
  ['disk', '磁盘', 'Disk', HardDrive],
  ['load', '负载', 'Load', Activity],
  ['net', '网络', 'Network', ArrowDownUp],
  ['containers', '容器', 'Docker', Box],
  ['time', '更新', 'Updated', Clock3],
] as const;
type Field = (typeof columns)[number][0];
type Sort = { field: Field; asc: boolean };
const defaultOrder = (field: Field): Sort => ({ field, asc: field === 'name' });

export function FleetTable({
  hosts,
  summary,
  initial,
  serverNow,
  failedSync,
  selected,
  onOpen,
  onContainers,
  onTerminal,
  onDiagnose,
  onManageAgents,
  onAddHost,
}: Props) {
  const { locale, t } = useI18n();
  const { theme } = useTheme();
  const zh = locale === 'zh';
  const [search, setSearch] = useState('');
  const [onlyProblems, setOnlyProblems] = useState(false);
  const [sort, setSort] = useState<Sort | null>(null);
  const sortBy = (field: Field) =>
    setSort((old) => {
      const first = defaultOrder(field);
      if (old?.field !== field) return first;
      return old.asc === first.asc ? { field, asc: !old.asc } : null;
    });
  const rows = useMemo(() => {
    const alerts = new Map<string, string>();
    for (const item of summary?.alerts ?? []) {
      if (!alerts.has(item.host_id)) alerts.set(item.host_id, item.message);
    }
    const byHost = new Map(summary?.hosts.map((h) => [h.host_id, h]));

    return hosts.map((host) => {
      const sample = byHost.get(host.id);
      const snap = sample?.snapshot;
      const at = Date.parse(sample?.sampled_at ?? snap?.sampled_at ?? '');
      const age = Math.max(sample?.age_secs ?? 0, Math.floor((serverNow - at) / 1000));
      const stale =
        snap &&
        (sample?.freshness === 'stale' ||
          !Number.isFinite(at) ||
          at > serverNow + 1000 ||
          age > (sample?.stale_after_secs ?? summary?.stale_after_secs ?? 120));
      const issue = sample?.error_reason || sample?.error || alerts.get(host.id);
      const cause = sample?.collection_status;
      const state =
        cause === 'offline' || cause === 'ssh_unreachable' || cause === 'vault_locked' || cause === 'unknown'
          ? cause
          : cause === 'collection_failed' || sample?.error
            ? 'failed'
            : !snap
              ? initial
                ? 'wait'
                : 'empty'
              : stale || cause === 'stale'
                ? 'stale'
                : issue
                  ? 'alert'
                  : failedSync || initial
                    ? 'cached'
                    : 'live';
      const hasDocker = snap && (snap.docker_available ?? snap.containers.length > 0);
      const rx = snap?.net_rx_bps,
        tx = snap?.net_tx_bps;
      const value = {
        name: host.name,
        cpu: snap?.cpu_percent,
        ram: snap?.mem_used_percent,
        disk: snap?.disks?.length ? Math.max(...snap.disks.map((d) => d.used_percent)) : null,
        load: snap?.load1,
        net: rx == null && tx == null ? null : (rx ?? 0) + (tx ?? 0),
        containers: hasDocker ? snap.containers.filter((c) => c.state === 'running').length : null,
        time: Number.isFinite(at) ? at : null,
      };
      return {
        host,
        snap,
        value,
        state,
        issue,
        age,
        stale,
        collectionMs: sample?.collection_ms,
        problem: !['wait', 'cached', 'live'].includes(state),
      };
    });
  }, [hosts, summary, initial, serverNow, failedSync]);
  const visible = useMemo(() => {
    const q = search.trim().toLocaleLowerCase();
    const filtered = rows.filter(
      ({ host, problem }) =>
        (!onlyProblems || problem) &&
        (!q || [host.name, host.hostname, ...host.tags].some((v) => v.toLocaleLowerCase().includes(q))),
    );
    if (!sort) return filtered;
    const collator = new Intl.Collator(locale, { numeric: true, sensitivity: 'base' });
    return filtered.sort((a, b) => {
      const x = a.value[sort.field],
        y = b.value[sort.field];
      // Unknown values stay at the bottom in both directions.
      if (x == null || y == null) return Number(x == null) - Number(y == null);
      const delta =
        typeof x === 'number' && typeof y === 'number' ? x - y : collator.compare(String(x), String(y));
      return sort.asc ? delta : -delta;
    });
  }, [rows, locale, search, onlyProblems, sort]);
  const attention = rows.filter((row) => row.problem).length;
  const labels: Record<string, string> = {
    failed: zh ? '采集失败' : 'Failed',
    offline: zh ? '离线' : 'Offline',
    ssh_unreachable: zh ? 'SSH 断开' : 'SSH down',
    vault_locked: zh ? '凭据锁定' : 'Vault locked',
    unknown: zh ? '未知' : 'Unknown',
    stale: zh ? '已过期' : 'Stale',
    cached: zh ? '历史快照' : 'Cached',
    live: zh ? '在线' : 'Online',
    wait: zh ? '同步中' : 'Syncing',
    empty: zh ? '未采样' : 'No data',
    alert: zh ? '告警' : 'Alert',
  };
  const searchLabel = zh ? '主机、地址或标签' : 'Host, IP or tag';
  const title = zh ? '所有服务器' : 'All servers';
  return (
    <section className="mon-card fleet" aria-label={title}>
      <header className="mon-hd">
        <h2>{title}</h2>
        <div className="mon-controls">
          <label className="mon-search">
            <Search size={15} />
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder={searchLabel}
              aria-label={searchLabel}
            />
          </label>
          <button
            type="button"
            className="mon-btn"
            aria-pressed={onlyProblems}
            onClick={() => setOnlyProblems(!onlyProblems)}
          >
            <TriangleAlert />
            {zh ? '需关注' : 'Issues'} {attention}
          </button>
          <select
            className="mon-select fleet-mobile-sort"
            aria-label={zh ? '主机排序' : 'Sort hosts'}
            value={sort ? sort.field + (sort.asc ? '+' : '-') : ''}
            onChange={(event) => {
              const v = event.target.value;
              setSort(v ? { field: v.slice(0, -1) as Field, asc: v.endsWith('+') } : null);
            }}
          >
            <option value="">{zh ? '默认排序' : 'Default order'}</option>
            {columns.flatMap(([field, cn, en]) =>
              ['-', '+'].map((sign) => (
                <option key={field + sign} value={field + sign}>
                  {zh ? cn : en} {sign === '+' ? '↑' : '↓'}
                </option>
              )),
            )}
          </select>
          {onManageAgents && (
            <button className="mon-btn" type="button" onClick={onManageAgents}>
              <RadioTower />
              {zh ? '部署 Agent' : 'Deploy agent'}
            </button>
          )}
          <button
            type="button"
            className="mon-btn mon-accent fleet-add"
            onClick={onAddHost}
            title={zh ? '添加主机' : 'Add host'}
            aria-label={zh ? '添加主机' : 'Add host'}
          >
            <Plus />
            <span>{zh ? '添加主机' : 'Add host'}</span>
          </button>
        </div>
      </header>
      <table className="fleet-table" aria-label={title}>
        <thead>
          <tr>
            {columns.map(([field, cn, en, Icon]) => {
              const current = sort?.field === field;
              const Order: LucideIcon = current ? (sort.asc ? ArrowUp : ArrowDown) : ArrowUpDown;
              return (
                <th
                  key={field}
                  scope="col"
                  className={'fleet-' + field}
                  aria-sort={current ? (sort.asc ? 'ascending' : 'descending') : 'none'}
                >
                  <button type="button" onClick={() => sortBy(field)}>
                    <Icon size={15} />
                    {zh ? cn : en}
                    <Order size={12} />
                  </button>
                </th>
              );
            })}
            <th scope="col" className="fleet-tools">
              {zh ? '操作' : 'Actions'}
            </th>
          </tr>
        </thead>
        <tbody>
          {visible.map(({ host, snap, value, issue, state, age, stale, collectionMs }) => {
            const name = host.name;
            const stamp = snap?.sampled_at;
            const address = host.hostname + (host.port === 22 ? '' : ':' + host.port);
            const status = labels[state];
            const ageText = !Number.isFinite(age)
              ? ''
              : (age < 60
                  ? age + 's'
                  : age < 3600
                    ? Math.floor(age / 60) + 'm'
                    : age < 86400
                      ? Math.floor(age / 3600) + 'h'
                      : Math.floor(age / 86400) + 'd') + (zh ? ' 前' : ' ago');
            const ageHint = [
              issue,
              ageText,
              collectionMs != null ? (zh ? '采集耗时 ' : 'Collection ') + collectionMs + ' ms' : '',
            ]
              .filter(Boolean)
              .join(' · ');
            const updated =
              stale && ageText ? (zh ? '过期 · ' : 'Stale · ') + ageText : stamp ? formatSample(stamp) : '—';
            const uptime =
              snap && snap.uptime_secs != null ? t('mon.uptime') + ' ' + formatUptime(snap.uptime_secs) : '';
            return (
              <tr
                key={host.id}
                className="mon-server"
                data-state={state}
                data-stale={!!stale}
                onClick={(e) => {
                  if (!(e.target as Element).closest('button') && !window.getSelection()?.toString())
                    onOpen(host.id);
                }}
              >
                <th scope="row" className="fleet-name">
                  <button
                    type="button"
                    className="fleet-identity"
                    onClick={() => onOpen(host.id)}
                    aria-label={t('mon.viewDetail') + ' ' + name}
                    title={[name, address, issue || status, uptime].filter(Boolean).join(' · ')}
                  >
                    <i aria-hidden="true" />
                    <span>
                      <strong>{name}</strong>
                      <small>{address}</small>
                    </span>
                  </button>
                </th>
                <td
                  className="fleet-meter fleet-cpu"
                  title={snap?.cpu_cores != null ? `${snap.cpu_cores} ${zh ? '核' : 'cores'}` : undefined}
                >
                  <small>CPU</small>
                  <Liquid label="CPU" color={theme.chartPrimary} value={value.cpu} />
                </td>
                <td
                  className="fleet-meter fleet-ram"
                  title={snap ? capacity(snap.mem_used_kb, snap.mem_total_kb) : undefined}
                >
                  <small>{zh ? '内存' : 'RAM'}</small>
                  <Liquid label="RAM" color={theme.chartSecondary} value={value.ram} />
                </td>
                <td className="fleet-meter fleet-disk" title={zh ? '最高挂载使用率' : 'Peak mount usage'}>
                  <small>{zh ? '磁盘' : 'Disk'}</small>
                  <Liquid label="Disk" color="#49b8fa" value={value.disk} />
                </td>
                <td
                  className="fleet-load"
                  title={zh ? '最近 1、5、15 分钟平均负载' : 'Load over 1, 5 and 15 minutes'}
                >
                  <small>{zh ? '负载' : 'Load'}</small>
                  <strong>{value.load?.toFixed(2) ?? '—'}</strong>
                  <span>
                    {snap?.load5?.toFixed(2) ?? '—'} · {snap?.load15?.toFixed(2) ?? '—'}
                  </span>
                </td>
                <td className="fleet-net">
                  <span>
                    <ArrowDown aria-label={zh ? '下载' : 'Download'} />
                    {formatRate(snap?.net_rx_bps ?? null)}
                  </span>
                  <span>
                    <ArrowUp aria-label={zh ? '上传' : 'Upload'} />
                    {formatRate(snap?.net_tx_bps ?? null)}
                  </span>
                </td>
                <td className="fleet-containers">
                  <button
                    type="button"
                    className="fleet-container-link"
                    aria-pressed={selected === host.id}
                    onClick={() => onContainers(host.id)}
                    aria-label={(zh ? '容器趋势 ' : 'Container usage ') + name}
                    title={
                      snap?.docker_error ||
                      (zh ? '运行中 / 全部 · 查看容器趋势' : 'Running / total · Container usage')
                    }
                  >
                    <Box size={14} />
                    {value.containers == null ? (
                      snap?.docker_available === false ? (
                        dockerState(snap.docker_status, zh)
                      ) : (
                        '—'
                      )
                    ) : (
                      <>
                        {value.containers}
                        <span>/{snap?.containers.length}</span>
                      </>
                    )}
                  </button>
                </td>
                <td className="fleet-time" title={ageHint || uptime}>
                  <strong>{status}</strong>
                  <time dateTime={stamp} title={stamp ? new Date(stamp).toLocaleString() : undefined}>
                    {updated}
                  </time>
                  {issue && <small className="fleet-reason">{issue}</small>}
                </td>
                <td className="fleet-tools">
                  <div>
                    <button
                      type="button"
                      className="mon-icon-btn"
                      aria-label={zh ? `连接终端 ${name}` : `Open terminal ${name}`}
                      title={t('nav.terminal')}
                      onClick={() => onTerminal(host)}
                    >
                      <Terminal size={16} />
                    </button>
                    <button
                      type="button"
                      className="mon-icon-btn"
                      aria-label={zh ? `排查 ${name}` : `Diagnose ${name}`}
                      title={zh ? 'AI 排查' : 'Diagnose'}
                      onClick={() =>
                        onDiagnose(
                          host.id,
                          issue || (zh ? '资源与服务健康度' : 'Resource and service health'),
                        )
                      }
                    >
                      <Sparkles size={16} />
                    </button>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {!visible.length && (
        <div className="mon-empty">
          {zh ? '没有匹配的主机' : 'No matching hosts'}
          <button
            onClick={() => {
              setSearch('');
              setOnlyProblems(false);
            }}
          >
            {zh ? '清除筛选' : 'Clear filters'}
          </button>
        </div>
      )}
    </section>
  );
}
