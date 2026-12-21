import { useEffect, useState } from 'react';
import { Bell, ChevronDown, Sparkles } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { api } from '../lib/api';
import type { FleetAlert } from '../types';

export interface Incident {
  id: number;
  host_id: string;
  host_name: string;
  severity: string;
  message: string;
  started_at: string;
  last_seen: string;
  resolved_at: string | null;
}

export function Incidents({
  hostId,
  current = [],
  refresh = 0,
  diagnose,
}: {
  hostId?: string;
  current?: FleetAlert[];
  refresh?: number;
  diagnose: (id: string, metric: string) => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const [data, setData] = useState<Incident[]>();
  const [error, setError] = useState(false);
  const [past, setPast] = useState(false);
  useEffect(() => {
    let disposed = false;
    let request = 0;
    const load = () => {
      if (document.hidden) return;
      const id = ++request;
      return api
        .incidents()
        .then((items) => {
          if (!disposed && id === request) {
            setData(items);
            setError(false);
          }
        })
        .catch(() => {
          if (!disposed && id === request) setError(true);
        });
    };
    void load();
    const timer = setInterval(() => void load(), 15000);
    document.addEventListener('visibilitychange', load);
    window.addEventListener('online', load);
    return () => {
      document.removeEventListener('visibilitychange', load);
      window.removeEventListener('online', load);
      disposed = true;
      clearInterval(timer);
    };
  }, [refresh]);
  const rows = (data || []).filter((r) => !hostId || r.host_id === hostId);
  // Active readings and persisted incidents can represent the same threshold.
  // Preserve the incident start time and use the latest snapshot value.
  type Row = FleetAlert & Partial<Incident>;
  const key = (r: Row) => r.host_id + '/' + r.message.split(' · ')[0];
  const active = new Map<string, Row>();
  for (const item of rows) if (!item.resolved_at) active.set(key(item), item);
  for (const item of current) active.set(key(item), { ...active.get(key(item)), ...item });
  const open = Array.from(active.values()).sort(
    (a, b) => Number(b.severity === 'critical') - Number(a.severity === 'critical'),
  );
  const shown: Row[] = past ? [...open, ...rows.filter((item) => item.resolved_at)] : open;
  return (
    <details className="incidents" data-level={open[0]?.severity ?? (error ? 'warning' : 'ok')}>
      <summary>
        <Bell size={16} />
        <strong>{zh ? '采集告警' : 'Alerts'}</strong>
        <b>{data || open.length ? open.length : '…'}</b>
        <span>
          {open.length
            ? open[0].host_name + ' · ' + open[0].message
            : !data
              ? ''
              : zh
                ? '暂无未恢复告警'
                : 'No open alerts'}
        </span>
        {error && <small>{zh ? '历史刷新失败' : 'History unavailable'}</small>}
        <ChevronDown size={16} className="ml-auto shrink-0" />
      </summary>
      <div className="mon-alerts">
        <label>
          <input type="checkbox" checked={past} onChange={(e) => setPast(e.target.checked)} />
          {zh ? '包含已恢复' : 'Include resolved'}
        </label>
        <div className="mon-incident-list">
          {shown.map((r, i) => (
            <div className="incident-row" key={r.id ?? 'sample' + i}>
              <span data-level={r.resolved_at ? 'ok' : r.severity}>
                {r.resolved_at
                  ? zh
                    ? '已恢复'
                    : 'Resolved'
                  : r.severity === 'critical'
                    ? zh
                      ? '严重'
                      : 'Critical'
                    : zh
                      ? '警告'
                      : 'Warning'}
              </span>
              <b>{r.host_name}</b>
              <span>{r.message}</span>
              <time>
                {r.started_at
                  ? new Date(r.started_at).toLocaleString() +
                    ' – ' +
                    (r.resolved_at ? new Date(r.resolved_at).toLocaleString() : zh ? '持续中' : 'Active')
                  : zh
                    ? '当前采样'
                    : 'Latest sample'}
              </time>
              <button
                type="button"
                onClick={() =>
                  diagnose(
                    r.host_id,
                    [r.message, r.started_at, r.resolved_at].filter(Boolean).join(' · '),
                  )
                }
              >
                <Sparkles size={14} />
                {zh ? 'AI 排查' : 'Diagnose'}
              </button>
            </div>
          ))}
          {!shown.length && (
            <p className="mon-empty">{zh ? '没有匹配的告警记录' : 'No matching records'}</p>
          )}
        </div>
      </div>
    </details>
  );
}
