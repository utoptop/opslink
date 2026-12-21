import { useEffect, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight, X } from 'lucide-react';
import { ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatRate, formatSample } from './monitorFormat';
import type { HostDto } from '../types';

const metrics = ['cpu', 'ram', 'disk', 'rx', 'tx', 'containers'] as const;
type Name = (typeof metrics)[number];
type Item = Record<Name, number | null> & { sampled_at: string; source: 'raw' | 'archive' };
type Stats = { min: number | null; avg: number | null; max: number | null; count: number };
type Result = {
  items: Item[];
  aggregates: Record<Name, Stats>;
  next_cursor: string | null;
  representative_samples: number;
  from: string;
  to: string;
};
type Window = { range: string } | { from: string; to: string };
function localTime(stamp: number) {
  const d = new Date(stamp);
  return new Date(stamp - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
const display = (name: Name, n: number | null) => {
  if (n == null || !Number.isFinite(n)) return '—';
  if (name === 'rx' || name === 'tx') return formatRate(n);
  return Number(n.toFixed(2)) + (name === 'containers' ? '' : '%');
};

export default function MetricSummary({
  host,
  offset,
  close,
}: {
  host: HostDto;
  offset: number;
  close: () => void;
}) {
  const dlg = useRef<HTMLDialogElement>(null);
  const zh = useI18n().locale === 'zh';
  const t = (a: string, b: string) => (zh ? a : b);
  const title = t('历史统计', 'Metric history');
  const labels = {
    cpu: 'CPU',
    ram: t('内存', 'RAM'),
    disk: t('磁盘', 'Disk'),
    rx: t('接收', 'RX'),
    tx: t('发送', 'TX'),
    containers: t('运行容器', 'Running'),
  };
  const [now] = useState(() => Date.now() + offset);
  const [range, select] = useState('24h');
  const [span, setSpan] = useState<Window>({ range: '24h' });
  const [cursors, page] = useState<string[]>([]);
  const [data, set] = useState<Result>();
  const [error, fail] = useState('');
  const [busy, wait] = useState(true);
  useEffect(() => {
    const d = dlg.current!;
    d.showModal();
    return () => d.close();
  }, []);
  useEffect(() => {
    const c = new AbortController();
    wait(true);
    set(undefined);
    fail('');
    // Freeze the original response bounds for a stable first page on Back.
    const q = new URLSearchParams(cursors.length ? { cursor: cursors.at(-1)! } : span);
    q.set('limit', '50');
    request<Result>('/hosts/' + encodeURIComponent(host.id) + '/metrics/summary?' + q, {
      signal: AbortSignal.any([c.signal, AbortSignal.timeout(15000)]),
    })
      .then((res) => {
        if (!c.signal.aborted) set(res);
      })
      .catch((err) => {
        if (!c.signal.aborted)
          fail(
            err instanceof ApiError
              ? err.message
              : t('历史查询超时或网络中断', 'History query timed out or was interrupted'),
          );
      })
      .finally(() => {
        if (!c.signal.aborted) wait(false);
      });
    return () => c.abort();
  }, [host.id, span, cursors]);
  function submit(form: FormData) {
    if (range !== 'custom') setSpan({ range });
    else {
      const from = Date.parse(String(form.get('from'))),
        to = Date.parse(String(form.get('to')));
      if (
        !Number.isFinite(from) ||
        !Number.isFinite(to) ||
        from >= to ||
        to > Date.now() + offset ||
        from < Date.now() + offset - 30 * 86400000 - 60000 ||
        to - from > 30 * 86400000
      ) {
        fail(t('请选择最近 30 天内的有效起止时间。', 'Choose a valid time window within the past 30 days.'));
        return;
      }
      setSpan({ from: new Date(from).toISOString(), to: new Date(to).toISOString() });
    }
    page([]);
  }
  return (
    <dialog className="mon-policy mon-summary" aria-label={title} ref={dlg} onCancel={close}>
      <header>
        <h3>
          {host.name} · {title}
        </h3>
        <button className="mon-btn" onClick={close} aria-label={t('关闭', 'Close')}>
          <X />
        </button>
      </header>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit(new FormData(e.currentTarget));
        }}
      >
        <select
          className="mon-select"
          aria-label={t('查询范围', 'Summary window')}
          value={range}
          onChange={(e) => select(e.target.value)}
        >
          {['1h', '24h', '7d', '30d'].map((x) => (
            <option value={x} key={x}>
              {x}
            </option>
          ))}
          <option value="custom">{t('自定义时间', 'Custom range')}</option>
        </select>
        {range === 'custom' && (
          <>
            <input
              type="datetime-local"
              required
              name="from"
              aria-label={t('开始时间', 'From')}
              defaultValue={localTime(now - 3600000)}
            />
            <input
              type="datetime-local"
              required
              name="to"
              aria-label={t('结束时间', 'To')}
              defaultValue={localTime(now)}
            />
          </>
        )}
        <button className="mon-btn mon-accent" disabled={busy}>
          {t('查询', 'Query')}
        </button>
      </form>
      {busy && <p role="status">{t('读取历史…', 'Loading history…')}</p>}
      {error && (
        <p role="alert" className="mon-error">
          {error}
        </p>
      )}
      {data && (
        <>
          <p>
            {new Date(data.from).toLocaleString()} – {new Date(data.to).toLocaleString()} ·{' '}
            {t('本地时间', 'Local time')}
          </p>
          {data.representative_samples > 0 && (
            <p>
              {t(
                '部分时段仅有归档快照，峰值可能偏低。',
                'Only snapshots exist for some periods. Peaks may be understated.',
              )}{' '}
              · {data.representative_samples}
            </p>
          )}
          <div className="mon-summary-grid">
            <table>
              <thead>
                <tr>
                  <th>{t('指标', 'Metric')}</th>
                  <th>{t('最小', 'Min')}</th>
                  <th>{t('平均', 'Avg')}</th>
                  <th>{t('最大', 'Max')}</th>
                  <th>{t('样本', 'Count')}</th>
                </tr>
              </thead>
              <tbody>
                {metrics.map((m) => {
                  const v = data.aggregates[m];
                  return (
                    <tr key={m}>
                      <th scope="row">{labels[m]}</th>
                      <td>{display(m, v.min)}</td>
                      <td>{display(m, v.avg)}</td>
                      <td>{display(m, v.max)}</td>
                      <td>{v.count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {data.items.length ? (
            <div className="mon-summary-grid mon-points">
              <table>
                <thead>
                  <tr>
                    <th>{t('采集时间', 'Sample time')}</th>
                    {metrics.map((m) => (
                      <th key={m}>{labels[m]}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((row, i) => (
                    <tr key={i}>
                      <th scope="row">
                        <time dateTime={row.sampled_at}>{formatSample(row.sampled_at)}</time>
                        {row.source === 'archive' && <small> · {t('归档', 'Archived')}</small>}
                      </th>
                      {metrics.map((m) => (
                        <td key={m}>{display(m, row[m])}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p>{t('此范围没有可用明细。', 'No detail samples in this window.')}</p>
          )}
          <footer>
            <button className="mon-btn" disabled={!cursors.length} onClick={() => page(cursors.slice(0, -1))}>
              <ChevronLeft />
              {t('上一页', 'Previous')}
            </button>
            <span>{cursors.length + 1}</span>
            <button
              className="mon-btn"
              disabled={!data.next_cursor}
              onClick={() => {
                if (!data.next_cursor) return;
                setSpan({ from: data.from, to: data.to });
                page([...cursors, data.next_cursor]);
              }}
            >
              {t('下一页', 'Next')}
              <ChevronRight />
            </button>
          </footer>
        </>
      )}
    </dialog>
  );
}
