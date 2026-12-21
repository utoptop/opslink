import './dockerUsage.css';
import { memo, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ArrowDownWideNarrow, Search, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import type { FleetHostHistory, HostDto } from '../types';
import { alignHosts, amount, bandPath, stackSeries, type Series } from './dockerSeries';
import { ContainerHint } from './ContainerHint';

interface Props {
  hostsHistory: FleetHostHistory[];
  selectedServerFilter: string | null;
  onSelectServerFilter: (hostId: string) => void;
  hosts?: HostDto[];
  rangeLabel: string;
}

function usePlotBounds(visible: boolean) {
  const ref = useRef<HTMLDivElement>(null);
  const [size, set] = useState({ w: 900, h: 258 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width && height) set({ w: width, h: height });
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [visible]);
  return { ref, ...size };
}

function labelDate(stamp: number, days: boolean, seconds: boolean) {
  const date = new Date(stamp);
  const two = (v: number) => String(v).padStart(2, '0');
  if (days) return two(date.getMonth() + 1) + '/' + two(date.getDate());
  return two(date.getHours()) + ':' + two(date.getMinutes()) + (seconds ? ':' + two(date.getSeconds()) : '');
}

function axisLabel(n: number, cpu: boolean) {
  if (n === 0) return cpu ? '0%' : '0 B';
  const unit = cpu ? '%' : n >= 1024 ? ' GiB' : n >= 1 ? ' MiB' : n >= 1 / 1024 ? ' KiB' : ' B';
  const value = cpu ? n : n >= 1024 ? n / 1024 : n >= 1 ? n : n >= 1 / 1024 ? n * 1024 : n * 1048576;
  return +value.toPrecision(3) + unit;
}

// Selection changes only redraw the cursor. Large historical paths are memoised.
const Bands = memo(function Bands({
  stack,
  xs,
  h,
}: {
  stack: ReturnType<typeof stackSeries>;
  xs: number[];
  h: number;
}) {
  const id = useId().replace(/\W/g, '');
  const y = (v: number) => h - (v / stack.ceiling) * h;
  return (
    <>
      {stack.layers.map(({ row, top, bottom }, i) => {
        const gradient = 'band' + id + '-' + i;
        const hi = top.map(y),
          lo = bottom.map(y);
        return (
          <g key={row.key} data-band={row.key}>
            <defs>
              <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
                <stop stopColor={row.color} stopOpacity={0.53} />
                <stop offset="100%" stopColor={row.color} stopOpacity={0.26} />
              </linearGradient>
            </defs>
            {stack.segments.map((segment) => {
              if (segment.length === 1) {
                const k = segment[0];
                return row.values[k] == null ? null : (
                  <line
                    key={k}
                    x1={xs[k]}
                    x2={xs[k]}
                    y1={lo[k]}
                    y2={hi[k]}
                    stroke={row.color}
                    strokeWidth={3}
                    strokeLinecap="round"
                  />
                );
              }
              if (!segment.some((k) => row.values[k] != null)) return null;
              const edge = bandPath(segment, xs, hi, 'M');
              const fill = edge + bandPath(segment.slice().reverse(), xs, lo, 'L') + 'Z';
              return (
                <g key={segment[0]}>
                  <path d={fill} fill={'url(#' + gradient + ')'} />
                  <path d={edge} stroke={row.color} strokeWidth={1.55} strokeLinejoin="round" fill="none" />
                </g>
              );
            })}
          </g>
        );
      })}
    </>
  );
});

function UsagePlot({
  rows,
  stamps,
  cpu,
  zh,
}: {
  rows: Series[];
  stamps: number[];
  cpu: boolean;
  zh: boolean;
}) {
  const chart = useRef<SVGSVGElement>(null);
  const [hover, setHover] = useState<number | null>(null);
  const [pin, setPin] = useState<number | null>(null);
  const stack = useMemo(() => stackSeries(rows, stamps), [rows, stamps]);
  const { ref, w, h } = usePlotBounds(stack.segments.length > 0);
  const span = stamps.at(-1)! - stamps[0];
  const xs = useMemo(
    () => stamps.map((t) => (span ? (w * (t - stamps[0])) / span : w / 2)),
    [stamps, span, w],
  );
  // A newly enrolled host may have only minutes of data in a much longer range.
  const tickUnit = span >= 172800000 ? 86400000 : span < 240000 ? 1000 : 60000;
  const timeTicks =
    span > 0
      ? Math.min(
          12,
          Math.max(1, Math.floor(span / tickUnit)),
          Math.max(2, Math.floor(w / (tickUnit === 1000 ? 96 : 82))),
        )
      : 0;
  const frozen = pin == null ? -1 : stamps.indexOf(pin);
  const active = frozen >= 0 ? frozen : hover == null ? -1 : Math.min(hover, stamps.length - 1);
  const selected = active >= 0 && stack.available[active];
  const at = (clientX: number) => {
    const box = chart.current!.getBoundingClientRect();
    const target = ((clientX - box.left) * w) / box.width;
    let a = 0,
      b = xs.length - 1;
    while (a < b) {
      const m = (a + b) >> 1;
      if (xs[m] < target) a = m + 1;
      else b = m;
    }
    return a && target - xs[a - 1] < xs[a] - target ? a - 1 : a;
  };
  const reset = () => {
    setPin(null);
    setHover(null);
  };
  const readings = useMemo(
    () =>
      selected
        ? rows.map((row) => ({
            label: row.label,
            color: row.color,
            value: amount(row.values[active], cpu),
          }))
        : [],
    [selected, rows, active, cpu],
  );
  if (!stack.segments.length)
    return <div className="mon-empty">{zh ? '此时间段没有可用读数' : 'No measurements in this range'}</div>;
  return (
    <div className="container-trend">
      <div
        className="du-frame"
        tabIndex={0}
        aria-label={
          zh
            ? '容器用量趋势，方向键查看采样，回车固定，Esc 取消'
            : 'Container usage. Arrow keys to inspect, Enter to pin, Escape to dismiss'
        }
        onBlur={reset}
        onKeyDown={(e) => {
          if (e.key === 'Escape') reset();
          if (e.key === 'Enter') {
            e.preventDefault();
            if (frozen >= 0) reset();
            else setPin(stamps[active < 0 ? stamps.length - 1 : active]);
          }
          if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) {
            e.preventDefault();
            const current = active < 0 ? stamps.length - 1 : active;
            const n =
              e.key === 'Home'
                ? 0
                : e.key === 'End'
                  ? stamps.length - 1
                  : current + (e.key === 'ArrowLeft' ? -1 : 1);
            setHover(Math.max(0, Math.min(n, stamps.length - 1)));
            setPin(null);
          }
        }}
      >
        <div className="du-plot" ref={ref}>
          {[0, 1, 2, 3, 4].map((n) => (
            <div className="du-grid" key={n} style={{ bottom: n * 25 + '%' }}>
              <span>{axisLabel((stack.ceiling * n) / 4, cpu)}</span>
            </div>
          ))}
          <svg
            className="cursor-crosshair"
            ref={chart}
            viewBox={'0 0 ' + w + ' ' + h}
            preserveAspectRatio="none"
            onPointerMove={(e) => {
              if (frozen < 0 && e.pointerType !== 'touch') setHover(at(e.clientX));
            }}
            onPointerLeave={() => setHover(null)}
            onClick={(e) => {
              if (frozen >= 0) {
                reset();
                return;
              }
              ref.current?.parentElement?.focus({ preventScroll: true });
              const n = at(e.clientX);
              setPin(stamps[n]);
              setHover(n);
            }}
          >
            <Bands xs={xs} h={h} stack={stack} />
            {selected && (
              <line
                x1={xs[active]}
                x2={xs[active]}
                y1={0}
                y2={h}
                stroke="var(--text-primary)"
                strokeOpacity=".55"
                strokeDasharray="3 3"
              />
            )}
            {selected &&
              stack.layers.map(
                ({ top, row }) =>
                  row.values[active] != null && (
                    <circle
                      key={row.key}
                      cx={xs[active]}
                      cy={h - (h * top[active]) / stack.ceiling}
                      fill={row.color}
                      r={rows.length > 26 ? 2.65 : 4.2}
                      stroke="var(--mon-surface)"
                      strokeWidth={1.2}
                    />
                  ),
              )}
          </svg>
          <div className="chart-legend du-time">
            {Array.from({ length: timeTicks + 1 }, (_, j) => {
              const f = timeTicks ? j / timeTicks : 0.5;
              const t = stamps[0] + span * f;
              return (
                <span key={j} style={{ left: f * 100 + '%', transform: 'translateX(' + -100 * f + '%)' }}>
                  {labelDate(t, tickUnit === 86400000, tickUnit === 1000)}
                </span>
              );
            })}
          </div>
          {selected && (
            <ContainerHint
              anchor={chart}
              at={xs[active] / w}
              items={readings}
              stamp={stamps[active]}
              total={amount(stack.totals[active], cpu)}
              pinned={frozen >= 0}
              zh={zh}
            />
          )}
        </div>
      </div>
    </div>
  );
}

export const DockerMemoryChartsPanel = memo(function DockerMemoryChartsPanel({
  hostsHistory,
  selectedServerFilter,
  onSelectServerFilter,
  hosts,
  rangeLabel,
}: Props) {
  const { locale, t } = useI18n(),
    zh = locale === 'zh';
  const [cpu, setCpu] = useState(false);
  const [query, setQuery] = useState('');
  const [focus, setFocus] = useState('');
  const [rank, setRank] = useState(false);
  const scope = selectedServerFilter;
  const { rows, stamps } = useMemo(
    () =>
      alignHosts(
        hostsHistory.filter((h) => h.host_id === scope),
        cpu,
      ),
    [hostsHistory, scope, cpu],
  );
  const filtered = useMemo(() => {
    const search = query.trim().toLocaleLowerCase();
    return rows.filter((r) => !search || (r.label + ' ' + r.id).toLocaleLowerCase().includes(search));
  }, [rows, query]);
  const focused = filtered.find((r) => r.key === focus);
  const series = useMemo(() => (focused ? [focused] : filtered), [filtered, focused]);
  const rankings = useMemo(
    () =>
      filtered
        .slice()
        .sort(
          (a, b) =>
            Number(a.last !== stamps.length - 1) - Number(b.last !== stamps.length - 1) ||
            (b.values[b.last] ?? -1) - (a.values[a.last] ?? -1),
        ),
    [filtered, stamps],
  );
  const totals = useMemo(
    () =>
      stamps.map((_, i) => {
        let value: number | null = null;
        for (const row of series) if (row.values[i] != null) value = (value ?? 0) + row.values[i]!;
        return value;
      }),
    [series, stamps],
  );
  const peak = totals.reduce<number | null>((n, v) => (v == null ? n : Math.max(n ?? 0, v)), null);
  const last = totals.at(-1) ?? null;
  const formatTime = (time: number) =>
    new Date(time).toLocaleString(zh ? 'zh-CN' : 'en-GB', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
  return (
    <div className="mon-card du-card">
      <div className="du-head">
        <div className="du-title">
          <h3>
            {cpu
              ? zh
                ? 'Docker CPU 使用'
                : 'Docker CPU usage'
              : zh
                ? 'Docker 内存使用'
                : 'Docker memory usage'}
          </h3>
          <p>
            {zh ? '容器' + (cpu ? ' CPU 使用率' : '内存使用量') : 'Container ' + (cpu ? 'CPU' : 'memory')}
            <i />
            {rangeLabel}
            <i />
            {series.length}
            {zh ? ' 个容器' : ' containers'}
          </p>
        </div>
        <div className="mon-controls du-actions">
          {hosts && hosts.length > 1 && (
            <select
              className="mon-select"
              aria-label={zh ? '按主机筛选容器' : 'Filter containers by host'}
              value={scope ?? ''}
              onChange={(e) => {
                setFocus('');
                setQuery('');
                onSelectServerFilter(e.target.value);
              }}
            >
              {hosts.map((h) => (
                <option value={h.id} key={h.id}>
                  {h.name}
                </option>
              ))}
            </select>
          )}
          <div className="mon-choices" role="group" aria-label={zh ? '容器指标' : 'Container metrics'}>
            <button type="button" aria-pressed={!cpu} onClick={() => setCpu(false)}>
              {zh ? '内存' : 'RAM'}
            </button>
            <button type="button" aria-pressed={cpu} onClick={() => setCpu(true)}>
              CPU
            </button>
          </div>
          <button
            className="mon-btn du-rank"
            type="button"
            aria-pressed={rank}
            onClick={() => setRank(!rank)}
          >
            <ArrowDownWideNarrow />
            {zh ? '排行' : 'Ranking'}
          </button>
          <label className="mon-search du-filter">
            <Search size={15} />
            <input
              type="search"
              placeholder={zh ? '过滤容器…' : 'Filter…'}
              aria-label={zh ? '筛选容器' : 'Filter containers'}
              value={query}
              onChange={(e) => {
                setFocus('');
                setQuery(e.target.value);
              }}
            />
          </label>
        </div>
      </div>
      {!series.length ? (
        <div className="mon-empty">
          {query.trim() ? (zh ? '没有匹配的容器' : 'No matching containers') : t('mon.noDockerMemData')}
        </div>
      ) : (
        <>
          <div className="du-readout">
            <span>
              {zh ? '最新合计' : 'Latest total'} <b>{amount(last, cpu)}</b>
            </span>
            <span>
              {zh ? '采样峰值' : 'Sample peak'} <b>{amount(peak, cpu)}</b>
            </span>
            {focused && (
              <button className="mon-btn" onClick={() => setFocus('')}>
                <span>{focused.label}</span>
                <X />
              </button>
            )}
            <time>
              {formatTime(stamps[0])} – {formatTime(stamps.at(-1)!)}
            </time>
          </div>
          <div className={'du-body' + (rank ? ' has-rank' : '')}>
            {rank && (
              <div className="container-list">
                {rankings.map((r) => (
                  <button
                    key={r.key}
                    title={r.label}
                    aria-pressed={r.key === focus}
                    onClick={() => setFocus(r.key === focus ? '' : r.key)}
                  >
                    <i style={{ backgroundColor: r.color }} />
                    <span>
                      {r.label}
                      {r.last !== stamps.length - 1 && <small>{zh ? ' · 历史' : ' · prior'}</small>}
                    </span>
                    <b>{amount(r.values[r.last], cpu)}</b>
                  </button>
                ))}
              </div>
            )}
            <UsagePlot
              key={[scope, cpu, rangeLabel, query, focus].join(':')}
              rows={series}
              stamps={stamps}
              cpu={cpu}
              zh={zh}
            />
          </div>
        </>
      )}
    </div>
  );
});
