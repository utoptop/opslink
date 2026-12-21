import { useId, useRef, useState } from 'react';
import { useI18n } from '../lib/i18n';

interface Series {
  label: string;
  timestamps?: string[];
  color: string;
  values: (number | null)[];
}
interface Props {
  axis?: boolean;
  compact?: boolean;
  series: Series[];
  maxValue?: number;
  height?: number;
  unit?: string;
  timeLabels?: [string, string];
  timestamps?: string[];
}

export function SparkChart({
  series,
  compact = false,
  axis = false,
  maxValue,
  height = 110,
  unit = '',
  timeLabels,
  timestamps,
}: Props) {
  const { locale } = useI18n();
  const chart = useRef<SVGSVGElement>(null);
  const [hover, setHover] = useState<number | null>(null);
  const reset = () => {
    setHover(null);
  };
  const id = 'fill' + useId().replace(/\W/g, '');
  const values = series.flatMap((s) => s.values).filter((v): v is number => v !== null && Number.isFinite(v));
  const peak = values.reduce((n, v) => Math.max(n, v), 0);
  const top = maxValue ?? (peak > 0 ? peak * 1.1 : 1);
  // Host samples have independent timestamps on one time axis.
  const grids = new Map<string[], number[]>();
  const times = series.map((s) => {
    const source = s.timestamps ?? timestamps;
    if (!source) return [];
    if (!grids.has(source)) grids.set(source, source.map(Date.parse));
    return grids.get(source)!;
  });
  const stamps = [...new Set([...grids.values()].flat())].filter(Number.isFinite).sort((a, b) => a - b);
  const count = stamps.length || series.reduce((n, s) => Math.max(n, s.values.length), 0);
  const dt = stamps[count - 1] - stamps[0];
  const x = (i: number, grid = stamps) =>
    6 + 388 * (dt > 0 ? (grid[i] - stamps[0]) / dt : count === 1 ? 0.5 : i / (count - 1));
  const nearest = (grid: number[], index: number) => {
    if (!grid.length) return index;
    let lo = 0,
      hi = grid.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (grid[mid] < stamps[index]) lo = mid + 1;
      else hi = mid;
    }
    if (lo && stamps[index] - grid[lo - 1] < grid[lo] - stamps[index]) lo--;
    if (Math.abs(grid[lo] - stamps[index]) > Math.max(5000, (dt / Math.max(1, grid.length - 1)) * 0.55))
      return -1;
    return lo;
  };
  const y = (v: number) => height - 6 - (height - 12) * Math.min(1, Math.max(0, v / top));
  const selected = count === 0 || hover === null ? null : Math.min(count - 1, hover);
  const labels =
    timeLabels ??
    (stamps.length > 1
      ? [new Date(stamps[0]).toLocaleTimeString(), new Date(stamps.at(-1)!).toLocaleTimeString()]
      : undefined);
  const fmt = (n: number) => n.toLocaleString(undefined, { maximumFractionDigits: 2 });
  const display = (n: number) => fmt(n) + unit;
  const readings =
    selected === null
      ? []
      : series.map((s, i) => {
          const value = s.values[nearest(times[i], selected)];
          return { label: s.label, color: s.color, value: value == null ? '—' : display(value) };
        });
  if (!values.length)
    return compact ? null : (
      <div className="grid place-items-center text-xs text-muted" style={{ height }}>
        {locale === 'zh' ? '暂无采样数据' : 'No samples yet'}
      </div>
    );
  return (
    <div
      className={
        compact ? 'relative w-full mon-spark' : axis ? 'relative w-full mon-axis' : 'relative w-full'
      }
      tabIndex={0}
      aria-label={series.map((s) => s.label).join(', ')}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget)) reset();
      }}
      onPointerLeave={() => {
        setHover(null);
      }}
      onKeyDown={(e) => {
        if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
          e.preventDefault();
          setHover(
            Math.max(0, Math.min(count - 1, (selected ?? count - 1) + (e.key === 'ArrowLeft' ? -1 : 1))),
          );
        }
        if (e.key === 'Escape') reset();
      }}
    >
      {axis && (
        <div className="mon-scale" aria-hidden="true" style={{ height }}>
          {[top, top * 0.5, 0].map((v, i) => (
            <span key={i}>
              {v.toLocaleString(undefined, { notation: 'compact', maximumSignificantDigits: 3 })}
              {unit === '%' ? '%' : ''}
            </span>
          ))}
        </div>
      )}
      <svg
        ref={chart}
        viewBox={'0 0 400 ' + height}
        preserveAspectRatio="none"
        className="w-full overflow-visible cursor-crosshair"
        style={{ height }}
        onPointerMove={(e) => {
          const box = e.currentTarget.getBoundingClientRect();
          const px = (400 * (e.clientX - box.left)) / box.width;
          let nearest = 0;
          for (let i = 1; i < count; i++) if (Math.abs(x(i) - px) < Math.abs(x(nearest) - px)) nearest = i;
          setHover(nearest);
        }}
      >
        {!compact &&
          [0, 0.25, 0.5, 0.75, 1].map((f) => (
            <line
              key={f}
              x1="6"
              x2="394"
              y1={y(top * f)}
              y2={y(top * f)}
              stroke="var(--border-subtle)"
              strokeDasharray="3 4"
            />
          ))}
        {series.map((s, index) => {
          const cursor = selected == null ? -1 : nearest(times[index], selected);
          const at = (i: number) => x(i, times[index]);
          const runs: number[][] = [];
          let gap = true;
          s.values.forEach((v, i) => {
            if (v === null || !Number.isFinite(v)) {
              gap = true;
              return;
            }
            if (gap) runs.push([]);
            runs.at(-1)!.push(i);
            gap = false;
          });
          const fill = id + index;
          return (
            <g key={index}>
              <defs>
                <linearGradient id={fill} x2="0" y2="1">
                  <stop stopColor={s.color} stopOpacity=".28" />
                  <stop offset="100%" stopColor={s.color} stopOpacity=".01" />
                </linearGradient>
              </defs>
              {runs.map((run) => {
                const end = run.at(-1)!;
                const d =
                  'M' + run.map((i) => at(i).toFixed(1) + ',' + y(s.values[i]!).toFixed(1)).join(' L');
                return (
                  <g key={end}>
                    {series.length < 4 && (
                      <path d={d + ' V' + y(0) + ' H' + at(run[0]) + ' Z'} fill={'url(#' + fill + ')'} />
                    )}
                    <path
                      d={d}
                      stroke={s.color}
                      strokeWidth={compact ? 1.5 : 1.8}
                      fill="none"
                      vectorEffect="non-scaling-stroke"
                      strokeLinejoin="round"
                    />
                    {(!compact || run.length === 1) && (
                      <circle cx={at(end)} cy={y(s.values[end]!)} r="2.2" fill={s.color} />
                    )}
                  </g>
                );
              })}
              {selected !== null && s.values[cursor] != null && (
                <circle cx={at(cursor)} cy={y(s.values[cursor]!)} r="3.5" fill={s.color} />
              )}
            </g>
          );
        })}
        {selected !== null && (
          <line
            x1={x(selected)}
            x2={x(selected)}
            y1="0"
            y2={height}
            stroke="var(--text-muted)"
            strokeDasharray="3 2"
          />
        )}
      </svg>
      {selected !== null && (
        <div
          role="tooltip"
          className="chart-hint surface-modal"
          style={{ [x(selected) > 200 ? 'left' : 'right']: '3%' }}
        >
          {stamps[selected] != null && <b>{new Date(stamps[selected]).toLocaleString()}</b>}
          {readings.map((s, i) => (
            <div key={i}>
              <span style={{ color: s.color }}>{s.label}</span>
              <strong>{s.value}</strong>
            </div>
          ))}
        </div>
      )}
      {!compact && (
        <div className="chart-legend mt-2 flex flex-wrap justify-between gap-1 text-[11px] text-muted">
          {series.length > 1 &&
            series.map((s, i) => (
              <span key={i} className="inline-flex items-center max-w-36 gap-1">
                <i className="size-1.5 shrink-0 rounded-full" style={{ background: s.color }} />
                <span className="truncate">{s.label}</span>
              </span>
            ))}
          {labels && (
            <span className="tabular-nums">
              {labels[0]} – {labels[1]}
            </span>
          )}
          <span>
            {locale === 'zh' ? '峰值' : 'Peak'} {display(peak)}
          </span>
        </div>
      )}
    </div>
  );
}
