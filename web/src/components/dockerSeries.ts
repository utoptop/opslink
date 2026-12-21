import type { FleetHostHistory } from '../types';

// A stable position in the stack has one colour, even while the list is filtered.
const palette = [
  '#ff656c',
  '#fca549',
  '#cbd947',
  '#79d55f',
  '#37d39e',
  '#28c8ce',
  '#42b2f6',
  '#6487ff',
  '#9974fa',
  '#cc68f2',
  '#ef69b1',
  '#ff8686',
];

export type Series = {
  key: string;
  label: string;
  id: string;
  values: (number | null)[];
  last: number;
  weight: number;
  color: string;
};

export function amount(n: number | null, cpu: boolean, precision = 2) {
  if (n == null || !Number.isFinite(n)) return '—';
  if (cpu) return n > 0 && n < 0.01 ? '<0.01%' : n.toFixed(precision) + '%';
  if (n === 0) return '0 B';
  if (n < 1 / 1024) return Math.max(1, Math.round(n * 1048576)) + ' B';
  if (n < 1) return (n * 1024).toFixed(precision) + ' KiB';
  if (n >= 1024) return (n / 1024).toFixed(precision) + ' GiB';
  return n.toFixed(precision) + ' MiB';
}

function cadence(times: number[]) {
  const diffs = [];
  for (let i = 1; i < times.length; i++) if (times[i] > times[i - 1]) diffs.push(times[i] - times[i - 1]);
  return diffs.sort((a, b) => a - b)[Math.floor((diffs.length - 1) / 2)] ?? 0;
}

// Group slightly offset samples from separate polling clocks. Each host contributes
// at most one snapshot per column. Never carry its values across an outage.
export function alignHosts(hosts: FleetHostHistory[], cpu: boolean) {
  const active = hosts
    .map((host) => {
      const points = host.points
        .map((p) => ({ time: Date.parse(p.sampled_at), containers: p.containers }))
        .filter((p) => Number.isFinite(p.time))
        .sort((a, b) => a.time - b.time);
      return { host, points };
    })
    .filter(({ points }) => points.some((p) => p.containers.length > 0));
  const frames = active
    .flatMap(({ host, points }) => points.map((p) => ({ ...p, host })))
    .sort((a, b) => a.time - b.time);
  const rates = active.map(({ points }) => cadence(points.map((p) => p.time))).filter((n) => n > 0);
  const tolerance = rates.length ? Math.min(3600000, Math.min(...rates) * 0.55) : 5000;
  const stamps: number[] = [];
  let first = 0;
  const used = new Set<string>();
  const entries = new Map<string, Series>();
  const multi = active.length > 1;
  for (const frame of frames) {
    if (!stamps.length || frame.time - first > tolerance || used.has(frame.host.host_id)) {
      if (frame.time !== stamps.at(-1)) stamps.push(frame.time);
      used.clear();
      first = frame.time;
    }
    used.add(frame.host.host_id);
    const index = stamps.length - 1;
    stamps[index] = frame.time;
    for (const c of frame.containers) {
      const key = frame.host.host_id + ':' + (c.id || c.name);
      let row = entries.get(key);
      if (!row) {
        row = { key, label: '', id: c.id, values: [], last: index, weight: 0, color: '' };
        entries.set(key, row);
      }
      row.label = (multi ? frame.host.name + '/' : '') + c.name;
      row.last = index;
      const raw = cpu ? c.cpu_percent : c.mem_mib;
      const n = raw != null && Number.isFinite(raw) && raw >= 0 ? raw : null;
      row.values[index] = n;
      row.weight += n ?? 0;
    }
  }
  const rows = [...entries.values()].sort((a, b) => b.weight - a.weight || a.key.localeCompare(b.key));
  rows.forEach((r, i) => {
    r.color = palette[i] ?? `hsl(${Math.round((i * 137.508) % 360)} 77% 66%)`;
    r.values = Array.from({ length: stamps.length }, (_, j) => r.values[j] ?? null);
  });
  return { rows, stamps };
}

export function stackSeries(rows: Series[], stamps: number[]) {
  const totals = stamps.map(() => 0);
  const available = stamps.map(() => false);
  // Stack the largest series on top so the chips and their boundaries read top to bottom.
  const layers = rows
    .slice()
    .reverse()
    .map((row) => {
      const bottom = totals.slice();
      const top = row.values.map((v, i) => {
        if (v != null) {
          totals[i] += v;
          available[i] = true;
        }
        return totals[i];
      });
      return { row, top, bottom };
    });
  const peak = totals.reduce((n, v) => Math.max(n, v), 0);
  const stride = 10 ** Math.floor(Math.log10((peak || 1) / 4));
  const step =
    ([1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 7, 8, 10].find((v) => v * stride * 4 >= peak) ?? 10) * stride;
  const ceiling = peak > 0 ? step * 4 : 1;
  const gap = Math.min(12 * 3600000, Math.max(60000, cadence(stamps) * 3.25));
  const segments: number[][] = [];
  stamps.forEach((t, i) => {
    if (!available[i]) return;
    if (!i || !available[i - 1] || t - stamps[i - 1] > gap) segments.push([]);
    segments.at(-1)!.push(i);
  });
  return { totals, layers, available, peak, ceiling, segments };
}

// For every band the two edges use identical, monotone x controls. Adjacent
// bands meet exactly, including around a zero sample or a newly started container.
export function bandPath(index: number[], xs: number[], ys: number[], move: string) {
  let d = move + xs[index[0]].toFixed(2) + ' ' + ys[index[0]].toFixed(2);
  for (let j = 1; j < index.length; j++) {
    const a = index[j - 1],
      b = index[j];
    const x = xs[b].toFixed(2),
      y = ys[b].toFixed(2);
    if (Math.abs(xs[b] - xs[a]) < 6) {
      d += 'L' + x + ' ' + y;
    } else {
      const bend = (xs[b] - xs[a]) * 0.29;
      d +=
        'C' +
        (xs[a] + bend).toFixed(2) +
        ' ' +
        ys[a].toFixed(2) +
        ' ' +
        (xs[b] - bend).toFixed(2) +
        ' ' +
        y +
        ' ' +
        x +
        ' ' +
        y;
    }
  }
  return d;
}
