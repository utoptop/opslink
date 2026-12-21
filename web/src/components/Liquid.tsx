import type { CSSProperties } from 'react';
export function Liquid({
  value,
  label,
  color,
}: {
  value?: number | null;
  label: string;
  color?: string;
}) {
  const known = value != null && Number.isFinite(value);
  const n = known ? Math.min(100, Math.max(0, value)) : 0;
  const tint =
    n >= 90
      ? '#fb7585'
      : n >= 80
        ? '#f4b65f'
        : color
          ? color
          : label === 'RAM'
            ? '#948dff'
            : label === 'CPU'
              ? '#2ad4ae'
              : '#49b8fa';
  return (
    <div
      className="liquid"
      style={{ '--liquid': tint, '--fill': n + '%' } as CSSProperties}
      aria-label={label + ' ' + (known ? n.toFixed(1) + '%' : '—')}
    >
      <div className="water" hidden={!known || n === 0}>
        <svg viewBox="0 0 200 10" preserveAspectRatio="none">
          <path d="M0 5Q25 -4 50 5T100 5T150 5T200 5V10H0Z" />
        </svg>
      </div>
      <span>{label}</span>
      <b>{known ? n.toFixed(1) + '%' : '—'}</b>
    </div>
  );
}
