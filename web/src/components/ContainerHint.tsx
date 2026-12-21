import { useLayoutEffect, useRef, type RefObject } from 'react';
import { createPortal } from 'react-dom';

interface Props {
  anchor: RefObject<SVGSVGElement | null>;
  at: number;
  stamp?: number;
  items: { label: string; color: string; value: string }[];
  total: string;
  pinned: boolean;
  zh: boolean;
}

// Escape the dashboard's clipping region. Expand vertically first, then fill columns.
export function ContainerHint({ anchor, at, stamp, items, total, pinned, zh }: Props) {
  const card = useRef<HTMLElement>(null),
    grid = useRef<HTMLUListElement>(null);
  useLayoutEffect(() => {
    const panel = card.current,
      rows = grid.current,
      chart = anchor.current;
    if (!panel || !rows || !chart) return;
    const position = () => {
      const bounds = chart.getBoundingClientRect(),
        vw = document.documentElement.clientWidth,
        vh = window.innerHeight;
      const maxHeight = Math.max(1, vh - 24),
        maxWidth = Math.max(1, vw - 24);
      const x = bounds.left + bounds.width * at;
      panel.style.visibility = bounds.bottom < 0 || bounds.top > vh ? 'hidden' : 'visible';
      panel.style.transform = '';
      const maxCols = Math.max(1, Math.floor(maxWidth / 210));
      let columns = Math.min(
        maxCols,
        Math.ceil(items.length / Math.max(1, Math.floor((maxHeight - 91) / 27))),
      );
      for (let pass = 0; pass < 2; pass++) {
        panel.classList.toggle('dense', pass > 0);
        for (;;) {
          rows.style.gridTemplateRows = `repeat(${Math.ceil(items.length / columns)},auto)`;
          panel.style.width = Math.min(maxWidth, columns * 267 + 16) + 'px';
          if (panel.offsetHeight <= maxHeight || columns >= maxCols) break;
          columns++;
        }
        if (panel.offsetHeight <= maxHeight) break;
      }
      const scale = Math.min(1, maxHeight / panel.offsetHeight);
      if (scale < 1) panel.style.transform = `scale(${scale})`;
      const w = panel.offsetWidth * scale,
        h = panel.offsetHeight * scale;
      const left = x + 16 + w <= vw - 12 ? x + 16 : x - 16 - w;
      const y =
        w > vw - 70 && h < bounds.top - 20
          ? bounds.top - h - 10
          : Math.max(bounds.top - 52, bounds.top + bounds.height / 2 - h / 2);
      panel.style.left = Math.max(12, Math.min(vw - w - 12, left)) + 'px';
      panel.style.top = Math.max(12, Math.min(vh - h - 12, y)) + 'px';
    };
    position();
    window.addEventListener('resize', position);
    window.addEventListener('scroll', position, true);
    return () => {
      window.removeEventListener('resize', position);
      window.removeEventListener('scroll', position, true);
    };
  }, [anchor, at, items, pinned, total]);
  return createPortal(
    <aside ref={card} role="tooltip" className={'container-hint' + (pinned ? ' pinned' : '')}>
      <header>
        {stamp != null && (
          <time>
            {new Date(stamp).toLocaleString(zh ? 'zh-CN' : 'en-GB', {
              month: 'short',
              day: 'numeric',
              hour: '2-digit',
              minute: '2-digit',
              hour12: false,
            })}
          </time>
        )}
        <b>
          {items.length} {zh ? '个容器' : 'containers'}
        </b>
        {pinned && <small>{zh ? '已固定' : 'Pinned'}</small>}
      </header>
      <ul ref={grid}>
        {items.map((r, i) => (
          <li key={i}>
            <i style={{ backgroundColor: r.color }} />
            <span>{r.label}</span>
            <strong>{r.value}</strong>
          </li>
        ))}
      </ul>
      <footer>
        {zh ? '总计' : 'Total'}
        <strong>{total}</strong>
      </footer>
    </aside>,
    document.body,
  );
}
