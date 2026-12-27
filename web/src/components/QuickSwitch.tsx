import { useEffect, useRef, useState } from 'react';
import { ArrowRight, Code2, History, Search, Star, Terminal, X } from 'lucide-react';
import type { HostDto, WorkspaceMode } from '../types';
import type { Navigation } from '../lib/navigation';
import { useI18n } from '../lib/i18n';

export function QuickSwitch({
  terminalOnly = false,
  pages,
  favorites,
  recent,
  hosts,
  close,
  change,
  openSnippets,
  connect,
}: {
  terminalOnly?: boolean;
  pages: Navigation[number]['entries'];
  favorites: WorkspaceMode[];
  recent: WorkspaceMode[];
  hosts: HostDto[];
  close: () => void;
  change: (m: WorkspaceMode) => void;
  openSnippets: () => void;
  connect: (h: HostDto) => void;
}) {
  const { locale, t } = useI18n();
  const zh = locale === 'zh';
  const ref = useRef<HTMLDialogElement>(null);
  const [query, set] = useState('');
  const [index, focus] = useState(0);
  useEffect(() => {
    const node = ref.current!;
    node.showModal();
    node.querySelector('input')?.focus();
    return () => node.close();
  }, []);
  const label = terminalOnly
    ? zh
      ? '选择主机新建终端'
      : 'Choose a server for a new terminal'
    : zh
      ? '快速切换'
      : 'Quick switch';
  const placeholder = terminalOnly
    ? zh
      ? '搜索主机、地址、用户名或标签'
      : 'Search hosts, addresses, users or tags'
    : zh
      ? '搜索页面，或连接主机…'
      : 'Find a page or connect to a host…';
  const rank = (id: WorkspaceMode) => {
    const fav = favorites.indexOf(id);
    const last = recent.indexOf(id);
    if (fav >= 0) return fav;
    if (last >= 0) return favorites.length + last;
    return Infinity;
  };
  const filter = query.trim().toLowerCase();
  const commands = terminalOnly ? [] : pages.map(({ id, name, aliases, icon, group }) => ({
    id, name, aliases, icon,
    detail: id === 'access' ? 'MCP · REST · Keys' : id === 'projects' ? 'GitHub · Compose' : group,
    favorite: favorites.includes(id),
    recent: recent.includes(id),
    run: () => change(id),
  }));
  if (!filter) commands.sort((a, b) => rank(a.id) - rank(b.id));
  const list = [
    ...commands,
    ...(!terminalOnly
      ? [
          {
            id: 'snippets',
            name: t('nav.snippets'),
            icon: Code2,
            detail: t('nav.terminal'),
            run: openSnippets,
          },
        ]
      : []),
    ...hosts.map((host) => ({
      id: 'host:' + host.id,
      name: host.name,
      icon: Terminal,
      detail: host.username + '@' + host.hostname + ':' + host.port,
      aliases: host.tags.join(' '),
      live: host.connected,
      run: () => connect(host),
    })),
  ]
    .filter((row) =>
      (row.name + ' ' + row.id + ' ' + row.detail + ' ' + ('aliases' in row ? row.aliases : ''))
        .toLowerCase()
        .includes(filter),
    )
    .slice(0, terminalOnly ? hosts.length : 50);
  const active = Math.max(0, Math.min(index, list.length - 1));
  const choose = (i: number) => {
    if (list[i]) {
      close();
      list[i].run();
    }
  };
  return (
    <dialog
      ref={ref}
      className="switch-dialog surface-modal"
      onCancel={close}
      aria-label={label}
      data-picker={terminalOnly ? 'terminal' : 'switch'}
      onClick={(e) => {
        if (e.target !== ref.current) return;
        const box = e.currentTarget.getBoundingClientRect();
        if (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom)
          close();
      }}
    >
      {terminalOnly && (
        <header>
          <Terminal size={17} />
          <strong>{label}</strong>
          <small>
            {list.length} / {hosts.length}
          </small>
        </header>
      )}
      <div>
        <Search size={18} />
        <input
          value={query}
          placeholder={placeholder}
          aria-label={placeholder}
          autoComplete="off"
          aria-controls="quick-switch-results"
          role="combobox"
          aria-expanded="true"
          aria-autocomplete="list"
          aria-activedescendant={list[active] ? 'switch-result-' + active : undefined}
          onChange={(e) => {
            set(e.target.value);
            focus(0);
          }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing) return;
            if (e.key === 'Enter') {
              e.preventDefault();
              choose(active);
            }
            if (list.length && ['ArrowDown', 'ArrowUp'].includes(e.key)) {
              e.preventDefault();
              const next = (active + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length;
              focus(next);
              ref.current?.querySelectorAll('section button')[next]?.scrollIntoView({ block: 'nearest' });
            }
          }}
        />
        <button onClick={close} aria-label={zh ? '关闭' : 'Close'}>
          <X size={16} />
        </button>
      </div>
      <section id="quick-switch-results" role="listbox" aria-label={label}>
        {!list.length && (
          <p className="p-4 text-muted">
            {terminalOnly && !hosts.length
              ? zh
                ? '请先在主机页添加主机'
                : 'Add a server in Hosts first'
              : zh
                ? '无匹配结果'
                : 'No matches'}
          </p>
        )}
        {list.map(({ id, name, icon: Icon, detail }, i) => (
          <button id={'switch-result-' + i} key={id} role="option" tabIndex={-1}
            aria-selected={i === active} data-active={i === active} onClick={() => choose(i)}>
            {terminalOnly ? (
              <>
                <span className="term-picker-mark" data-live={'live' in list[i] && list[i].live}>
                  <Icon size={16} />
                </span>
                <span className="term-picker-name">
                  <b>{name}</b>
                  <small>{detail}</small>
                </span>
                <ArrowRight size={15} />
              </>
            ) : (
              <>
                <Icon size={15} />
                <span className="truncate">{name}</span>
                {'favorite' in list[i] && list[i].favorite ? (
                  <Star className="palette-star" size={13} aria-label={zh ? '收藏' : 'Favorite'} fill="currentColor" />
                ) : 'recent' in list[i] && list[i].recent ? (
                  <History size={13} aria-label={zh ? '最近访问' : 'Recent'} />
                ) : null}
                <small className="truncate">{detail}</small>
              </>
            )}
          </button>
        ))}
      </section>
      <footer>
        <span><kbd>↑ ↓</kbd>{zh ? '选择' : 'Navigate'}</span>
        <span><kbd>Enter</kbd>{zh ? '打开' : 'Open'}</span>
        <span><kbd>Esc</kbd>{zh ? '关闭' : 'Close'}</span>
      </footer>
    </dialog>
  );
}
