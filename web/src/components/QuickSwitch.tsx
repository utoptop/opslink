import { useEffect, useRef, useState } from 'react';
import { ArrowRight, Code2, Plug, Search, Terminal, X } from 'lucide-react';
import type { HostDto, WorkspaceMode } from '../types';
import { useI18n } from '../lib/i18n';

export function QuickSwitch({
  terminalOnly = false,
  titles,
  hosts,
  close,
  change,
  openSnippets,
  openClients,
  connect,
}: {
  terminalOnly?: boolean;
  titles: Record<WorkspaceMode, string>;
  hosts: HostDto[];
  close: () => void;
  change: (m: WorkspaceMode) => void;
  openClients?: () => void;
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
      ? '选择服务器新建终端'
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
  const list = [
    ...Object.entries(terminalOnly ? {} : titles).map(([id, name]) => ({
      id,
      name: String(name),
      icon: ArrowRight,
      detail: id === 'projects' ? 'GitHub · Cloudflare' : '',
      run: () => change(id as WorkspaceMode),
    })),
    ...(!terminalOnly && openClients
      ? [
          {
            id: 'clients',
            name: zh ? 'API 与客户端' : 'API & clients',
            icon: Plug,
            detail: titles.users,
            aliases: 'MCP OpenAI ChatGPT Gemini Antigravity API Token 密钥',
            run: openClients,
          },
        ]
      : []),
    ...(!terminalOnly
      ? [
          {
            id: 'snippets',
            name: t('nav.snippets'),
            icon: Code2,
            detail: titles.terminal,
            run: openSnippets,
          },
        ]
      : []),
    ...hosts.map((host) => ({
      id: host.id,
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
        .includes(query.toLowerCase().trim()),
    )
    .slice(0, terminalOnly ? hosts.length : 50);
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
          aria-activedescendant={list[index] ? 'switch-result-' + index : undefined}
          onChange={(e) => {
            set(e.target.value);
            focus(0);
          }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing) return;
            if (e.key === 'Enter') {
              e.preventDefault();
              choose(index);
            }
            if (list.length && ['ArrowDown', 'ArrowUp'].includes(e.key)) {
              e.preventDefault();
              const next = (index + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length;
              focus(next);
              ref.current?.querySelectorAll('section button')[next]?.scrollIntoView({ block: 'nearest' });
            }
          }}
        />
        <button onClick={close} aria-label={zh ? '关闭' : 'Close'}>
          <X size={16} />
        </button>
      </div>
      <section id="quick-switch-results">
        {!list.length && (
          <p className="p-4 text-muted">
            {terminalOnly && !hosts.length
              ? zh
                ? '请先在主机库添加服务器'
                : 'Add a server in Hosts first'
              : zh
                ? '无匹配结果'
                : 'No matches'}
          </p>
        )}
        {list.map(({ id, name, icon: Icon, detail }, i) => (
          <button id={'switch-result-' + i} key={id} data-active={i === index} onClick={() => choose(i)}>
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
                {name}
                <small>{detail}</small>
              </>
            )}
          </button>
        ))}
      </section>
    </dialog>
  );
}
