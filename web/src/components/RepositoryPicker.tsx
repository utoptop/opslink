import { useEffect, useState } from 'react';
import {
  Check,
  ChevronDown,
  GitBranch,
  Loader2,
  LockKeyhole,
  RefreshCw,
  Search,
  SquarePen,
} from 'lucide-react';
import { request } from '../lib/api';
import { message, useText } from './projectModel';
type Repository = { repo: string; git_ref: string; private: boolean };
type PageData<T> = { items: T[]; more: boolean };
type PageProps<T> = { query: string; id: (item: T) => string; map: (data: unknown) => PageData<T> };
const repoSource = {
  id: (r: Repository) => r.repo,
  map: (raw: unknown) => {
    const data = raw as { repos: Repository[]; more: boolean };
    return { items: data.repos, more: data.more };
  },
};
const branchSource = {
  id: (name: string) => name,
  map: (raw: unknown) => {
    const data = raw as { branches: string[]; more: boolean };
    return { items: data.branches, more: data.more };
  },
};
function usePage<T>({ query, id, map }: PageProps<T>) {
  const [page, setPage] = useState(1);
  const [list, setList] = useState<T[]>([]);
  const [hasMore, more] = useState(false);
  const [retry, refresh] = useState(0);
  const [error, fail] = useState('');
  const [loading, load] = useState(true);
  useEffect(() => {
    const controller = new AbortController();
    load(true);
    fail('');
    const timeout = window.setTimeout(() => controller.abort(), 30000);
    let closed = false;
    void request(query + '&page=' + page, { signal: controller.signal })
      .then((data) => {
        if (closed) return;
        const result = map(data);
        setList((prev) => [
          ...new Map(
            (page === 1 ? result.items : prev.concat(result.items)).map((item) => [id(item), item]),
          ).values(),
        ]);
        more(result.more);
      })
      .catch((e) => {
        if (!closed) fail(message(e));
      })
      .finally(() => {
        clearTimeout(timeout);
        if (!closed) load(false);
      });
    return () => {
      closed = true;
      clearTimeout(timeout);
      controller.abort();
    };
  }, [page, retry, query, id, map]);
  return {
    list,
    hasMore,
    loading,
    error,
    again: () => refresh((x) => x + 1),
    next: () => setPage((n) => n + 1),
    reset: () => {
      setPage(1);
      setList([]);
      refresh((x) => x + 1);
    },
  };
}
function LoadMore({ state, label }: { state: ReturnType<typeof usePage>; label: string }) {
  const t = useText();
  if (state.loading)
    return (
      <p className="proj-row" role="status">
        <Loader2 className="animate-spin" />
        {t('正在加载…', 'Loading…')}
      </p>
    );
  if (state.error)
    return (
      <div className="proj-load-error" role="alert">
        <p>{state.error}</p>
        <button type="button" onClick={state.again}>
          <RefreshCw />
          {t('重试', 'Retry')}
        </button>
      </div>
    );
  return state.hasMore ? (
    <button type="button" className="proj-next" onClick={state.next}>
      <ChevronDown />
      {label}
    </button>
  ) : null;
}
export function RepositoryPicker({
  account,
  value,
  choose,
  manage,
}: {
  account: string;
  value: string;
  choose: (item: Repository) => void;
  manage: () => void;
}) {
  const [open, setOpen] = useState(!value);
  const t = useText();
  if (!open && value)
    return (
      <button type="button" className="proj-chosen" onClick={() => setOpen(true)}>
        <GitBranch />
        <b>{value}</b>
        <span>{t('更换仓库', 'Change')}</span>
      </button>
    );
  return (
    <RepositoryList
      key={account}
      account={account}
      value={value}
      manage={manage}
      choose={(item) => {
        choose(item);
        setOpen(false);
      }}
    />
  );
}
function RepositoryList({ account, value, choose, manage }: Parameters<typeof RepositoryPicker>[0]) {
  const t = useText();
  const [query, setQuery] = useState('');
  const state = usePage({
    ...repoSource,
    query: '/projects/github/repos?' + new URLSearchParams({ key: account }),
  });
  const filtered = state.list.filter((item) => item.repo.toLowerCase().includes(query.trim().toLowerCase()));
  return (
    <div className="proj-repos">
      <div className="proj-repo-search">
        <Search />
        <input
          type="search"
          aria-label={t('搜索仓库', 'Search repositories')}
          placeholder={t('搜索已加载的仓库', 'Search loaded repositories')}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              if (!e.nativeEvent.isComposing && filtered.length === 1) choose(filtered[0]);
            }
          }}
        />
        <button
          type="button"
          title={t('重新获取仓库', 'Refresh repositories')}
          disabled={state.loading}
          onClick={state.reset}
        >
          <RefreshCw />
        </button>
      </div>
      {filtered.length > 0 && (
        <div className="proj-repo-list">
          {filtered.map((item) => (
            <button
              type="button"
              key={item.repo}
              aria-pressed={item.repo === value}
              onClick={() => choose(item)}
            >
              {item.private ? <LockKeyhole aria-label={t('私有', 'Private')} /> : <GitBranch />}
              <b>{item.repo}</b>
              <small>{item.git_ref}</small>
              {value === item.repo && <Check />}
            </button>
          ))}
        </div>
      )}
      {!filtered.length && !state.loading && !state.error && (
        <p>
          {query
            ? t('已加载的仓库中没有匹配项。', 'No matches in the loaded list.')
            : t(
                '没有可访问的仓库。请检查此连接的仓库权限。',
                'No repositories available. Check this connection’s permissions.',
              )}
        </p>
      )}
      <LoadMore state={state} label={t('加载更多仓库', 'Load more repositories')} />
      {(!!state.error || (!state.list.length && !state.loading)) && (
        <button type="button" onClick={manage}>
          {t('管理 Git 来源', 'Manage Git sources')}
        </button>
      )}
    </div>
  );
}
export function BranchPicker({
  account,
  repo,
  value,
  change,
}: {
  account: string;
  repo: string;
  value: string;
  change: (value: string) => void;
}) {
  const t = useText();
  const [manual, setManual] = useState(false);
  const state = usePage({
    ...branchSource,
    query: '/projects/github/branches?' + new URLSearchParams({ key: account, repo }),
  });
  return (
    <div className="proj-field">
      <div className="proj-row">
        <span>{t('分支、标签或 SHA', 'Branch, tag or SHA')}</span>
        <button type="button" className="proj-link" onClick={() => setManual(!manual)}>
          {manual ? <GitBranch /> : <SquarePen />}
          {manual ? t('从分支选择', 'Select branch') : t('手动指定', 'Enter a ref')}
        </button>
      </div>
      {manual ? (
        <input
          required
          maxLength={240}
          aria-label={t('分支、标签或 SHA', 'Branch, tag or SHA')}
          value={value}
          onChange={(e) => change(e.target.value)}
        />
      ) : (
        <select
          required
          aria-label={t('分支、标签或 SHA', 'Branch, tag or SHA')}
          value={value}
          onChange={(e) => change(e.target.value)}
        >
          {(!value || !state.list.includes(value)) && (
            <option value={value}>{value || t('选择分支', 'Select branch')}</option>
          )}
          {state.list.map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </select>
      )}
      {!manual && <LoadMore state={state} label={t('加载更多分支', 'Load more branches')} />}
    </div>
  );
}
