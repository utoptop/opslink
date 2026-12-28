import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  BookMarked,
  Check,
  ChevronRight,
  CircleDot,
  Code2,
  Download,
  FileCode2,
  Folder,
  GitBranch,
  GitCommitHorizontal,
  GitPullRequest,
  LockKeyhole,
  Pencil,
  Play,
  Plus,
  Rocket,
  Search,
  Shield,
  Star,
  Tag,
} from 'lucide-react';
import { request } from '../lib/api';
import { Button, ErrorBanner, Select, StatusBadge, useToast } from '../ui';
import { useText } from '../components/projectModel';
import {
  accountPath,
  errorText,
  useRead,
  decodeFile,
  list,
  object,
  str,
  target,
  time,
  useOp,
  type Obj,
  type Query,
  type Repo,
  type Scope,
} from './model';
import { External, NoRows, Pages, ReadPanel, SearchField, Tabs } from './Shared';

function Action({ scope, query, children }: { scope: Scope; query: Query; children?: ReactNode }) {
  if (!scope.catalog.some((c) => c.name === query.operation)) return null;
  return (
    <Button size="sm" onClick={() => scope.open({ ...target(scope.repository), ...query })}>
      {children || query.operation}
    </Button>
  );
}
const count = (value: unknown) => (typeof value === 'number' ? value.toLocaleString() : '—');
const repoName = (r: Obj) => str(r.full_name) || str(r.repo);
function loadStars(key: string) {
  try {
    const values = JSON.parse(localStorage.getItem(key) || '[]');
    if (Array.isArray(values)) return new Set<string>(values.filter((id) => typeof id === 'string'));
  } catch {
    /* Storage may be disabled. */
  }
  return new Set<string>();
}

type Snapshot = {
  repositories: Obj[];
  total: number;
  has_more: boolean;
  synced_at?: number;
  automatic: boolean;
  syncing: boolean;
  error?: string;
};

export function Repositories({
  scope,
  user,
  choose,
  org,
  setOrg,
}: {
  scope: Scope;
  user: string;
  choose: (repo: Repo) => void;
  org: string;
  setOrg: (owner: string) => void;
}) {
  const t = useText();
  const toast = useToast();
  // Persist numeric repository IDs only, scoped to the signed-in user and connection.
  const key = 'opslink.gh-stars.' + encodeURIComponent(user) + '.' + scope.account.id;
  const [stars, setStars] = useState(() => loadStars(key));
  const [checked, select] = useState<string[]>([]);
  const [favorites, only] = useState(false);
  const [filter, set] = useState('');
  const [kind, visibility] = useState('');
  const [order, sort] = useState('updated');
  const [page, move] = useState(1);
  const app = scope.account.auth_kind === 'github_app';
  const createOrg = app
    ? scope.account.account_type === 'Organization'
      ? scope.account.github_login
      : undefined
    : org;
  const [cached, setCached] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [problem, fail] = useState('');
  const [searchKey, search] = useState('');
  useEffect(() => {
    if (!cached) return;
    const timer = setTimeout(() => search(filter.trim()), 260);
    return () => clearTimeout(timer);
  }, [filter, cached]);
  const path = accountPath(scope.account.id) + '/repositories';
  const options = new URLSearchParams({
    page: String(page),
    per_page: '30',
    q: searchKey,
    owner: org,
    visibility: kind || 'all',
    sort: order,
  });
  const snapshot = useRead<Snapshot>(cached ? path + '?' + options : null, scope.revision);
  const info = snapshot.value;
  useEffect(() => {
    if (!info?.syncing) return;
    const timer = setTimeout(scope.refresh, 3500);
    return () => clearTimeout(timer);
  }, [info, scope.refresh]);
  async function sync(automatic?: boolean) {
    if (syncing) return;
    fail('');
    setSyncing(true);
    try {
      await request(path + '/sync', {
        method: automatic == null ? 'POST' : 'PUT',
        body: JSON.stringify({ automatic }),
      });
      scope.refresh();
    } catch (e) {
      fail(errorText(e));
    } finally {
      setSyncing(false);
    }
  }
  const read = useOp(
    scope,
    cached
      ? null
      : {
          operation: 'repos.list',
          owner: app ? undefined : org || undefined,
          page,
          per_page: 30,
          params: app ? {} : { visibility: kind || undefined, sort: order },
        },
  );
  const rows = list(cached ? info : read.value?.data)
    .filter((row) => repoName(row).includes('/'))
    .filter((row) => !favorites || stars.has(str(row.id)))
    .filter((row) => !org || !app || repoName(row).split('/')[0].toLowerCase() === org.toLowerCase())
    .filter((row) => !kind || (kind === 'private') === !!row.private)
    .filter(
      (row) =>
        cached ||
        [repoName(row), row.description, row.language]
          .join(' ')
          .toLowerCase()
          .includes(filter.toLowerCase().trim()),
    );
  const ids = rows.map((r) => str(r.id)).filter(Boolean);
  const selected = checked.filter((id) => ids.includes(id));
  const all = !!ids.length && ids.length === selected.length;
  function star(items: string[], add: boolean) {
    const next = new Set(stars);
    for (const id of items)
      if (add) next.add(id);
      else next.delete(id);
    setStars(next);
    try {
      localStorage.setItem(key, JSON.stringify([...next]));
    } catch {
      toast.push(t('收藏仅本次会话有效', 'Favorites will last for this session only'), 'warning');
    }
  }
  const go = (page: number) => {
    move(page);
    select([]);
  };
  const orgs = Array.from(new Set([...(scope.account.orgs || []), org].filter(Boolean)));
  return (
    <div className="gh-stack">
      <div className="gh-row">
        <div className="gh-segment">
          <button
            aria-pressed={!cached}
            onClick={() => {
              setCached(false);
              go(1);
            }}
          >
            {t('实时查询', 'Live')}
          </button>
          <button
            aria-pressed={cached}
            onClick={() => {
              setCached(true);
              go(1);
            }}
          >
            {t('同步清单', 'Synced inventory')}
          </button>
        </div>
        {cached && info && (
          <div className="gh-wrap">
            <small>
              {t('上次同步', 'Last synced')} {time(info.synced_at)} · {info.total}
            </small>
            <label
              className="gh-check"
              title={t('账号密钥版本变化后需重新启用', 'Enable again after credential rotation')}
            >
              <input
                type="checkbox"
                disabled={syncing}
                checked={info.automatic}
                onChange={(e) => void sync(e.target.checked)}
              />
              {t('每小时同步（锁库暂停）', 'Hourly sync (pauses when locked)')}
            </label>
            <Button size="sm" loading={syncing || info.syncing} onClick={() => void sync()}>
              {t('立即同步', 'Sync now')}
            </Button>
          </div>
        )}
      </div>
      {cached && (problem || info?.error) && <ErrorBanner message={problem || info?.error} />}
      <div className="gh-toolbar">
        <SearchField
          label={
            cached
              ? t('搜索同步清单', 'Search inventory')
              : t('搜索本页仓库、语言或描述', 'Search this page by repo, language or description')
          }
          value={filter}
          set={(q) => {
            set(q);
            if (cached) go(1);
            select([]);
          }}
        />
        {!!orgs.length && (
          <Select
            aria-label={t('组织', 'Organization')}
            value={org}
            onChange={(e) => {
              setOrg(e.target.value);
              go(1);
            }}
          >
            <option value="">{t('全部来源', 'All owners')}</option>
            {orgs.map((name) => (
              <option key={name}>{name}</option>
            ))}
          </Select>
        )}
        <Select
          aria-label={t('可见范围', 'Visibility')}
          value={kind}
          onChange={(e) => {
            visibility(e.target.value);
            go(1);
          }}
        >
          <option value="">{t('全部仓库', 'All repositories')}</option>
          <option value="private">{t('私有', 'Private')}</option>
          <option value="public">{t('公开', 'Public')}</option>
        </Select>
        {(!app || cached) && (
          <Select
            aria-label={t('排序', 'Sort')}
            value={order}
            onChange={(e) => {
              sort(e.target.value);
              go(1);
            }}
          >
            <option value="updated">{t('最近更新', 'Updated')}</option>
            <option value="full_name">{t('名称', 'Name')}</option>
            <option value="pushed">{t('最近推送', 'Pushed')}</option>
          </Select>
        )}
        <Button
          aria-pressed={favorites}
          onClick={() => {
            only(!favorites);
            select([]);
          }}
          icon={<Star size={14} fill={favorites ? 'currentColor' : 'none'} />}
        >
          {t('收藏', 'Favorites')}
        </Button>
        <Action
          scope={scope}
          query={{
            operation: createOrg ? 'orgs.create_repo' : 'repos.create',
            owner: createOrg || undefined,
          }}
        >
          <Plus size={14} />
          {t('新建仓库', 'New repo')}
        </Action>
      </div>
      <ReadPanel
        read={
          cached ? { error: snapshot.error, loading: snapshot.loading || filter.trim() !== searchKey } : read
        }
        retry={scope.refresh}
      >
        {!rows.length ? (
          <NoRows />
        ) : (
          <section className="gh-list">
            <div className="gh-list-header">
              <label className="gh-check">
                <input
                  type="checkbox"
                  checked={all}
                  disabled={!ids.length}
                  onChange={() => select(all ? [] : ids)}
                />
                {selected.length
                  ? t('已选 ', 'Selected ') + selected.length
                  : t('仓库', 'Repository') + ' · ' + rows.length}
              </label>
              {!!selected.length && (
                <div className="gh-wrap">
                  <Button
                    size="sm"
                    onClick={() => {
                      star(selected, true);
                      select([]);
                    }}
                  >
                    {t('批量收藏', 'Add favorites')}
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => {
                      star(selected, false);
                      select([]);
                    }}
                  >
                    {t('移出收藏', 'Remove favorites')}
                  </Button>
                </div>
              )}
            </div>
            {rows.map((row) => {
              const full = repoName(row);
              const [owner, repo] = full.split('/');
              const id = str(row.id);
              const starred = stars.has(id);
              const branch = str(row.default_branch) || str(row.git_ref);
              return (
                <article key={full} className="gh-repo">
                  <input
                    type="checkbox"
                    aria-label={t('选择 ', 'Select ') + full}
                    disabled={!id}
                    checked={selected.includes(id)}
                    onChange={() =>
                      select(selected.includes(id) ? selected.filter((c) => c !== id) : [...selected, id])
                    }
                  />
                  <button
                    className="gh-repo-name"
                    onClick={() =>
                      choose({
                        owner,
                        repo,
                        branch,
                        private: !!row.private,
                        disabled: !!row.archived || !!row.disabled,
                      })
                    }
                  >
                    <BookMarked size={17} />
                    <span className="gh-name">
                      <strong>{full}</strong>
                      {!!row.description && <small>{str(row.description)}</small>}
                      <span className="gh-details">
                        {row.private ? <LockKeyhole size={12} /> : null}
                        {row.private ? t('私有', 'Private') : t('公开', 'Public')} ·{' '}
                        {str(row.language) || '—'} · <GitBranch size={13} />
                        {branch}
                        <Star size={12} />
                        {count(row.stargazers_count)}
                      </span>
                    </span>
                  </button>
                  {!!row.archived && <StatusBadge label={t('已归档', 'Archived')} />}
                  <small>{time(str(row.updated_at))}</small>
                  <Button
                    size="sm"
                    aria-pressed={starred}
                    disabled={!id}
                    variant="ghost"
                    aria-label={t('收藏 ', 'Favorite ') + full}
                    onClick={() => star([id], !starred)}
                    icon={<Star size={16} fill={starred ? 'currentColor' : 'none'} />}
                  />
                </article>
              );
            })}
          </section>
        )}
        <Pages page={page} more={cached ? info?.has_more : read.value?.meta.has_more} set={go} />
      </ReadPanel>
    </div>
  );
}

function Code({
  scope,
  branch,
  setBranch,
}: {
  scope: Scope;
  branch: string;
  setBranch: (branch: string) => void;
}) {
  const t = useText();
  const [path, change] = useState('');
  const [search, find] = useState('');
  const [page, move] = useState(1);
  const [draft, type] = useState('');
  const repo = target(scope.repository);
  const branches = useOp(scope, { operation: 'branches.list', ...repo, per_page: 100 });
  const names = new Set([branch, ...list(branches.value?.data).map((b) => str(b.name))].filter(Boolean));
  const read = useOp(
    scope,
    search
      ? { ...repo, operation: 'code.search', params: { q: search }, page }
      : { ...repo, operation: 'contents.get', params: { ref: branch || undefined, path: path || undefined } },
  );
  const file = object(read.value?.data);
  const rows = list(read.value?.data).sort((a, b) => Number(b.type === 'dir') - Number(a.type === 'dir'));
  const parts = path.split('/').filter(Boolean);
  const decoded = file.encoding === 'base64' && !file.truncated ? decodeFile(file.content) : undefined;
  const open = (p: string) => {
    change(p);
    find('');
    type('');
    move(1);
  };
  const isDefault = branch === scope.repository?.branch;
  const writable = !scope.repository?.disabled && !!branch && !isDefault;
  function submit(e: FormEvent) {
    e.preventDefault();
    find(draft.trim());
    change('');
    move(1);
  }
  return (
    <div className="gh-stack">
      <div className="gh-toolbar">
        <Select
          aria-label={t('分支', 'Branch')}
          value={branch}
          onChange={(e) => {
            setBranch(e.target.value);
            open('');
          }}
        >
          {!branch && <option value="">{t('默认分支', 'Default branch')}</option>}
          {[...names].map((b) => (
            <option key={b}>{b}</option>
          ))}
        </Select>
        <form className="gh-code-search" onSubmit={submit}>
          <SearchField
            label={t('在默认分支搜索代码', 'Search code on the default branch')}
            value={draft}
            set={type}
          />
          <Button
            type="submit"
            disabled={!draft.trim()}
            aria-label={t('搜索代码', 'Search code')}
            icon={<Search size={14} />}
          />
        </form>
        {writable && (
          <>
            <Action scope={scope} query={{ operation: 'contents.put', body: { branch } }}>
              <Plus size={14} />
              {t('新建文件', 'New file')}
            </Action>
            <Action scope={scope} query={{ operation: 'commits.batch', body: { branch } }}>
              {t('多文件提交', 'Commit files')}
            </Action>
          </>
        )}
      </div>
      {branches.error && <ErrorBanner message={branches.error} />}
      <div className="gh-path">
        <button onClick={() => open('')}>{scope.repository?.repo}</button>
        {parts.map((part, i) => (
          <span key={i}>
            <ChevronRight size={13} />
            <button onClick={() => open(parts.slice(0, i + 1).join('/'))}>{part}</button>
          </span>
        ))}
        {search && (
          <span>
            <ChevronRight size={13} />
            {t('搜索结果', 'Results')} · {search}
          </span>
        )}
      </div>
      <ReadPanel read={read} retry={scope.refresh}>
        {file.type === 'file' ? (
          <div className="gh-list">
            <div className="gh-list-header">
              <span>
                {count(file.size)} bytes · <code>{str(file.sha).slice(0, 12)}</code>
              </span>
              {(!!file.redacted || !!decoded?.includes('[REDACTED]')) && (
                <small>{t('敏感内容已隐藏，禁止编辑。', 'Redacted file. Editing disabled.')}</small>
              )}
              {writable &&
                decoded != null &&
                !file.redacted &&
                !decoded.includes('[REDACTED]') &&
                !!file.sha && (
                  <Action
                    scope={scope}
                    query={{
                      operation: 'contents.put',
                      params: { path },
                      body: { branch, sha: file.sha, content: file.content },
                    }}
                  >
                    <Pencil size={13} />
                    {t('编辑文件', 'Edit file')}
                  </Action>
                )}
              <External url={file.html_url} />
            </div>
            {decoded != null ? (
              <pre className="gh-code">{decoded}</pre>
            ) : (
              <p className="gh-box">
                {t('二进制或文件过大，无法安全预览。', 'Binary or oversized file. Preview unavailable.')}
              </p>
            )}
          </div>
        ) : rows.length ? (
          <div className="gh-list">
            {rows.map((item) => (
              <button
                className="gh-item"
                key={str(item.path)}
                onClick={() => {
                  if (search) setBranch(scope.repository?.branch || '');
                  open(str(item.path));
                }}
              >
                {item.type === 'dir' ? <Folder size={16} /> : <FileCode2 size={16} />}
                <span className="gh-name">{str(search ? item.path : item.name)}</span>
                <small>{item.type !== 'dir' && count(item.size) + ' B'}</small>
                <code>{str(item.sha).slice(0, 9)}</code>
                <ChevronRight size={14} />
              </button>
            ))}
          </div>
        ) : (
          <NoRows />
        )}
        {search && <Pages page={page} more={read.value?.meta.has_more} set={move} />}
        {isDefault && (
          <p>
            {t(
              '默认分支受保护。请在分支页新建工作分支后编辑。',
              'Create a work branch under Branches before editing files on the default branch.',
            )}
          </p>
        )}
      </ReadPanel>
    </div>
  );
}

function titleFor(item: Obj) {
  return str(
    item.title ||
      item.display_title ||
      item.name ||
      item.tag_name ||
      item.login ||
      object(item.commit).message ||
      object(item.rule).description ||
      item.secret_type_display_name ||
      object(object(item.dependency).package).name ||
      item.sha ||
      item.id,
  );
}
function labels(item: Obj) {
  return [
    str(object(item.user).login || object(item.author).login || object(object(item.commit).author).name),
    str(item.head_branch),
    str(item.sha || object(item.commit).sha || item.head_sha).slice(0, 12),
    str(item.tag_name),
    item.protected ? 'protected' : '',
    str(item.permission),
    str(item.version_count),
    str(item.updated_at || item.created_at || object(object(item.commit).author).date),
  ]
    .filter(Boolean)
    .join(' · ');
}

// All navigation and actions are local choices. GitHub responses are untrusted
// values displayed as text; they cannot provide action names or request URLs.
export function Records({
  scope,
  operation,
  params,
  owner,
  selectOrg,
  switchBranch,
  org,
}: {
  scope: Scope;
  operation: string;
  params?: Obj;
  owner?: string;
  selectOrg?: (login: string) => void;
  switchBranch?: (branch: string) => void;
  org?: string;
}) {
  const t = useText();
  const [page, setPage] = useState(1);
  const [q, set] = useState('');
  const [opened, expand] = useState('');
  const [state, filter] = useState('open');
  const [tick, poll] = useState(0);
  useEffect(() => {
    if (operation !== 'runs.list') return;
    const update = window.setInterval(() => {
      if (!document.hidden && !opened) poll((i) => i + 1);
    }, 30000);
    return () => clearInterval(update);
  }, [operation, opened]);
  const isIssue = operation === 'issues.list';
  const isPull = operation === 'pulls.list';
  const isRun = operation === 'runs.list';
  const isWorkflow = operation === 'workflows.list';
  const isBranch = operation === 'branches.list';
  const isRelease = operation === 'releases.list';
  const repository = scope.repository;
  const repo = repository ? target(repository) : { owner };
  const args = { ...params, state: isIssue || isPull ? state : undefined };
  const read = useOp(
    { ...scope, revision: scope.revision + tick },
    { ...repo, operation, page, per_page: 25, params: args },
  );
  const rows = list(read.value?.data).filter(
    (item) =>
      (!isIssue || !item.pull_request) &&
      [titleFor(item), labels(item), item.number, item.state, item.conclusion]
        .join(' ')
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );
  const changePage = (p: number) => {
    setPage(p);
    expand('');
  };
  return (
    <div className="gh-stack">
      <div className="gh-toolbar">
        <SearchField
          label={t('搜索本页记录', 'Search this page')}
          value={q}
          set={(s) => {
            set(s);
            expand('');
          }}
        />
        {(isIssue || isPull) && (
          <Select
            aria-label={t('状态', 'Status')}
            value={state}
            onChange={(e) => {
              filter(e.target.value);
              changePage(1);
            }}
          >
            <option value="open">{t('开放', 'Open')}</option>
            <option value="closed">{t('已关闭', 'Closed')}</option>
            <option value="all">{t('全部', 'All')}</option>
          </Select>
        )}
        {isIssue && (
          <Action scope={scope} query={{ operation: 'issues.create' }}>
            <Plus size={14} />
            {t('新建议题', 'New issue')}
          </Action>
        )}
        {isPull && (
          <Action scope={scope} query={{ operation: 'pulls.create', body: { base: repository?.branch } }}>
            <Plus size={14} />
            {t('新建合并请求', 'New pull request')}
          </Action>
        )}
        {isBranch && (
          <Action scope={scope} query={{ operation: 'branches.create' }}>
            <Plus size={14} />
            {t('新建分支', 'New branch')}
          </Action>
        )}
        {isRun && <span className="gh-live">{t('每 30 秒更新', 'Refreshes every 30s')}</span>}
        {isRelease && (
          <Action
            scope={scope}
            query={{ operation: 'releases.create', body: { target_commitish: repository?.branch } }}
          >
            <Plus size={14} />
            {t('新建发布', 'New release')}
          </Action>
        )}
        {operation === 'commits.list' && (
          <Action scope={scope} query={{ operation: 'compare.get' }}>
            {t('比较版本', 'Compare')}
          </Action>
        )}
        {operation === 'collaborators.list' && (
          <Action scope={scope} query={{ operation: 'collaborators.add' }}>
            {t('邀请协作者', 'Invite collaborator')}
          </Action>
        )}
      </div>
      <ReadPanel read={read} retry={scope.refresh}>
        {!rows.length ? (
          <NoRows />
        ) : (
          <div className="gh-list">
            {rows.map((item, i) => {
              const id = str(item.id || item.name || item.sha || i);
              const number = item.number;
              const name = str(item.name);
              const login = str(item.login);
              const openedRow = opened === id;
              const state = str(item.conclusion || item.status || item.state);
              const details = labels(item);
              const run = { run_id: item.id };
              const thread = { number };
              const branch = repository?.branch;
              const sha = str(object(item.commit).sha);
              const head = str(object(item.head).sha);
              return (
                <article key={id} className="gh-record">
                  <button
                    type="button"
                    aria-expanded={openedRow}
                    className="gh-item"
                    onClick={() => expand(openedRow ? '' : id)}
                  >
                    {isPull ? (
                      <GitPullRequest size={16} />
                    ) : isIssue ? (
                      <CircleDot size={15} />
                    ) : isBranch ? (
                      <GitBranch size={15} />
                    ) : isRun || isWorkflow ? (
                      <Play size={15} />
                    ) : isRelease ? (
                      <Tag size={15} />
                    ) : null}
                    <div className="gh-name">
                      <strong>
                        {number ? '#' + str(number) + ' · ' : ''}
                        {titleFor(item)}
                      </strong>
                      {details && <small>{details}</small>}
                    </div>
                    {state && <StatusBadge status={state} tone={state === 'open' ? 'success' : undefined} />}
                    <ChevronRight size={15} />
                  </button>
                  {openedRow && (
                    <section className="gh-expanded">
                      {!!(item.body || item.description) && <p>{str(item.body || item.description)}</p>}
                      <div className="gh-wrap">
                        {isBranch && (
                          <>
                            <Button size="sm" icon={<Code2 size={14} />} onClick={() => switchBranch?.(name)}>
                              {t('浏览代码', 'Browse code')}
                            </Button>
                            <Action scope={scope} query={{ operation: 'branches.create', body: { sha } }}>
                              {t('从此处创建分支', 'Branch from here')}
                            </Action>
                            {name !== branch && !item.protected && (
                              <Action
                                scope={scope}
                                query={{ operation: 'branches.delete', params: { branch: name } }}
                              >
                                {t('删除分支', 'Delete branch')}
                              </Action>
                            )}
                          </>
                        )}
                        {operation === 'commits.list' && (
                          <>
                            <Action
                              scope={scope}
                              query={{ operation: 'commits.get', params: { ref: item.sha } }}
                            >
                              {t('查看提交差异', 'View commit diff')}
                            </Action>
                            <Action
                              scope={scope}
                              query={{ operation: 'checks.list', params: { ref: item.sha } }}
                            >
                              {t('检查结果', 'Checks')}
                            </Action>
                          </>
                        )}
                        {(isIssue || isPull) && (
                          <>
                            <Action
                              scope={scope}
                              query={{ operation: isIssue ? 'issues.get' : 'pulls.get', params: thread }}
                            >
                              {t('查看详情', 'Details')}
                            </Action>
                            <Action scope={scope} query={{ operation: 'comments.list', params: thread }}>
                              {t('讨论', 'Discussion')}
                            </Action>
                            <Action scope={scope} query={{ operation: 'comments.create', params: thread }}>
                              {t('添加评论', 'Comment')}
                            </Action>
                            <Action
                              scope={scope}
                              query={{
                                operation: isIssue ? 'issues.update' : 'pulls.update',
                                params: thread,
                                body: { state: item.state === 'open' ? 'closed' : 'open' },
                              }}
                            >
                              {item.state === 'open' ? t('关闭', 'Close') : t('重开', 'Reopen')}
                            </Action>
                          </>
                        )}
                        {isPull && (
                          <>
                            <Action scope={scope} query={{ operation: 'pulls.files', params: thread }}>
                              {t('文件差异', 'Changed files')}
                            </Action>
                            <Action
                              scope={scope}
                              query={{
                                operation: 'reviews.create',
                                params: thread,
                                body: { event: 'COMMENT', body: '' },
                              }}
                            >
                              {t('提交评审', 'Review')}
                            </Action>
                            {item.state === 'open' && !!head && (
                              <Action
                                scope={scope}
                                query={{ operation: 'pulls.merge', params: thread, body: { sha: head } }}
                              >
                                {t('合并', 'Merge')}
                              </Action>
                            )}
                          </>
                        )}
                        {isWorkflow && (
                          <Action
                            scope={scope}
                            query={{
                              operation: 'workflows.dispatch',
                              params: { workflow_id: item.id },
                              body: { ref: branch },
                            }}
                          >
                            <Play size={14} />
                            {t('运行工作流', 'Run workflow')}
                          </Action>
                        )}
                        {isRun && (
                          <>
                            <Action scope={scope} query={{ operation: 'jobs.list', params: run }}>
                              {t('任务与步骤', 'Jobs & steps')}
                            </Action>
                            <Action scope={scope} query={{ operation: 'artifacts.list', params: run }}>
                              {t('产物', 'Artifacts')}
                            </Action>
                            <Action
                              scope={scope}
                              query={{
                                operation: item.status === 'completed' ? 'runs.rerun' : 'runs.cancel',
                                params: run,
                              }}
                            >
                              {item.status === 'completed'
                                ? t('重新运行', 'Re-run')
                                : t('取消运行', 'Cancel run')}
                            </Action>
                            {item.conclusion === 'failure' && (
                              <Action scope={scope} query={{ operation: 'runs.retry', params: run }}>
                                {t('重试失败任务', 'Retry failed jobs')}
                              </Action>
                            )}
                          </>
                        )}
                        {isRelease && (
                          <>
                            <Action
                              scope={scope}
                              query={{ operation: 'assets.list', params: { release_id: item.id } }}
                            >
                              <Download size={14} />
                              {t('发布资产', 'Assets')}
                            </Action>
                            <Action
                              scope={scope}
                              query={{
                                operation: 'releases.update',
                                params: { release_id: item.id },
                                body: { name: item.name, body: item.body },
                              }}
                            >
                              {t('编辑发布', 'Edit release')}
                            </Action>
                          </>
                        )}
                        {operation === 'orgs.list' && (
                          <>
                            <Button size="sm" onClick={() => selectOrg?.(login)}>
                              {t('查看仓库', 'Repositories')} <ArrowRight size={13} />
                            </Button>
                            <Action scope={scope} query={{ operation: 'members.list', owner: login }}>
                              {t('成员', 'Members')}
                            </Action>
                            <Action scope={scope} query={{ operation: 'teams.list', owner: login }}>
                              {t('团队', 'Teams')}
                            </Action>
                            <Action scope={scope} query={{ operation: 'orgs.create_repo', owner: login }}>
                              {t('新建仓库', 'New repository')}
                            </Action>
                          </>
                        )}
                        {operation === 'packages.list' && (
                          <Action
                            scope={scope}
                            query={{
                              operation: 'packages.versions',
                              owner: org || undefined,
                              params: {
                                package_name: name,
                                package_type: item.package_type || params?.package_type,
                              },
                            }}
                          >
                            {t('版本与摘要', 'Versions & digests')}
                          </Action>
                        )}
                        <External url={item.html_url} />
                      </div>
                      <details>
                        <summary>{t('上游数据', 'GitHub response')}</summary>
                        <pre>{JSON.stringify(item, null, 2)}</pre>
                      </details>
                    </section>
                  )}
                </article>
              );
            })}
          </div>
        )}
        <Pages page={page} more={read.value?.meta.has_more} set={changePage} />
      </ReadPanel>
    </div>
  );
}

export function Repository({
  scope,
  repo,
  back,
  deploy,
}: {
  scope: Scope;
  repo: Repo;
  back: () => void;
  deploy: (id: string, name: string, branch: string) => void;
}) {
  const t = useText();
  const tabs = [
    ['code', t('代码', 'Code'), Code2],
    ['branches.list', t('分支', 'Branches'), GitBranch],
    ['commits.list', t('提交', 'Commits'), GitCommitHorizontal],
    ['issues.list', 'Issues', CircleDot],
    ['pulls.list', 'Pull requests', GitPullRequest],
    ['runs.list', 'Actions', Play],
    ['releases.list', 'Releases', Tag],
    ['collaborators.list', t('权限与安全', 'Access & security'), Shield],
  ] as const;
  type View = (typeof tabs)[number][0];
  const [tab, change] = useState<View>('code');
  const [branch, setBranch] = useState(repo.branch);
  const [kind, setKind] = useState('');
  const groups: Partial<Record<View, string[]>> = {
    'branches.list': ['branches.list', 'tags.list'],
    'runs.list': ['runs.list', 'workflows.list'],
    'issues.list': ['issues.list', 'labels.list', 'milestones.list'],
    'collaborators.list': [
      'collaborators.list',
      'hooks.list',
      'dependabot.list',
      'scanning.list',
      'secrets.list',
    ],
  };
  const extras = groups[tab]?.filter((name) => scope.catalog.some((op) => op.name === name));
  const op = kind || tab;
  const full = repo.owner + '/' + repo.repo;
  return (
    <div className="gh-stack">
      <div className="gh-row">
        <div className="gh-wrap">
          <Button icon={<ArrowLeft size={14} />} size="sm" variant="ghost" onClick={back}>
            {t('全部仓库', 'Repositories')}
          </Button>
          <span>/</span>
          <strong>{full}</strong>
          {repo.private && <LockKeyhole size={14} />}
        </div>
        <div className="gh-wrap">
          <Action scope={scope} query={{ operation: 'repos.get' }}>
            {t('仓库详情', 'Repo details')}
          </Action>
          <Button
            size="sm"
            disabled={repo.disabled}
            icon={<Rocket size={14} />}
            onClick={() => deploy(scope.account.id, full, branch)}
          >
            {t('部署到项目', 'Deploy to project')}
          </Button>
        </div>
      </div>
      <Tabs<View>
        label={t('仓库功能', 'Repository sections')}
        active={tab}
        items={tabs}
        select={(name) => {
          change(name);
          setKind('');
        }}
      />
      {extras && extras.length > 1 && (
        <div className="gh-wrap">
          {extras.map((name) => (
            <Button
              size="sm"
              variant={name === op ? 'secondary' : 'ghost'}
              key={name}
              aria-pressed={name === op}
              onClick={() => setKind(name)}
            >
              {name === op && <Check size={13} />}
              {name.split('.')[0]}
            </Button>
          ))}
        </div>
      )}
      {tab === 'code' ? (
        <Code scope={scope} branch={branch} setBranch={setBranch} />
      ) : (
        <Records
          key={op}
          scope={scope}
          operation={op}
          params={op === 'commits.list' && branch ? { sha: branch } : undefined}
          switchBranch={(name) => {
            setBranch(name);
            change('code');
            setKind('');
          }}
        />
      )}
    </div>
  );
}
