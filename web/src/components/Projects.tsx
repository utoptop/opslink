import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Box,
  ChevronRight,
  Database,
  FolderGit2,
  FolderKanban,
  GitBranch,
  History,
  KeyRound,
  Layers3,
  Pencil,
  Plus,
  RefreshCw,
  Rocket,
  Server,
  Trash2,
} from 'lucide-react';
import type { HostDto } from '../types';
import { request } from '../lib/api';
import { GitSources, SecretLibrary } from './ProjectConnections';
import { Deployment, Releases, ReleaseState, type Draft } from './ProjectDeploy';
import { Compose } from './Operations';
import PostgresService from './PostgresService';
import {
  Button,
  ConfirmModal,
  DirtyBadge,
  EmptyState,
  ErrorBanner,
  Modal,
  Pagination,
  SearchInput,
  Select,
  Skeleton,
  useDirtyGuard,
  useToast,
} from '../ui';
import {
  pickSource,
  post,
  useProjects,
  useText,
  type Project,
  type Environment,
  type Release,
  type Service,
} from './projectModel';
import './projects.css';

type Props = {
  hosts: HostDto[];
  selected: string | null;
  onCompose: (id: string) => void;
  quick?: boolean;
  initialTab?: Page;
};
type Page = 'projects' | 'compose' | 'sources' | 'history' | 'secrets';
type Editor = { kind: 'projects'; item?: Project } | { kind: 'environments'; item?: Environment };
type Entry = Project | Environment | Service;

export default function Projects({ hosts, selected, onCompose, quick = false, initialTab }: Props) {
  const t = useText();
  const { catalog, data, loading, busy, loadError, problem, notice, act, fail, tell, clear, refresh } =
    useProjects();
  const [callback] = useState(() => new URLSearchParams(location.hash.slice(1)).get('github'));
  const [host] = useState(() => (callback ? sessionStorage.getItem('opslink.github.host') : null));
  const [composeHost, setComposeHost] = useState<string>(selected || hosts[0]?.id || '');
  const hostId = host || selected || hosts[0]?.id || '';
  const [page, setPage] = useState<Page>(callback ? 'sources' : initialTab || 'projects');
  useEffect(() => {
    if (initialTab) setPage(initialTab);
  }, [initialTab]);
  useEffect(() => {
    if (selected) setComposeHost(selected);
  }, [selected]);
  const [projectId, setProject] = useState('');
  const [envId, setEnv] = useState('');
  const [database, setDatabase] = useState(false);
  const [query, search] = useState('');
  const [sortBy, setSortBy] = useState<'name' | 'services'>('name');
  const [projPage, setProjPage] = useState(1);
  const [draft, open] = useState<Draft | undefined>(quick && !callback ? {} : undefined);
  const [focus, setFocus] = useState<string>();
  const [editor, setEditor] = useState<Editor>();
  const [editorDirty, setEditorDirty] = useState(false);
  const [confirmDiscardEditor, setConfirmDiscardEditor] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<{ kind: 'projects' | 'environments' | 'services'; item: Entry } | null>(null);
  const section = useRef<HTMLElement>(null);
  const toast = useToast();
  useDirtyGuard(editorDirty);
  const projPageSize = 9;
  const project = catalog.projects.find((p) => p.id === projectId);
  const index = useMemo(() => {
    const byProject = new Map<string, Environment[]>();
    const byEnvironment = new Map<string, Service[]>();
    for (const env of catalog.environments) {
      const rows = byProject.get(env.project_id) ?? [];
      rows.push(env);
      byProject.set(env.project_id, rows);
    }
    for (const service of catalog.services) {
      const rows = byEnvironment.get(service.environment_id) ?? [];
      rows.push(service);
      byEnvironment.set(service.environment_id, rows);
    }
    return { byProject, byEnvironment };
  }, [catalog]);
  const envs = index.byProject.get(projectId) ?? [];
  const env = envs.find((e) => e.id === envId) ?? envs[0];
  const services = index.byEnvironment.get(env?.id) ?? [];
  const projects = catalog.projects
    .filter((p) => (p.name + ' ' + p.description).toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a, b) => {
      if (sortBy === 'services') {
        const countOf = (pid: string) =>
          (index.byProject.get(pid) ?? []).reduce(
            (sum, e) => sum + (index.byEnvironment.get(e.id)?.length ?? 0),
            0,
          );
        return countOf(b.id) - countOf(a.id) || a.name.localeCompare(b.name);
      }
      return a.name.localeCompare(b.name);
    });
  const safeProjPage = Math.min(projPage, Math.max(1, Math.ceil(projects.length / projPageSize)));
  const visibleProjects = projects.slice((safeProjPage - 1) * projPageSize, safeProjPage * projPageSize);
  const logs = project
    ? data.releases.filter((r) => services.some((s) => s.id === r.service_id))
    : data.releases;
  const mutation = { busy, act, tell };
  const controls = { ...mutation, data, useKey: (keyId: string) => start({ keyId }) };
  const openComposeTab = (hid: string) => {
    if (hid) setComposeHost(hid);
    onCompose(hid);
    open(undefined);
    clear();
    setPage('compose');
  };
  const historyProps = { ...mutation, pin, hosts, catalog, onCompose: openComposeTab };
  const tabs = [
    ['projects', FolderKanban, t('项目', 'Projects')],
    ['compose', Layers3, 'Compose'],
    ['sources', GitBranch, t('Git 来源', 'Git sources')],
    ['history', History, t('发布历史', 'Deployments')],
    ['secrets', KeyRound, t('部署凭据', 'Deploy credentials')],
  ] as const;
  useEffect(() => {
    if (!callback) return;
    history.replaceState(history.state, '', location.pathname + location.search);
    sessionStorage.removeItem('opslink.github.host');
    if (callback === 'select')
      tell(
        t(
          '已授权 GitHub App。若第 3 步没有安装记录，请先为当前账号安装应用，再重新授权。',
          'Authorized. If step 3 shows no installations, install the app for this account and reconnect.',
        ),
      );
    else if (callback === 'created')
      tell(
        t(
          'GitHub App 已创建。请安装并选择可用仓库。',
          'App created. Install the app and select repositories.',
        ),
      );
    else if (callback === 'create_failed')
      fail(
        t(
          '创建 GitHub App 失败，请检查权限和回调地址后重试。',
          'Could not create GitHub App. Check access and callback URL then retry.',
        ),
      );
    else
      fail(
        t(
          '仓库授权未完成，请重试。OpsLink 登录不会自动授权仓库。',
          'Repository authorization incomplete. Retry separately from OpsLink sign-in.',
        ),
      );
  }, [callback]);
  useEffect(() => {
    setEditorDirty(false);
  }, [editor]);
  useEffect(() => {
    section.current?.scrollTo(0, 0);
  }, [page, draft, projectId, problem, notice]);
  function navigate(next: Page) {
    open(undefined);
    clear();
    setPage(next);
    setFocus(undefined);
    if (next === 'projects') {
      setProject('');
      setEnv('');
      setDatabase(false);
    }
  }
  function detail(id: string, environment = '') {
    clear();
    setProject(id);
    setEnv(environment);
    setDatabase(false);
    setPage('projects');
    open(undefined);
  }
  function start(next: Draft) {
    clear();
    open(next);
  }
  function pin(r: Release, fixed: boolean) {
    const service = catalog.services.find((s) => s.id === r.service_id);
    if (r.service_id && !service) {
      fail(t('服务已移除，无法复用。', 'Service removed. Cannot replay.'));
      return;
    }
    const source = pickSource(service ?? r);
    source.git_ref = fixed ? r.revision : service?.git_ref || r.git_ref;
    start({ source, service, environment: service?.environment_id });
  }
  function closeEditor() {
    if (busy) return;
    if (editorDirty) {
      setConfirmDiscardEditor(true);
      return;
    }
    setEditor(undefined);
  }
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!editor || busy) return;
    const fields = new FormData(e.currentTarget);
    const name = String(fields.get('name')).trim();
    if (!name) return;
    setEditorDirty(false);
    setEditor(undefined);
    void act(async () => {
      const { kind, item } = editor;
      const { id } = await post<{ id: string }>('/catalog/' + kind, {
        name,
        id: item?.id,
        version: item?.version,
        ...(kind === 'projects' ? { description: fields.get('description') } : { project_id: projectId }),
      });
      if (kind === 'projects') detail(id, item ? envId : '');
      else detail(projectId, id);
      toast.push(t('已保存', 'Saved') + ' · ' + name, 'success');
      tell(t('已保存', 'Saved') + ' · ' + name);
    });
  }
  function remove(kind: 'projects' | 'environments' | 'services', item: Entry) {
    setPendingDelete({ kind, item });
  }
  async function confirmRemove() {
    if (!pendingDelete) return;
    const { kind, item } = pendingDelete;
    setPendingDelete(null);
    setEditorDirty(false);
    setEditor(undefined);
    await act(async () => {
      await request(
        '/projects/catalog/' + kind + '/' + encodeURIComponent(item.id) + '?version=' + item.version,
        { method: 'DELETE' },
      );
      if (kind === 'projects') navigate('projects');
      else detail(projectId, kind === 'environments' ? '' : envId);
      toast.push(t('已移除', 'Removed') + ' · ' + item.name, 'success');
      tell(t('已移除', 'Removed') + ' · ' + item.name);
    });
  }
  const addProject = (
    <button className="proj-primary" disabled={busy} onClick={() => setEditor({ kind: 'projects' })}>
      <Plus />
      {t('新建项目', 'New project')}
    </button>
  );
  const addService = (
    <button className="proj-primary" disabled={busy} onClick={() => start({ environment: env?.id })}>
      <Plus />
      {t('添加服务', 'Add service')}
    </button>
  );
  const newEnvironment = (
    <button disabled={busy} onClick={() => setEditor({ kind: 'environments' })}>
      <Plus />
      {t('新建环境', 'New environment')}
    </button>
  );
  return (
    <section ref={section} className="proj">
      <div className="proj-inner">
        <div className="proj-tabs">
          <nav aria-label={t('项目与部署', 'Projects and deployments')}>
            {tabs.map(([value, Icon, label]) => (
              <button
                key={value}
                disabled={busy}
                aria-current={page === value ? 'page' : undefined}
                onClick={() => navigate(value)}
              >
                <Icon />
                {label}
              </button>
            ))}
          </nav>
          <button
            disabled={busy || loading}
            aria-label={t('刷新数据', 'Refresh data')}
            title={t('刷新数据', 'Refresh data')}
            onClick={() => {
              clear();
              refresh();
            }}
          >
            <RefreshCw />
          </button>
        </div>
        {(problem || loadError) && (
          <div style={{ marginBottom: 12 }}>
            <ErrorBanner
              message={problem || loadError}
              onRetry={loadError ? refresh : undefined}
              onDismiss={loadError ? undefined : clear}
            />
          </div>
        )}
        {!problem && !loadError && notice && (
          <div style={{ marginBottom: 12 }}>
            <ErrorBanner tone="success" message={notice} onDismiss={clear} />
          </div>
        )}
        {loading ? (
          <Skeleton rows={4} label={t('正在加载项目…', 'Loading projects…')} />
        ) : draft ? (
          <Deployment
            {...mutation}
            draft={draft}
            hosts={hosts}
            catalog={catalog}
            keys={data.keys}
            hostId={hostId}
            back={() => {
              open(undefined);
              clear();
            }}
            manage={() => navigate('sources')}
            saved={(id) => detail(catalog.environments.find((e) => e.id === id)?.project_id || projectId, id)}
            launched={(id) => {
              navigate('history');
              setFocus(id);
            }}
            remove={(s) => remove('services', s)}
            context={
              page === 'projects' && project && env
                ? project.name + ' / ' + env.name
                : tabs.find((v) => v[0] === page)?.[2]
            }
          />
        ) : page === 'compose' ? (
          <div className="proj-compose-pane">
            <Compose
              hosts={hosts}
              selected={composeHost || hostId}
              onProjects={(hid) => {
                if (hid) setComposeHost(hid);
                navigate('projects');
                start({});
              }}
            />
          </div>
        ) : page === 'sources' ? (
          <GitSources
            {...controls}
            config={catalog.github}
            host={hostId}
            secrets={() => navigate('secrets')}
          />
        ) : page === 'history' ? (
          <Releases {...historyProps} releases={data.releases} focus={focus} />
        ) : page === 'secrets' ? (
          <SecretLibrary {...controls} />
        ) : (
          <>
            {!project ? (
              <>
                <header className="proj-title">
                  <div>
                    <h2>
                      {t('项目', 'Projects')} <span>{catalog.projects.length}</span>
                    </h2>
                    <p>
                      {t(
                        '按环境管理服务、数据库和发布。',
                        'Organize services, databases and releases by environment.',
                      )}
                    </p>
                  </div>
                  <div className="proj-row">
                    <button disabled={busy} onClick={() => start({})}>
                      <Rocket />
                      {t('快速发布', 'Quick deploy')}
                    </button>
                    {catalog.projects.length > 0 && addProject}
                  </div>
                </header>
                {!catalog.projects.length ? (
                  <div className="proj-intro">
                    <div className="proj-diagram" aria-hidden>
                      <span>
                        <FolderGit2 />
                      </span>
                      <ChevronRight />
                      <span>
                        <Layers3 />
                      </span>
                      <ChevronRight />
                      <span>
                        <Box />
                      </span>
                    </div>
                    <h3>{t('创建第一个项目', 'Create your first project')}</h3>
                    <p>
                      {t(
                        '自动创建 production 环境。你可以使用公开仓库，或连接 GitHub App 选择私有仓库。',
                        'Start with a production environment. Use a public URL or connect GitHub App for private repositories.',
                      )}
                    </p>
                    <div className="proj-row">
                      {addProject}
                      <button disabled={busy} onClick={() => navigate('sources')}>
                        <GitBranch />
                        {t('配置 Git 来源', 'Configure Git sources')}
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="ui-toolbar">
                      <SearchInput
                        value={query}
                        onChange={(v) => {
                          search(v);
                          setProjPage(1);
                        }}
                        placeholder={t('搜索项目名称或描述…', 'Search project name or description…')}
                      />
                      <Select
                        aria-label={t('项目排序', 'Sort projects')}
                        value={sortBy}
                        onChange={(e) => setSortBy(e.target.value as 'name' | 'services')}
                        style={{ width: 'auto' }}
                      >
                        <option value="name">{t('按名称排序', 'Sort by name')}</option>
                        <option value="services">{t('按服务数量', 'Sort by services')}</option>
                      </Select>
                    </div>
                    <div className="proj-gallery">
                      {visibleProjects.map((p) => {
                        const environments = index.byProject.get(p.id) ?? [];
                        const count = environments.reduce(
                          (sum, e) => sum + (index.byEnvironment.get(e.id)?.length ?? 0),
                          0,
                        );
                        return (
                          <button
                            key={p.id}
                            disabled={busy}
                            className="proj-tile"
                            onClick={() => detail(p.id)}
                          >
                            <span className="proj-row">
                              <span className="proj-icon">
                                <FolderGit2 />
                              </span>
                              <b>{p.name}</b>
                              <ArrowRight />
                            </span>
                            <span className="proj-summary">
                              {p.description || environments.map((e) => e.name).join(' · ') || '—'}
                            </span>
                            <span className="proj-count">
                              <Layers3 />
                              {environments.length} {t('个环境', 'environments')}
                              <Box />
                              {count} {t('个服务', 'services')}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                    <Pagination
                      page={safeProjPage}
                      pageSize={projPageSize}
                      total={projects.length}
                      onPageChange={setProjPage}
                    />
                    {!projects.length && (
                      <EmptyState
                        title={t('没有匹配的项目', 'No matching projects')}
                        description={t('请调整搜索关键字，或新建一个项目。', 'Adjust your search query or create a new project.')}
                        actions={
                          <Button
                            onClick={() => {
                              search('');
                              setProjPage(1);
                            }}
                          >
                            {t('清除搜索', 'Clear search')}
                          </Button>
                        }
                      />
                    )}
                  </>
                )}
              </>
            ) : (
              <>
                <header className="proj-title">
                  <div>
                    <button disabled={busy} className="proj-link" onClick={() => navigate('projects')}>
                      <ArrowLeft />
                      {t('所有项目', 'All projects')}
                    </button>
                    <h2>{project.name}</h2>
                    {project.description && <p>{project.description}</p>}
                  </div>
                  <button disabled={busy} onClick={() => setEditor({ kind: 'projects', item: project })}>
                    <Pencil />
                    {t('编辑项目', 'Edit project')}
                  </button>
                </header>
                <div className="proj-environments">
                  {env && (
                    <div className="proj-row">
                      <Layers3 />
                      <select
                        disabled={busy}
                        value={env.id}
                        aria-label={t('环境', 'Environment')}
                        onChange={(e) => {
                          setEnv(e.target.value);
                          clear();
                        }}
                      >
                        {envs.map((e) => (
                          <option value={e.id} key={e.id}>
                            {e.name}
                          </option>
                        ))}
                      </select>
                      <button
                        disabled={busy}
                        aria-label={t('编辑环境', 'Edit environment')}
                        title={t('编辑环境', 'Edit environment')}
                        onClick={() => setEditor({ kind: 'environments', item: env })}
                      >
                        <Pencil />
                      </button>
                    </div>
                  )}
                  {newEnvironment}
                </div>
                {env && (
                  <>
                    <div className="proj-subnav">
                      <div className="proj-pick">
                        <button aria-pressed={!database} onClick={() => setDatabase(false)}>
                          <Box />
                          {t('服务', 'Services')} · {services.length}
                        </button>
                        <button aria-pressed={database} onClick={() => setDatabase(true)}>
                          <Database />
                          {t('数据库', 'Databases')}
                        </button>
                      </div>
                      {!database && services.length > 0 && addService}
                    </div>
                    {database ? (
                      <PostgresService
                        key={env.id}
                        hosts={hosts}
                        selected={selected}
                        environmentId={env.id}
                      />
                    ) : !services.length ? (
                      <section className="proj-intro">
                        <span className="proj-icon">
                          <Box />
                        </span>
                        <h3>{t('添加第一个服务', 'Add a service')}</h3>
                        <p>
                          {t(
                            '连接仓库和主机，保存后即可预览和发布。',
                            'Choose a repository and host. Save before previewing a release.',
                          )}
                        </p>
                        {addService}
                      </section>
                    ) : (
                      <div className="proj-gallery">
                        {services.map((s) => {
                          const latest = logs.find((r) => r.service_id === s.id);
                          const host = hosts.find((h) => h.id === s.host_id);
                          const configure = (editing: boolean) =>
                            start({ environment: env.id, service: s, source: pickSource(s), editing });
                          return (
                            <article className="proj-tile" key={s.id}>
                              <div className="proj-row">
                                <span className="proj-icon">
                                  <Box />
                                </span>
                                <b>{s.name}</b>
                                <ReleaseState status={latest?.status || 'new'} />
                              </div>
                              <div className="proj-meta">
                                <GitBranch />
                                {s.repo} · {s.git_ref}
                              </div>
                              <div className="proj-meta">
                                <Server />
                                {host?.name || t('主机已移除', 'Host removed')} ·{' '}
                                {s.action === 'compose' ? 'Compose' : t('仅拉取', 'Fetch only')}
                              </div>
                              <div className="proj-actions">
                                <button disabled={busy} onClick={() => configure(true)}>
                                  <Pencil />
                                  {t('编辑', 'Edit')}
                                </button>
                                <button
                                  disabled={busy || latest?.status === 'running'}
                                  onClick={() => configure(false)}
                                >
                                  <Rocket />
                                  {t('发布服务', 'Deploy')}
                                </button>
                              </div>
                            </article>
                          );
                        })}
                      </div>
                    )}
                  </>
                )}
              </>
            )}
            {logs.length > 0 && (!project || !database) && (
              <Releases {...historyProps} compact releases={logs} />
            )}
          </>
        )}
      </div>
      <Modal
        open={Boolean(editor)}
        busy={busy}
        onClose={closeEditor}
        title={
          editor ? (
            <>
              <span>
                {editor.kind === 'projects'
                  ? editor.item
                    ? t('编辑项目', 'Edit project')
                    : t('新建项目', 'New project')
                  : editor.item
                    ? t('编辑环境', 'Edit environment')
                    : t('新建环境', 'New environment')}
              </span>
              <DirtyBadge dirty={editorDirty} />
            </>
          ) : null
        }
      >
        {editor && (
          <form
            onSubmit={save}
            onInput={() => setEditorDirty(true)}
            className="proj-box"
            style={{ padding: 0, border: 'none', background: 'transparent' }}
          >
            <label>
              {editor.kind === 'projects' ? t('项目名称', 'Project name') : t('环境名称', 'Environment name')}
              <input
                name="name"
                autoFocus
                required
                pattern=".*\S.*"
                maxLength={64}
                defaultValue={editor.item?.name}
                placeholder={editor.kind === 'projects' ? 'Acme' : 'staging'}
              />
            </label>
            {editor.kind === 'projects' && (
              <>
                <label>
                  {t('描述（可选）', 'Description (optional)')}
                  <textarea
                    name="description"
                    rows={3}
                    maxLength={500}
                    defaultValue={editor.item?.description}
                  />
                </label>
                {!editor.item && (
                  <p>
                    {t('将自动创建 production 环境。', 'A production environment is created automatically.')}
                  </p>
                )}
              </>
            )}
            <div className="proj-actions" style={{ justifyContent: 'flex-end', gap: 8 }}>
              {editor.item && (
                <Button
                  variant="danger"
                  disabled={busy}
                  icon={<Trash2 size={14} />}
                  onClick={() => editor.item && remove(editor.kind, editor.item)}
                >
                  {t('移除', 'Remove')}
                </Button>
              )}
              <Button variant="secondary" disabled={busy} onClick={closeEditor}>
                {t('取消', 'Cancel')}
              </Button>
              <Button type="submit" variant="primary" loading={busy}>
                {editor.item ? t('保存更改', 'Save changes') : t('创建', 'Create')}
              </Button>
            </div>
          </form>
        )}
      </Modal>
      <ConfirmModal
        open={confirmDiscardEditor}
        title={t('放弃未保存的更改？', 'Discard unsaved changes?')}
        impacts={[t('当前未保存的名称或描述修改将丢失', 'Unsaved edits to name or description will be discarded')]}
        confirmLabel={t('放弃并关闭', 'Discard & close')}
        onCancel={() => setConfirmDiscardEditor(false)}
        onConfirm={() => {
          setConfirmDiscardEditor(false);
          setEditorDirty(false);
          setEditor(undefined);
        }}
      />
      <ConfirmModal
        open={Boolean(pendingDelete)}
        title={
          pendingDelete
            ? t(`移除「${pendingDelete.item.name}」`, `Remove "${pendingDelete.item.name}"`)
            : ''
        }
        description={t(
          '确认从项目目录中移除该配置？',
          'Confirm removing this entry from the project catalog?',
        )}
        impacts={[
          t('仅移除目录记录（被引用的配置将被拦截）', 'Removes catalog metadata only (referenced entries are blocked)'),
          t('远端主机上的容器、镜像和目录文件不会被删除', 'Containers, images, and files on remote hosts are preserved'),
        ]}
        confirmLabel={t('确认移除', 'Remove')}
        busy={busy}
        onCancel={() => setPendingDelete(null)}
        onConfirm={() => void confirmRemove()}
      />
    </section>
  );
}
