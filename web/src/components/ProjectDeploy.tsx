import { useEffect, useState, type FormEvent } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Box,
  Check,
  ChevronDown,
  ExternalLink,
  GitBranch,
  History,
  Layers3,
  Link2,
  Loader2,
  LockKeyhole,
  Pencil,
  RefreshCw,
  Server,
  Trash2,
} from 'lucide-react';
import type { HostDto } from '../types';
import { BranchPicker, RepositoryPicker } from './RepositoryPicker';
import { ConfirmModal } from '../ui';
import {
  date,
  keyType,
  pathOf,
  pickSource,
  post,
  url,
  useText,
  type Catalog,
  type KeyInfo,
  type Mutation,
  type Plan,
  type Release,
  type Service,
  type Source,
} from './projectModel';

export type Draft = {
  environment?: string;
  service?: Service;
  source?: Source;
  keyId?: string;
  editing?: boolean;
};
type Props = Mutation & {
  draft: Draft;
  catalog: Catalog;
  keys: KeyInfo[];
  hosts: HostDto[];
  hostId: string;
  manage: () => void;
  back: () => void;
  saved: (environment: string) => void;
  launched: (id: string) => void;
  remove: (s: Service) => void;
  context?: string;
};
export function Deployment({
  draft,
  catalog,
  keys,
  hosts,
  hostId,
  manage,
  back,
  saved,
  launched,
  busy,
  act,
  tell,
  remove,
  context,
}: Props) {
  const t = useText();
  const github = keys.filter((k) => k.kind === 'github' && k.status !== 'disabled' && k.status !== 'expired');
  const service = draft.service;
  const [environment, selectEnvironment] = useState(draft.environment ?? '');
  const [editing, edit] = useState(draft.editing || !service);
  const [name, setName] = useState(service?.name || '');
  const [source, set] = useState<Source>(
    () =>
      draft.source || {
        host_id: hostId,
        key_id: draft.keyId || (github.length === 1 ? github[0].id : null),
        action: 'compose',
        git_ref: 'main',
        manifest: 'compose.yaml',
        repo: '',
      },
  );
  const [plan, preview] = useState<Plan>();
  const [browse, setBrowse] = useState(!!source.key_id || (!source.repo && github.length > 0));
  const [agreed, agree] = useState(false);
  const host = hosts.find((h) => h.id === source.host_id);
  const key = github.find((k) => k.id === source.key_id);
  const change = (value: Partial<Source>) => {
    preview(undefined);
    agree(false);
    set((prev) => ({ ...prev, ...value }));
  };
  const clear = (id: string | null) => change({ key_id: id, repo: '', git_ref: 'main' });
  useEffect(() => {
    if (plan) document.querySelector('.proj')?.scrollTo(0, 0);
    if (!source.host_id && hostId) set((prev) => ({ ...prev, host_id: hostId }));
  }, [hostId, source.host_id, plan]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!source.repo || !host || (source.key_id && !key) || (browse && !key)) return;
    void act(async () => {
      const spec = {
        ...source,
        repo: source.repo
          .trim()
          .replace(/^https:\/\/github\.com\//i, '')
          .replace(/\/$/, '')
          .replace(/\.git$/i, ''),
        git_ref: source.git_ref.trim(),
        manifest: source.action === 'pull' ? '' : source.manifest.trim(),
      };
      if (editing && environment) {
        await post('/catalog/services', {
          ...spec,
          name: name.trim(),
          environment_id: environment,
          id: service?.id,
          version: service?.version,
        });
        saved(environment);
        tell(t('已保存服务。预览版本后才能发布。', 'Service saved. Preview a release before deploying.'));
        return;
      }
      const result = await post<Plan>('/plan', { ...spec, service_id: service?.id });
      set(spec);
      preview(result);
      agree(false);
    });
  };
  const launch = () => {
    if (!plan || !agreed) return;
    void act(async () => {
      const result = await post<{ job: number }>('/' + encodeURIComponent(plan.id) + '/start', {
        confirm: source.repo,
      });
      launched(plan.id);
      tell(t('已提交发布任务', 'Release queued') + ' · #' + result.job);
    });
  };
  const isCompose = source.action === 'compose';
  const save = editing && environment;
  const invalid =
    busy ||
    !source.repo.trim() ||
    !source.git_ref.trim() ||
    !host ||
    (!!source.key_id && !key) ||
    (browse && !key);
  return (
    <>
      <header className="proj-title">
        <div>
          <button type="button" disabled={busy} className="proj-link" onClick={back}>
            <ArrowLeft />
            {context || t('返回项目', 'Back to projects')}
          </button>
          <h2>
            {plan
              ? t('核对发布计划', 'Review release')
              : service
                ? service.name
                : environment
                  ? t('添加服务', 'Add service')
                  : t('快速发布', 'Quick deploy')}
          </h2>
        </div>
        {!plan && service && (
          <div className="proj-row">
            {!editing && (
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  set(pickSource(service));
                  edit(true);
                }}
              >
                <Pencil />
                {t('编辑服务', 'Edit service')}
              </button>
            )}
            <button type="button" className="proj-delete" disabled={busy} onClick={() => remove(service)}>
              <Trash2 />
              {t('移除服务', 'Remove service')}
            </button>
          </div>
        )}
      </header>
      {plan ? (
        <section className="proj-box proj-confirm">
          <header>
            <h3>
              {isCompose ? t('部署 Compose 服务', 'Deploy Compose stack') : t('仅拉取源码', 'Fetch source')}
            </h3>
            <p>{t('10 分钟内有效', 'Valid for 10 minutes')}</p>
          </header>
          <dl className="proj-plan">
            <dt>{t('仓库', 'Repository')}</dt>
            <dd>
              {source.repo} · {source.git_ref}
            </dd>
            <dt>{t('提交', 'Commit')}</dt>
            <dd>
              <a href={url(source.repo, plan.revision)} target="_blank" rel="noreferrer">
                {plan.revision}
                <ExternalLink />
              </a>
            </dd>
            <dt>{t('目标主机', 'Target host')}</dt>
            <dd>
              {host?.name} · {host?.username}@{host?.hostname}:{host?.port}
            </dd>
            <dt>SSH</dt>
            <dd>{plan.fingerprint}</dd>
            <dt>{t('凭据', 'Credential')}</dt>
            <dd>{key?.label || t('公开仓库', 'Public')}</dd>
            <dt>{t('版本目录', 'Destination')}</dt>
            <dd>{pathOf(plan)}</dd>
            {isCompose && (
              <>
                {plan.checks && <>
                  <dt>{t('提交检查', 'Commit checks')}</dt>
                  <dd>{plan.checks.total} {t('项通过，安全检查', 'passed · security')} {plan.checks.security} · {plan.checks.sha.slice(0,12)}</dd>
                </>}
                <dt>Compose</dt>
                <dd>
                  <a
                    href={
                      'https://github.com/' + source.repo + '/blob/' + plan.revision + '/' + source.manifest
                    }
                    target="_blank"
                    rel="noreferrer"
                  >
                    {source.manifest}
                    <ExternalLink />
                  </a>
                  <br />
                  {plan.project}
                </dd>
              </>
            )}
          </dl>
          <p className="proj-attention">
            {isCompose
              ? t(
                  '将拉取固定摘要的镜像并更新服务。健康检查失败时，系统会尝试恢复上一已验证版本。请自行备份持久数据。',
                  'Pulls digest-pinned images and updates the stack. Failed health checks trigger a best-effort rollback to the previous verified release. Back up persistent data.',
                )
              : t('仅解压源码，不会启动服务。', 'Only extracts the source. No services will start.')}
          </p>
          <label className="proj-accept">
            <input type="checkbox" checked={agreed} onChange={(e) => agree(e.target.checked)} />
            {t('已核对主机、提交和操作范围', 'I verified the host, commit and action')}
          </label>
          <div className="proj-actions">
            <button
              disabled={busy}
              type="button"
              onClick={() => {
                preview(undefined);
                agree(false);
              }}
            >
              {t('返回修改', 'Edit')}
            </button>
            <button type="button" className="proj-primary" onClick={launch} disabled={!agreed || invalid}>
              {busy ? <Loader2 className="animate-spin" /> : <Check />}
              {isCompose ? t('确认部署', 'Deploy') : t('确认拉取', 'Fetch')}
            </button>
          </div>
        </section>
      ) : (
        <form className="proj-grid" onSubmit={submit}>
          <div className="proj-box">
            <header>
              <h3>{t('代码来源', 'Source')}</h3>
              <button type="button" onClick={manage} disabled={busy}>
                <GitBranch />
                {t('管理 Git 来源', 'Git sources')}
              </button>
            </header>
            <fieldset disabled={busy}>
              {!service && catalog.environments.length > 0 && (
                <label>
                  {t('关联环境', 'Project environment')}
                  <select value={environment} onChange={(e) => selectEnvironment(e.target.value)}>
                    <option value="">{t('快速发布（不保存服务）', 'Quick deploy (no saved service)')}</option>
                    {catalog.projects.map((p) => (
                      <optgroup key={p.id} label={p.name}>
                        {catalog.environments
                          .filter((e) => e.project_id === p.id)
                          .map((e) => (
                            <option key={e.id} value={e.id}>
                              {p.name} / {e.name}
                            </option>
                          ))}
                      </optgroup>
                    ))}
                  </select>
                </label>
              )}
              {save && (
                <label>
                  {t('服务名称', 'Service name')}
                  <input
                    required
                    maxLength={64}
                    value={name}
                    placeholder="api"
                    onChange={(e) => setName(e.target.value)}
                  />
                </label>
              )}
              {editing && (
                <div className="proj-pick">
                  <button
                    type="button"
                    aria-pressed={browse}
                    onClick={() => {
                      if (!browse) {
                        setBrowse(true);
                        clear(key?.id ?? github[0]?.id ?? null);
                      }
                    }}
                  >
                    <GitBranch />
                    {t('选择仓库', 'Repositories')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={!browse}
                    onClick={() => {
                      if (browse) {
                        setBrowse(false);
                        clear(key?.id ?? null);
                      }
                    }}
                  >
                    <Link2 />
                    {t('仓库链接', 'Repository URL')}
                  </button>
                </div>
              )}
              {editing ? (
                <>
                  {(github.length !== 0 || !browse) && (
                    <label>
                      {browse ? t('Git 来源', 'Git source') : t('访问方式', 'Access')}
                      <select
                        value={source.key_id || ''}
                        required={browse}
                        onChange={(e) => {
                          if (browse) clear(e.target.value);
                          else change({ key_id: e.target.value || null });
                        }}
                      >
                        <option value="" disabled={browse}>
                          {browse ? t('选择来源', 'Choose a source') : t('公开仓库', 'Public repository')}
                        </option>
                        {source.key_id && !key && (
                          <option disabled value={source.key_id}>
                            {t('来源已移除', 'Source removed')}
                          </option>
                        )}
                        {github.map((k) => (
                          <option value={k.id} key={k.id}>
                            {k.label} · {keyType(k)}
                          </option>
                        ))}
                      </select>
                    </label>
                  )}
                  {browse ? (
                    key ? (
                      <RepositoryPicker
                        key={key.id + '-' + key.version}
                        account={key.id}
                        value={source.repo}
                        choose={({ repo, git_ref }) => {
                          change({ repo, git_ref });
                          if (save && !name) setName(repo.split('/')[1]?.slice(0, 64) ?? '');
                        }}
                        manage={manage}
                      />
                    ) : !github.length ? (
                      <p>
                        {t(
                          '请先连接 GitHub App 或添加 GitHub 令牌。',
                          'Connect GitHub App or add a token first.',
                        )}
                      </p>
                    ) : null
                  ) : (
                    <label>
                      {t('仓库', 'Repository')}
                      <input
                        placeholder="owner/repository"
                        required
                        autoComplete="off"
                        spellCheck={false}
                        maxLength={240}
                        value={source.repo}
                        onChange={(e) => change({ repo: e.target.value })}
                      />
                    </label>
                  )}
                </>
              ) : (
                <div className="proj-mini">
                  <GitBranch />
                  <div>
                    <strong>{source.repo}</strong>
                    <p>
                      {key?.label ||
                        (source.key_id
                          ? t('来源已移除', 'Source removed')
                          : t('公开仓库', 'Public repository'))}
                    </p>
                  </div>
                </div>
              )}
              {browse && source.repo && key ? (
                <BranchPicker
                  key={key.id + ':' + source.repo}
                  account={key.id}
                  repo={source.repo}
                  value={source.git_ref}
                  change={(git_ref) => change({ git_ref })}
                />
              ) : (
                (!browse || !editing) && (
                  <label>
                    {t('分支、标签或 SHA', 'Branch, tag or SHA')}
                    <input
                      required
                      maxLength={240}
                      value={source.git_ref}
                      onChange={(e) => change({ git_ref: e.target.value })}
                    />
                  </label>
                )
              )}
              {!editing && (
                <p>
                  {t('本次指定的版本不会覆盖服务保存的默认分支。', 'Overrides apply only to this release.')}
                </p>
              )}
            </fieldset>
          </div>
          <div className="proj-box">
            <header>
              <h3>{t('发布目标', 'Destination')}</h3>
              <Server />
            </header>
            <fieldset disabled={busy}>
              <label>
                {t('目标主机', 'Target host')}
                <select
                  required
                  disabled={!editing}
                  value={source.host_id}
                  onChange={(e) => change({ host_id: e.target.value })}
                >
                  <option value="">{t('选择 SSH 主机', 'Choose SSH host')}</option>
                  {hosts.map((h) => (
                    <option value={h.id} key={h.id}>
                      {h.name} · {h.username}@{h.hostname}
                    </option>
                  ))}
                </select>
              </label>
              {!host?.known_host && (
                <p className="proj-warn">
                  {t(
                    '请在终端连接目标主机并核实 SSH 指纹，再预览发布。',
                    'Connect to the host in Terminal and verify its SSH fingerprint before previewing.',
                  )}
                </p>
              )}
              {editing ? (
                <div className="proj-pick">
                  <button
                    type="button"
                    aria-pressed={isCompose}
                    onClick={() => change({ action: 'compose', manifest: source.manifest || 'compose.yaml' })}
                  >
                    <Box />
                    {t('Compose 部署', 'Deploy Compose')}
                  </button>
                  <button type="button" aria-pressed={!isCompose} onClick={() => change({ action: 'pull' })}>
                    <Layers3 />
                    {t('仅拉取', 'Fetch only')}
                  </button>
                </div>
              ) : (
                <strong>{isCompose ? 'Docker Compose' : t('仅拉取', 'Fetch only')}</strong>
              )}
              {isCompose && (
                <label>
                  {t('Compose 文件路径', 'Compose file path')}
                  <input
                    readOnly={!editing}
                    value={source.manifest}
                    required
                    maxLength={240}
                    placeholder="compose.yaml"
                    onChange={(e) => change({ manifest: e.target.value })}
                  />
                </label>
              )}
              {isCompose && <p className="proj-info">{t(
                '该提交需通过 CI 和安全检查。请使用 @sha256:… 固定镜像，部署时不会重新构建。',
                'CI and security checks must pass for this commit. Pin each image by digest (@sha256:…). Deployment pulls the pinned images without rebuilding.',
              )}</p>}
              <p className="proj-info">
                <LockKeyhole />
                {save
                  ? t('保存服务不会触发部署。', 'Saving a service does not deploy it.')
                  : t('预览会固定提交，确认后才执行。', 'Only runs after reviewing the pinned commit.')}
              </p>
              <button type="submit" className="proj-primary" disabled={invalid || (!!save && !name.trim())}>
                {busy ? <Loader2 className="animate-spin" /> : <ArrowRight />}
                {save ? t('保存服务', 'Save service') : t('预览版本', 'Preview release')}
              </button>
            </fieldset>
          </div>
        </form>
      )}
    </>
  );
}

export function ReleaseState({ status }: { status: string }) {
  const t = useText();
  const labels: Record<string, string> = {
    running: t('进行中', 'Running'),
    unknown: t('待核实', 'Review'),
    failed: t('失败', 'Failed'),
    success: t('成功', 'Success'),
    reviewed: t('已核实', 'Reviewed'),
    new: t('尚未发布', 'No releases'),
  };
  return (
    <small className="proj-state" data-status={status}>
      {labels[status] || status}
    </small>
  );
}
type LogProps = Mutation & {
  releases: Release[];
  hosts: HostDto[];
  catalog: Catalog;
  pin: (item: Release, fixed: boolean) => void;
  onCompose: (id: string) => void;
  focus?: string;
  compact?: boolean;
};
export function Releases({
  releases,
  hosts,
  catalog,
  pin,
  onCompose,
  act,
  tell,
  busy,
  focus,
  compact,
}: LogProps) {
  const t = useText();
  const [expanded, expand] = useState<string | undefined>(focus);
  const [reviewingRelease, setReviewingRelease] = useState<Release | null>(null);
  const [query, set] = useState('');
  const [filter, show] = useState('');
  const [limit, count] = useState(compact ? 5 : 20);
  const rows = releases.filter(
    (r) =>
      (!filter || r.status === filter) &&
      [r.repo, r.revision, r.git_ref, r.actor, hosts.find((h) => h.id === r.host_id)?.name]
        .join(' ')
        .toLowerCase()
        .includes(query.toLowerCase().trim()),
  );
  return (
    <section className="proj-box proj-log">
      <header>
        <h3>
          <History />
          {t('发布历史', 'Deployments')}
        </h3>
        {!compact && (
          <div className="proj-row">
            <input
              type="search"
              placeholder={t('仓库、提交、主机…', 'Repository, commit, host…')}
              value={query}
              onChange={(e) => set(e.target.value)}
            />
            <select
              aria-label={t('发布状态', 'Release status')}
              value={filter}
              onChange={(e) => show(e.target.value)}
            >
              <option value="">{t('全部状态', 'All statuses')}</option>
              {['running', 'success', 'unknown', 'failed', 'reviewed'].map((s, i) => (
                <option key={s} value={s}>
                  {
                    [
                      t('进行中', 'Running'),
                      t('成功', 'Success'),
                      t('待核实', 'Review'),
                      t('失败', 'Failed'),
                      t('已核实', 'Reviewed'),
                    ][i]
                  }
                </option>
              ))}
            </select>
          </div>
        )}
      </header>
      {!rows.length && (
        <div className="proj-empty">
          <History />
          <h3>{t('暂无发布记录', 'No deployments')}</h3>
        </div>
      )}
      {rows.slice(0, limit).map((r) => {
        const service = catalog.services.find((s) => s.id === r.service_id);
        return (
          <article className="proj-release" key={r.id}>
            <button
              className="proj-expand"
              aria-expanded={expanded === r.id}
              onClick={() => expand(expanded === r.id ? undefined : r.id)}
            >
              <ReleaseState status={r.status} />
              <span>
                <b>{service?.name || r.repo}</b>
                <small>
                  {service ? r.repo + ' · ' : ''}
                  {r.git_ref}
                </small>
              </span>
              <span>
                {hosts.find((h) => h.id === r.host_id)?.name || '—'}
                <small>
                  {r.action === 'pull' ? t('仅拉取', 'Fetch') : 'Compose'} · {r.actor}
                </small>
              </span>
              <span>
                {date(r.created)}
                <small>
                  {r.revision.slice(0, 8)} {r.job && ' · #' + r.job}
                </small>
              </span>
              <ChevronDown />
            </button>
            {expanded === r.id && (
              <div className="proj-detail">
                <p>
                  {hosts.find((h) => h.id === r.host_id)?.name || '—'} ·{' '}
                  {r.action === 'compose' ? 'Compose' : t('仅拉取', 'Fetch only')} · {r.actor}
                </p>
                <p>{r.report}</p>
                <a href={url(r.repo, r.revision)} target="_blank" rel="noreferrer">
                  {r.git_ref} · {r.revision.slice(0, 12)}
                  <ExternalLink />
                </a>
                <code>{pathOf(r)}</code>
                <div className="proj-row">
                  {r.action === 'compose' && (
                    <button disabled={busy} onClick={() => onCompose(r.host_id)}>
                      <Box />
                      Compose
                    </button>
                  )}
                  {r.status === 'unknown' ? (
                    <button disabled={busy} onClick={() => setReviewingRelease(r)}>
                      {t('标记已核实', 'Mark reviewed')}
                    </button>
                  ) : (
                    r.status !== 'running' && (
                      <>
                        <button disabled={busy} onClick={() => pin(r, false)}>
                          <RefreshCw />
                          {t('获取最新', 'Use latest')}
                        </button>
                        <button disabled={busy} onClick={() => pin(r, true)}>
                          {t('复用此提交', 'Reuse commit')}
                        </button>
                      </>
                    )
                  )}
                </div>
              </div>
            )}
          </article>
        );
      })}
      {rows.length > limit && (
        <button type="button" className="proj-next" onClick={() => count(limit + 20)}>
          {t('加载更多', 'Load more')}
        </button>
      )}
      <ConfirmModal
        open={Boolean(reviewingRelease)}
        busy={busy}
        title={t('确认已在主机核实此发布', 'Confirm release verified on host')}
        impacts={
          reviewingRelease
            ? [
                `${t('仓库与提交', 'Repo & commit')}: ${reviewingRelease.repo} @ ${reviewingRelease.revision.slice(0, 12)}`,
                t('标记核实后将解除未知状态锁定，允许重新发起部署预览', 'Clears the unknown-state lock and re-enables deployment previews'),
              ]
            : []
        }
        confirmLabel={t('确认已核实', 'Mark reviewed')}
        onCancel={() => {
          if (!busy) setReviewingRelease(null);
        }}
        onConfirm={() => {
          if (!reviewingRelease) return;
          const r = reviewingRelease;
          setReviewingRelease(null);
          void act(async () => {
            await post('/' + r.id + '/review', { confirm: r.repo });
            tell(t('已记录人工核实', 'Review recorded'));
          });
        }}
      />
    </section>
  );
}
