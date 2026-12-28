import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Check, ClipboardCheck, Eye, ShieldAlert } from 'lucide-react';
import { request } from '../lib/api';
import { useText } from '../components/projectModel';
import { Button, ErrorBanner, Input, Modal, Select, StatusBadge, useToast } from '../ui';
import { SearchField } from './Shared';
import {
  decodeFile,
  encodeFile,
  errorText,
  list,
  object,
  str,
  time,
  type Obj,
  type Plan,
  type Query,
  type Result,
  type Scope,
  type Text,
} from './model';

const dump = (value: unknown) => JSON.stringify(value, null, 2);
const bodyFields: Record<string, string[]> = {
  'repos.create': ['name', 'description?', 'private'],
  'orgs.create_repo': ['name', 'description?', 'private'],
  'branches.create': ['ref', 'sha'],
  'tags.create': ['ref', 'sha'],
  'contents.put': ['branch', 'sha?', 'message', 'content'],
  'contents.delete': ['branch', 'sha', 'message'],
  'commits.batch': ['branch', 'base_sha', 'message', 'files'],
  'issues.create': ['title', 'body?', 'labels?', 'assignees?'],
  'comments.create': ['body'],
  'pulls.create': ['title', 'head', 'base', 'body?', 'draft'],
  'pulls.merge': ['sha', 'merge_method'],
  'releases.create': ['tag_name', 'target_commitish?', 'name?', 'body?', 'draft', 'prerelease'],
  'workflows.dispatch': ['ref', 'inputs?'],
  'labels.create': ['name', 'color', 'description?'],
  'milestones.create': ['title', 'description?'],
};
function fieldLabel(key: string, t: Text) {
  const cn: Record<string, string> = {
    owner: '所有者',
    repo: '仓库',
    ref: '引用',
    sha: '提交或文件 SHA',
    path: '文件路径',
    title: '标题',
    branch: '工作分支',
    base_sha: '基准提交 SHA',
    content: '文件正文',
    files: '文件列表',
    message: '提交说明',
    body: '正文',
    labels: '标签',
    assignees: '指派用户',
    head: '源分支',
    base: '目标分支',
    draft: '草稿',
    merge_method: '合并方式',
    tag_name: '标签名',
    target_commitish: '目标版本',
    name: '名称',
    prerelease: '预发布',
    description: '描述',
    private: '私有仓库',
    inputs: '输入参数',
    number: '编号',
  };
  return cn[key] ? t(cn[key] + ' · ' + key, key) : key;
}
function parseObject(raw: string, t: Text) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw || '{}');
  } catch {
    throw new Error(t('JSON 格式错误', 'Invalid JSON'));
  }
  if (parsed !== object(parsed)) throw new Error(t('请输入 JSON 对象', 'Enter a JSON object'));
  return parsed as Obj;
}
const refPrefix = (operation: string) =>
  operation === 'branches.create' ? 'refs/heads/' : operation === 'tags.create' ? 'refs/tags/' : '';

function Fields({ body, operation, names }: { body: Obj; operation: string; names: string[] }) {
  const t = useText();
  return names.map((field) => {
    const name = field.replace('?', '');
    const required = name !== field ? false : name !== 'content';
    const key = 'body.' + name;
    const value = body[name];
    const title = fieldLabel(name, t);
    if (['draft', 'private', 'prerelease'].includes(name))
      return (
        <label key={key} className="gh-check">
          <input
            type="checkbox"
            name={key}
            defaultChecked={
              typeof value === 'boolean'
                ? value
                : name === 'private' || (name === 'draft' && operation === 'releases.create')
            }
          />
          {title}
        </label>
      );
    if (name === 'merge_method')
      return (
        <label key={key}>
          {title}
          <Select name={key}>
            <option>merge</option>
            <option>squash</option>
            <option>rebase</option>
          </Select>
        </label>
      );
    if (name === 'files' || name === 'inputs')
      return (
        <label key={key}>
          {title} · JSON
          <textarea
            name={key}
            required={required}
            rows={name === 'files' ? 7 : 3}
            spellCheck={false}
            defaultValue={value ? dump(value) : ''}
            placeholder={name === 'files' ? '[{"path":"docs/help.md","content":"…"}]' : '{}'}
          />
        </label>
      );
    if (name === 'content' || name === 'body')
      return (
        <label key={key}>
          {title}
          <textarea
            name={key}
            required={required}
            rows={name === 'content' ? 12 : 5}
            spellCheck={false}
            defaultValue={name === 'content' ? decodeFile(value) : str(value)}
          />
        </label>
      );
    return (
      <label key={key}>
        {title}
        <Input
          required={required}
          name={key}
          defaultValue={Array.isArray(value) ? value.join(', ') : str(value)}
          placeholder={
            name === 'ref' && refPrefix(operation)
              ? refPrefix(operation) + 'feature/...'
              : ['labels', 'assignees'].includes(name)
                ? t('以逗号分隔', 'Comma separated')
                : undefined
          }
        />
      </label>
    );
  });
}
function formBody(names: string[], operation: string, form: FormData, t: Text) {
  const body: Obj = {};
  for (const field of names) {
    const name = field.replace('?', '');
    const key = 'body.' + name;
    const value = String(form.get(key) || '');
    if (!value.trim() && field.endsWith('?')) continue;
    if (name === 'content') body.content = encodeFile(value);
    else if (name === 'ref' && !value.startsWith('refs/')) body.ref = refPrefix(operation) + value.trim();
    else if (name === 'inputs') body.inputs = parseObject(value, t);
    else if (name === 'files') {
      const files = JSON.parse(value);
      if (
        !Array.isArray(files) ||
        !files.length ||
        files.some((f) => typeof f?.path !== 'string' || typeof f?.content !== 'string')
      ) {
        throw new Error(t('每个文件需要 path 和 content', 'Provide path and content for each file'));
      }
      body.files = files;
    } else if (['draft', 'private', 'prerelease'].includes(name)) body[name] = form.has(key);
    else if (['labels', 'assignees'].includes(name))
      body[name] = value
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean);
    else body[name] = value.trim();
  }
  return body;
}

export function Operation({
  scope,
  preset,
  close,
  review,
}: {
  scope: Scope;
  preset: Query;
  close: () => void;
  review: (plan: Plan) => void;
}) {
  const t = useText();
  const [search, query] = useState('');
  const [selected, set] = useState(preset.operation);
  const [raw, toggle] = useState(false);
  const [error, fail] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, show] = useState<Result>();
  const idem = useRef({ request: '', id: '' });
  const op = scope.catalog.find((c) => c.name === selected);
  const read = op?.risk === 'read';
  const installationOwner =
    scope.account.auth_kind === 'github_app' &&
    (selected === 'repos.create' || selected === 'orgs.create_repo')
      ? scope.account.github_login
      : undefined;
  const params = selected === preset.operation ? preset.params || {} : {};
  const body = selected === preset.operation ? preset.body || {} : {};
  const fields = bodyFields[selected];
  const pathVariables = Array.from((op?.path || '').matchAll(/\{(\w+)\}/g), (m) => m[1]);
  const pathParams = pathVariables.filter((k) => !['repo', 'owner'].includes(k));
  const inputs = Object.fromEntries(Object.entries(params).filter(([k]) => !pathParams.includes(k)));
  const repoRequired = pathVariables.includes('repo') || selected === 'code.search';
  const ownerRequired = repoRequired || pathVariables.includes('owner');
  const allowOwner = ownerRequired || selected.startsWith('packages.') || selected === 'repos.list';
  const options = scope.catalog.filter((c) =>
    [c.name, c.description, c.path].join(' ').toLowerCase().includes(search.trim().toLowerCase()),
  );
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!op || busy) return;
    const values = new FormData(e.currentTarget);
    const value = (k: string) => String(values.get(k) || '').trim();
    fail('');
    show(undefined);
    setBusy(true);
    try {
      const args = parseObject(value('params'), t);
      for (const name of pathParams) {
        const field = value('param.' + name);
        if (field) args[name] = field;
      }
      const data = read
        ? undefined
        : fields && !raw
          ? formBody(fields, selected, values, t)
          : parseObject(value('body'), t);
      const payload = {
        account_id: scope.account.id,
        operation: op.name,
        owner: installationOwner
          ? ownerRequired
            ? installationOwner
            : undefined
          : value('owner') || undefined,
        repo: value('repo') || undefined,
        params: args,
        body: data && Object.keys(data).length ? data : undefined,
        page: read ? Number(value('page')) : undefined,
        per_page: read ? Number(value('per_page')) : undefined,
      };
      const contents = JSON.stringify(payload);
      if (!read && idem.current.request !== contents) {
        // Repeat a preview with the same request ID after an uncertain connection.
        idem.current = {
          request: contents,
          id: Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
            b.toString(16).padStart(2, '0'),
          ).join(''),
        };
      }
      const res = await request<Result & { plan?: Plan }>('/github/operations', {
        method: 'POST',
        body: JSON.stringify({ ...payload, idempotency_key: read ? undefined : idem.current.id }),
      });
      if (read) show(res);
      else if (
        res.plan?.account_id === scope.account.id &&
        res.plan.operation === selected &&
        res.plan.digest
      )
        review(res.plan);
      else
        throw new Error(
          t('未收到与此操作匹配的预览，请检查审批记录。', 'No matching preview. Check the approval history.'),
        );
    } catch (err) {
      fail(errorText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      open
      size="lg"
      title={t('GitHub 操作', 'GitHub operations') + ' · ' + scope.account.label}
      busy={busy}
      onClose={close}
    >
      <div className="gh-stack">
        {!preset.operation && (
          <>
            <SearchField
              label={t('搜索可用操作', 'Search operations')}
              value={search}
              set={(q) => {
                query(q);
                set('');
                show(undefined);
                toggle(false);
                fail('');
              }}
            />
            <Select
              value={selected}
              disabled={busy}
              aria-label={t('操作', 'Operation')}
              onChange={(e) => {
                set(e.target.value);
                show(undefined);
                fail('');
                toggle(false);
              }}
            >
              <option value="">
                {t('选择操作', 'Select operation')} ({options.length})
              </option>
              {options.map((c) => (
                <option key={c.name} value={c.name}>
                  {c.name} · {c.method}
                </option>
              ))}
            </Select>
          </>
        )}
        {op && (
          <form onSubmit={submit} key={selected} onChange={() => show(undefined)}>
            <fieldset className="gh-form" disabled={busy}>
              <div className="gh-wrap">
                <StatusBadge
                  tone={read ? 'neutral' : op.risk === 'danger' ? 'danger' : 'warning'}
                  label={op.risk}
                />
                <strong>{op.name}</strong>
                <code>
                  {op.method} {op.path}
                </code>
              </div>
              <p>{op.description}</p>
              {installationOwner && (
                <p>
                  {t('创建到当前安装账号，需人工审批', 'Create for this installation with manual approval')} ·
                  @{installationOwner}
                </p>
              )}
              {allowOwner && (
                <div className="gh-fields">
                  <label>
                    {fieldLabel('owner', t)}
                    <Input
                      name="owner"
                      required={ownerRequired}
                      readOnly={!!installationOwner}
                      defaultValue={
                        installationOwner || preset.owner || (repoRequired ? scope.repository?.owner : '')
                      }
                    />
                  </label>
                  {repoRequired && (
                    <label>
                      {fieldLabel('repo', t)}
                      <Input name="repo" required defaultValue={preset.repo || scope.repository?.repo} />
                    </label>
                  )}
                </div>
              )}
              {pathParams.map((k) => (
                <label key={k}>
                  {fieldLabel(k, t)}
                  <Input
                    name={'param.' + k}
                    required={op.name !== 'contents.get'}
                    defaultValue={str(params[k])}
                  />
                </label>
              ))}
              {read && (
                <>
                  <label>
                    {t('查询参数', 'Query parameters')} · JSON{' '}
                    <textarea name="params" spellCheck={false} rows={3} defaultValue={dump(inputs)} />
                  </label>
                  <div className="gh-fields">
                    <label>
                      {t('页码', 'Page')}
                      <Input
                        type="number"
                        name="page"
                        min={1}
                        max={1000}
                        defaultValue={preset.page || 1}
                        required
                      />
                    </label>
                    <label>
                      {t('每页', 'Per page')}
                      <Input
                        type="number"
                        name="per_page"
                        min={1}
                        max={100}
                        defaultValue={preset.per_page || 20}
                        required
                      />
                    </label>
                  </div>
                </>
              )}
              {!read && (
                <>
                  {fields && (
                    <label className="gh-check">
                      <input type="checkbox" checked={raw} onChange={(e) => toggle(e.target.checked)} />
                      {t('高级 JSON 编辑（切换会重置正文）', 'Advanced JSON (switching resets content)')}
                    </label>
                  )}
                  {fields && !raw ? (
                    <Fields operation={op.name} names={fields} body={body} />
                  ) : (
                    <label>
                      {t('变更内容', 'Request body')} · JSON
                      <textarea rows={6} name="body" spellCheck={false} defaultValue={dump(body)} />
                    </label>
                  )}
                  <p>
                    {t(
                      '先生成变更计划，批准后才会发送到 GitHub。请勿输入令牌或其他密钥。',
                      'A plan is created first. Only approved changes are sent to GitHub. Keep secrets out of the request.',
                    )}
                  </p>
                </>
              )}
              {error && <ErrorBanner message={error} />}
              <Button variant="primary" type="submit" loading={busy} icon={<Eye size={14} />}>
                {read ? t('查询', 'Run query') : t('预览变更', 'Preview changes')}
              </Button>
            </fieldset>
          </form>
        )}
        {result && (
          <section>
            <p>
              {t('上游结果为外部数据', 'External data')} · HTTP {result.meta.status}
            </p>
            <pre>{dump(result.data)}</pre>
          </section>
        )}
      </div>
    </Modal>
  );
}

export function Review({
  scope,
  plan,
  close,
  done,
}: {
  scope: Scope;
  plan: Plan;
  close: () => void;
  done: () => void;
}) {
  const t = useText();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [error, fail] = useState('');
  const [approved, agree] = useState(false);
  const [now, tick] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => tick(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const expired = plan.expires_at * 1000 <= now;
  const pending = plan.status === 'pending' && !expired;
  const preview = object(plan).preview;
  const files = list(object(preview).files);
  const snapshot = files.length ? { ...object(preview), files: undefined } : preview;
  const body =
    plan.body && plan.operation === 'contents.put'
      ? {
          ...plan.body,
          content: decodeFile(plan.body.content) ?? plan.body.content,
        }
      : plan.body;
  async function decide(decision: 'approve' | 'reject' | 'cancel') {
    if (
      busy ||
      !pending ||
      uncertain ||
      plan.account_id !== scope.account.id ||
      (decision === 'approve' && !approved)
    )
      return;
    setBusy(true);
    fail('');
    try {
      const result = await request<{ status: string }>(
        '/github/plans/' + encodeURIComponent(plan.id) + '/decision',
        {
          method: 'POST',
          body: JSON.stringify({ digest: plan.digest, decision }),
        },
      );
      toast.push(
        plan.operation + ' · ' + result.status,
        ['failed', 'unknown'].includes(result.status) ? 'danger' : 'success',
      );
      done();
    } catch (err) {
      setUncertain(true);
      fail(errorText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      open
      size="lg"
      busy={busy}
      onClose={close}
      title={
        <>
          <ClipboardCheck size={18} />
          {t('审核变更', 'Review change')}
        </>
      }
      footer={
        pending && !uncertain ? (
          <>
            <Button disabled={busy} variant="ghost" onClick={() => void decide('cancel')}>
              {t('取消计划', 'Cancel plan')}
            </Button>
            <Button disabled={busy} onClick={() => void decide('reject')}>
              {t('拒绝', 'Reject')}
            </Button>
            <Button
              disabled={!approved || busy}
              loading={busy}
              variant={plan.risk === 'danger' ? 'danger-solid' : 'primary'}
              icon={<Check size={14} />}
              onClick={() => void decide('approve')}
            >
              {t('批准并执行', 'Approve & execute')}
            </Button>
          </>
        ) : (
          <Button onClick={done}>{t('查看审批记录', 'View history')}</Button>
        )
      }
    >
      <div className="gh-stack">
        <div className="gh-wrap" data-autofocus tabIndex={0}>
          <strong>{plan.operation}</strong>
          <StatusBadge status={expired && plan.status === 'pending' ? 'expired' : plan.status} />
          <StatusBadge label={plan.risk} tone={plan.risk === 'danger' ? 'danger' : 'warning'} />
        </div>
        <dl className="gh-data">
          <div>
            <dt>{t('账号', 'Account')}</dt>
            <dd>
              {scope.account.label} · {plan.account_id}
            </dd>
          </div>
          <div>
            <dt>{t('目标', 'Target')}</dt>
            <dd>
              <code>
                {plan.method} {plan.path}
              </code>
            </dd>
          </div>
          <div>
            <dt>{t('发起者', 'Actor')}</dt>
            <dd>{plan.actor || '—'}</dd>
          </div>
          <div>
            <dt>{t('有效期至', 'Expires')}</dt>
            <dd>{time(plan.expires_at)}</dd>
          </div>
          <div>
            <dt>{t('摘要', 'Digest')}</dt>
            <dd>
              <code>{plan.digest}</code>
            </dd>
          </div>
          {plan.trace_id && (
            <div>
              <dt>Trace</dt>
              <dd>
                <code>{plan.trace_id}</code>
              </dd>
            </div>
          )}
          {plan.reviewer && (
            <div>
              <dt>{t('审核人', 'Reviewer')}</dt>
              <dd>{plan.reviewer}</dd>
            </div>
          )}
          {plan.job_id != null && (
            <div>
              <dt>{t('任务编号', 'Job')}</dt>
              <dd>{plan.job_id}</dd>
            </div>
          )}
          {plan.result_status != null && (
            <div>
              <dt>{t('执行结果', 'Result')}</dt>
              <dd>{plan.result_status}</dd>
            </div>
          )}
        </dl>
        {snapshot != null && (
          <section>
            <h3>{t('影响范围与差异', 'Impact and changes')}</h3>
            <pre>{dump(snapshot)}</pre>
          </section>
        )}
        {files.map((file, i) => (
          <section key={i}>
            <h3>{str(file.path)}</h3>
            <div className="gh-fields gh-diff">
              <div>
                <span>− {t('修改前', 'Before')}</span>
                <pre>{str(file.before)}</pre>
              </div>
              <div>
                <span>+ {t('修改后', 'After')}</span>
                <pre>{str(file.after)}</pre>
              </div>
            </div>
          </section>
        ))}
        {(plan.params || body) && (
          <section>
            <h3>{t('提交参数', 'Submitted parameters')}</h3>
            <pre>{dump({ params: plan.params, body })}</pre>
          </section>
        )}
        {pending && !uncertain && (
          <label className="gh-check">
            <input type="checkbox" checked={approved} onChange={(e) => agree(e.target.checked)} />
            <ShieldAlert size={16} />
            {t('我已核对目标和变更内容，并确认影响范围。', 'I reviewed the target, changes and impact.')}
          </label>
        )}
        {error && (
          <ErrorBanner
            message={
              error +
              ' · ' +
              t('请先核对审批记录，不要重复执行。', 'Check the history before any further action.')
            }
          />
        )}
      </div>
    </Modal>
  );
}
