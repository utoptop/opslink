import { useState } from 'react';
import { ArrowUpRight, KeyRound, ShieldCheck, ShieldPlus, UserPlus } from 'lucide-react';
import {
  Form,
  Status,
  Groups,
  date,
  value,
  list,
  post,
  useWorkspace,
  useGet,
  useText,
  type Member,
  type Key,
} from './shared';
import { EffectiveMatrix } from '../iam/Effective';
import { Button, EmptyState } from '../ui';
function Permissions({ options, checked = [] }: { options: string[]; checked?: string[] }) {
  const t = useText();
  const names: Record<string, string> = {
    'github.read': '读取 GitHub',
    'github.write': '写入 GitHub',
    'github.delete': '删除 GitHub 资源',
    'inventory.read': '查看资源',
    'inventory.manage': '管理资源',
    'monitor.read': '查看监控',
    'cloud.read': '云 API 只读与账号列表',
    'cloud.write': '云 API 写入与控制',
    'cloud.sync': '代同步云资源',
    'cloud.propose': '提交云变更',
    'cloud.manage': '管理云账户',
    'audit.read': '查看审计',
    'team.manage': '管理团队',
    'keys.manage': '管理密钥',
    'plan.read': '查看计划',
    'plan.create': '提交计划',
    'plan.approve': '审批计划',
    'policy.manage': '变更策略',
    'events.read': '查看事件',
  };
  return (
    <fieldset data-select>
      <legend>{t('权限', 'Permissions')}</legend>
      <div className="ws-checks">
        {options.map((p) => (
          <label key={p}>
            <input type="checkbox" name="permissions" value={p} defaultChecked={checked.includes(p)} />
            <span>
              {t(names[p] || p, p)}
              <small>{p}</small>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}
type Action = { kind: 'invite' | 'role' } | { kind: 'member'; member: Member; action: string };
export function Access({ keys }: { keys: boolean }) {
  const { space, auth, url, onOpenAccessCenter, onIdentity, revision } = useWorkspace();
  const t = useText();
  const [dialog, show] = useState<Action>();
  const [inviting, invite] = useState(true);
  const [query, search] = useState('');
  const [focus, inspect] = useState('');
  const [chosen, pick] = useState('viewer');
  const directory = useGet<Array<{ username: string; disabled: boolean }>>(
    dialog?.kind === 'invite' && auth.role === 'admin' && !auth.workspace_only ? '/auth/users' : null,
    revision,
  );
  const filtered = space.members.filter((m) =>
    [m.username, m.role].join(' ').toLowerCase().includes(query.trim().toLowerCase()),
  );
  const searchLabel = t('按成员或角色搜索', 'Find members or roles');
  const expired = (k: Key) => k.expired ?? k.expires * 1000 <= Date.now();
  const names: Record<string, string> = {
    remove: t('移除', 'Remove'),
    disable: t('停用', 'Disable'),
    enable: t('启用', 'Enable'),
    update: t('编辑', 'Edit'),
  };
  const groupNames = (ids: string[]) =>
    ids.map((id) => space.groups.find((g) => g.id === id)?.name || id).join(' · ') ||
    t('全部可用组', 'All available groups');
  const roleOptions = space.roles.filter(
    (r) =>
      r.name !== 'owner' &&
      (r.name !== 'admin' || space.role === 'owner') &&
      r.permissions.every((p) => space.permissions.includes(p)),
  );
  const member = dialog?.kind === 'member' ? dialog.member : undefined;
  const action = dialog && 'action' in dialog ? dialog.action : '';
  const titles = {
    invite: t('添加成员', 'Add member'),
    role: t('自定义角色', 'Create role'),
    member: names[action] + ' · ' + member?.username,
  };
  function submit(f: FormData) {
    const name = value(f, 'name'),
      permissions = list(f, 'permissions'),
      group_ids = list(f, 'group_ids');
    switch (dialog?.kind) {
      case 'invite':
      case 'member':
        return post(url + '/members', {
          username: member?.username || value(f, 'username'),
          action: action || (inviting ? 'invite' : 'add'),
          ...(!action || action === 'update' ? { role: value(f, 'role'), group_ids } : {}),
        });
      case 'role':
        return post(url + '/roles', { name, permissions });
      default:
        throw new Error();
    }
  }
  const invitation = dialog?.kind === 'invite' || action === 'update';
  const restricted = space.kind === 'personal';
  const activeKeyCount = space.keys.filter((k) => {
    const svc = space.services.find((s) => s.id === k.service_id);
    return !k.revoked && !expired(k) && !k.disabled && Boolean(svc && !svc.disabled);
  }).length;
  return (
    <>
      {!keys ? (
        <>
          <section className="ws-card">
            <div className="ws-head">
              <h2>
                {t('成员', 'Members')} · {space.members.length}
              </h2>
              {!restricted && (
                <button
                  className="ws-primary"
                  onClick={() => {
                    pick('viewer');
                    invite(true);
                    show({ kind: 'invite' });
                  }}
                >
                  <UserPlus size={15} />
                  {titles.invite}
                </button>
              )}
            </div>
            {restricted && (
              <p>
                {t(
                  '个人空间仅对本人开放。新建团队后可邀请其他账号。',
                  'Personal spaces are private. Create a team to invite others.',
                )}
              </p>
            )}
            {!restricted && (
              <div className="ws-head">
                <input
                  value={query}
                  type="search"
                  placeholder={searchLabel}
                  aria-label={searchLabel}
                  onChange={(e) => search(e.target.value)}
                />
                {onIdentity && auth.role === 'admin' && !auth.workspace_only && (
                  <button onClick={() => onIdentity('users')}>
                    {t('前往账号与安全创建账号', 'Create account in Identity')}
                    <ArrowUpRight size={14} />
                  </button>
                )}
              </div>
            )}
            {!filtered.length && <p>{t('未找到匹配成员', 'No matching members')}</p>}
            {filtered.map((m) => (
              <div className="ws-line" key={m.username}>
                <div className="ws-grow">
                  <h3>
                    {m.username}
                    <code>{m.role}</code>
                    <Status value={m.disabled ? 'disabled' : 'active'} />
                  </h3>
                  <p>{groupNames(m.group_ids)}</p>
                </div>
                {space.organization_id && onIdentity && auth.role === 'admin' && !auth.workspace_only && (
                  <button
                    aria-expanded={focus === m.username}
                    onClick={() => inspect(focus === m.username ? '' : m.username)}
                  >
                    {t('查看权限', 'Inspect access')}
                  </button>
                )}
                {roleOptions.some((r) => r.name === m.role) && auth.username !== m.username && (
                  <div className="ws-row">
                    {['update', m.disabled ? 'enable' : 'disable', 'remove'].map((a) => (
                      <button
                        key={a}
                        onClick={() => {
                          pick(m.role);
                          show({ kind: 'member', member: m, action: a });
                        }}
                      >
                        {names[a]}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
            {focus && space.organization_id && space.members.some((m) => m.username === focus) && (
              <EffectiveMatrix
                org={space.organization_id}
                workspace={space.id}
                user={focus}
                revision={revision}
              />
            )}
          </section>
          <section className="ws-card">
            <div className="ws-head">
              <h2>{t('角色与权限', 'Roles & permissions')}</h2>
              {!restricted && (
                <button onClick={() => show({ kind: 'role' })}>
                  <ShieldPlus size={15} />
                  {titles.role}
                </button>
              )}
            </div>
            {space.roles.map((r) => (
              <details key={r.name}>
                <summary>
                  {r.name} · {r.permissions.length}
                </summary>
                <div className="ws-row">
                  {r.permissions.map((p) => (
                    <code key={p}>{p}</code>
                  ))}
                </div>
              </details>
            ))}
          </section>
        </>
      ) : (
        <>
          <section className="ws-card">
            <div className="ws-head">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <KeyRound size={20} />
                <div>
                  <h2>
                    {t('客户端密钥已统一收口至「授权中心」', 'Client keys moved to unified Access Center')}
                  </h2>
                  <p style={{ margin: '4px 0 0' }}>
                    {t(
                      '不再在工作空间内重复维护发 Key 表单。所有绑定本空间的客户端密钥（含既有 ows_ 密钥与新签发密钥）、后台独立运行托付、主机/云账户权限矩阵、安全护栏与权限模拟测试，均在「授权中心」一页完成配置。',
                      'Duplicate key issuance forms have been unified. Manage all workspace-scoped keys (including existing ows_ keys), unattended delegation, host/cloud matrices, guardrails, and Dry-Run testing in the Access Center.',
                    )}
                  </p>
                </div>
              </div>
              {onOpenAccessCenter ? (
                <Button
                  variant="primary"
                  icon={<ArrowUpRight size={15} />}
                  onClick={() => onOpenAccessCenter(space.id)}
                >
                  {t('前往授权中心（按此空间筛选）', 'Open Access Center (filtered)')}
                </Button>
              ) : (
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 6,
                    fontSize: '0.84rem',
                    opacity: 0.85,
                  }}
                >
                  <ShieldCheck size={15} />
                  {t(
                    '请联系平台管理员在主控台「授权中心」管理密钥',
                    'Ask a platform admin to manage keys in Access Center',
                  )}
                </span>
              )}
            </div>
            <div className="ws-facts" style={{ marginTop: 12 }}>
              <div>
                {t('工作空间作用域', 'Workspace scope')}
                <strong>
                  {space.name} (<code>{space.id}</code>)
                </strong>
              </div>
              <div>
                {t('既有 ows_ 密钥总数', 'Existing ows_ keys')}
                <strong>{space.keys.length}</strong>
              </div>
              <div>
                {t('当前有效密钥', 'Active keys')}
                <strong>{activeKeyCount}</strong>
              </div>
              <div>
                {t('兼容 REST 前缀', 'Compatible REST prefix')}
                <strong>
                  <code>/api/v1{url}</code>
                </strong>
              </div>
            </div>
          </section>

          <section className="ws-card">
            <div className="ws-head">
              <h2>
                {t('本空间既有 ows_ 密钥概览', 'Existing workspace ows_ keys')} · {space.keys.length}
              </h2>
              {onOpenAccessCenter && (
                <Button
                  size="sm"
                  variant="secondary"
                  icon={<ArrowUpRight size={14} />}
                  onClick={() => onOpenAccessCenter(space.id)}
                >
                  {t('在授权中心编辑或新建', 'Edit or create in Access Center')}
                </Button>
              )}
            </div>
            {!space.keys.length ? (
              <EmptyState
                icon={<KeyRound size={22} />}
                title={t('此空间暂无既有 ows_ 密钥', 'No existing ows_ keys in this workspace')}
                description={t(
                  '前往「授权中心」新建客户端密钥并选择此工作空间作为作用域，即可一步完成主机与云账户授权及后台独立托付。',
                  'Create a client key scoped to this workspace in Access Center to authorize hosts, cloud accounts, and unattended mode in one step.',
                )}
                actions={
                  onOpenAccessCenter ? (
                    <Button
                      variant="primary"
                      icon={<ArrowUpRight size={15} />}
                      onClick={() => onOpenAccessCenter(space.id)}
                    >
                      {t('前往授权中心新建密钥', 'Create key in Access Center')}
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              space.keys.map((k) => {
                const svc = space.services.find((s) => s.id === k.service_id);
                const status = k.revoked
                  ? 'revoked'
                  : expired(k)
                    ? 'expired'
                    : k.disabled || !svc || svc.disabled
                      ? 'disabled'
                      : 'active';
                return (
                  <div className="ws-line" key={k.id}>
                    <div className="ws-grow">
                      <h3>
                        {k.name}
                        <code>{k.hint}…</code>
                        <Status value={status} />
                      </h3>
                      <p>
                        {svc?.name || t('默认服务', 'Default service')} · {groupNames(k.group_ids)} ·{' '}
                        {k.permissions.join(' · ')}
                      </p>
                      <small>
                        {t('到期', 'Expires')} {date(k.expires)} · {t('上次调用', 'Last used')}{' '}
                        {date(k.last_used)}
                      </small>
                    </div>
                    {onOpenAccessCenter && (
                      <Button
                        size="sm"
                        variant="secondary"
                        icon={<ArrowUpRight size={14} />}
                        onClick={() => onOpenAccessCenter(space.id)}
                      >
                        {t('去管理', 'Manage')}
                      </Button>
                    )}
                  </div>
                );
              })
            )}
          </section>
        </>
      )}
      {dialog && (
        <Form
          title={titles[dialog.kind]}
          close={() => show(undefined)}
          submit={submit}
          danger={['disable', 'remove'].includes(action)}
          impacts={
            ['disable', 'remove'].includes(action)
              ? [
                  t(
                    '目标成员将立即失去当前工作空间的后续访问权',
                    'Target member immediately loses workspace access',
                  ),
                  t(
                    '已下发执行中的任务不受影响，历史审计记录保留',
                    'In-flight tasks continue; audit logs are retained',
                  ),
                ]
              : undefined
          }
        >
          {invitation && (
            <>
              {!member && (
                <>
                  <p>
                    {t(
                      '请先在「账号与安全」中创建账号。受管工作空间仅能绑定现有组织成员，敏感授权需经独立审批。',
                      'Create accounts under Identity. Managed workspaces require existing organization members and may require independent approval.',
                    )}
                  </p>
                  <label>
                    {t('用户名', 'Username')}
                    <input name="username" list="ws-available-members" required maxLength={48} />
                    <datalist id="ws-available-members">
                      {directory?.data
                        ?.filter((u) => !u.disabled && !space.members.some((m) => m.username === u.username))
                        .map((u) => (
                          <option key={u.username} value={u.username} />
                        ))}
                    </datalist>
                  </label>
                  <label>
                    {t('加入方式', 'Method')}
                    <select value={String(inviting)} onChange={(e) => invite(e.target.value === 'true')}>
                      <option value="true">{t('生成邀请码', 'Generate invitation')}</option>
                      <option value="false">{t('直接授权', 'Add directly')}</option>
                    </select>
                  </label>
                </>
              )}
              <label>
                {t('角色', 'Role')}
                <select required name="role" value={chosen} onChange={(e) => pick(e.target.value)}>
                  {roleOptions.map((r) => (
                    <option key={r.name}>{r.name}</option>
                  ))}
                </select>
              </label>
              <div className="iam-chips">
                {roleOptions
                  .find((r) => r.name === chosen)
                  ?.permissions.map((p) => (
                    <code key={p}>{p}</code>
                  ))}
              </div>
              {chosen === 'admin' ? (
                <p>
                  {t(
                    '管理员拥有全部资源组权限，包括未来新建的组。',
                    'Workspace administrators cover every resource group, including future groups.',
                  )}
                </p>
              ) : (
                <Groups selected={member?.group_ids} />
              )}
            </>
          )}
          {dialog.kind === 'role' && (
            <>
              <label>
                {t('名称', 'Name')}
                <input required name="name" maxLength={48} />
              </label>
              <Permissions
                options={space.permissions.filter(
                  (p) => !['team.manage', 'keys.manage', 'policy.manage', 'cloud.manage'].includes(p),
                )}
              />
            </>
          )}
          {action && !['update'].includes(action) && (
            <p>
              {action === 'enable'
                ? t('重新启用后，原有授权可能恢复。', 'Existing access may resume.')
                : t(
                    '此操作将中止后续访问。已执行的操作无法撤回。',
                    'Further access will be denied. Executed changes cannot be undone.',
                  )}
            </p>
          )}
        </Form>
      )}
    </>
  );
}
