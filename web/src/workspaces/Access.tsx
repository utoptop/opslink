import { useState } from 'react';
import { KeyRound, Plus, ShieldPlus, Trash2, UserPlus } from 'lucide-react';
import {
  Form,
  Empty,
  Status,
  Groups,
  date,
  value,
  list,
  words,
  post,
  useWorkspace,
  useText,
  type Member,
  type Service,
  type Key,
} from './shared';
import { Button, EmptyState, Pagination, SearchInput, Select } from '../ui';

const delegatable = [
  'inventory.read',
  'monitor.read',
  'events.read',
  'cloud.read',
  'cloud.write',
  'cloud.sync',
  'cloud.propose',
  'plan.read',
  'plan.create',
];
function Permissions({ options, checked = [] }: { options: string[]; checked?: string[] }) {
  const t = useText();
  const names: Record<string, string> = {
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
type Action =
  | { kind: 'invite' | 'role' | 'service' | 'key' }
  | { kind: 'cleanup'; keys: Key[] }
  | { kind: 'member'; member: Member; action: string }
  | { kind: 'account'; account: Service; action: string }
  | { kind: 'token'; key: Key; action: string };
export function Access({ keys }: { keys: boolean }) {
  const { space, auth, url } = useWorkspace();
  const t = useText();
  const [dialog, show] = useState<Action>();
  const [service, select] = useState('');
  const [inviting, invite] = useState(true);
  const [keyQuery, setKeyQuery] = useState('');
  const [keyStatus, setKeyStatus] = useState('');
  const [keySort, setKeySort] = useState<'name' | 'expires' | 'last_used'>('name');
  const [keyPage, setKeyPage] = useState(1);
  const [pickedKeys, setPickedKeys] = useState<string[]>([]);
  const keyPageSize = 8;
  const services = space.services.filter((s) => !s.disabled);
  const expired = (k: Key) => k.expired ?? k.expires * 1000 <= Date.now();
  const inactive = space.keys.filter((k) => k.revoked || expired(k)).slice(0, 100);
  const editing = dialog?.kind === 'token' && dialog.action === 'edit' ? dialog.key : undefined;
  const editingAccount = dialog?.kind === 'account' && dialog.action === 'edit' ? dialog.account : undefined;
  const active =
    services.find((s) => s.id === (editing?.service_id || service)) ?? (!editing ? services[0] : undefined);
  const names: Record<string, string> = {
    edit: t('修改密钥授权', 'Edit policy'),
    remove: t('移除', 'Remove'),
    disable: t('停用', 'Disable'),
    enable: t('启用', 'Enable'),
    rotate: t('轮换', 'Rotate'),
    update: t('编辑', 'Edit'),
    revoke: t('撤销', 'Revoke'),
    delete: t('删除', 'Delete'),
  };
  const groupNames = (ids: string[]) =>
    ids.map((id) => space.groups.find((g) => g.id === id)?.name || id).join(' · ') ||
    t('全部可用组', 'All available groups');
  const roleOptions = space.roles.filter(
    (r) => r.name !== 'owner' && r.permissions.every((p) => space.permissions.includes(p)),
  );
  const member = dialog?.kind === 'member' ? dialog.member : undefined;
  const action = dialog && 'action' in dialog ? dialog.action : '';
  const titles = {
    invite: t('添加成员', 'Add member'),
    role: t('自定义角色', 'Create role'),
    service: t('新建服务账户', 'New service account'),
    key: t('签发密钥', 'Issue key'),
    cleanup: t('清理已撤销或过期密钥', 'Clear revoked or expired keys'),
    member: names[action] + ' · ' + member?.username,
    account: names[action] + ' · ' + (dialog?.kind === 'account' ? dialog.account.name : ''),
    token: names[action] + ' · ' + (dialog?.kind === 'token' ? dialog.key.name : ''),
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
      case 'account':
        return post(url + '/services', {
          id: dialog.account.id,
          action,
          ...(action === 'edit' ? { name, permissions, group_ids } : {}),
        });
      case 'cleanup':
        return post(url + '/keys', { action: 'cleanup', ids: dialog.keys.map((k) => k.id) });
      case 'token':
        return post(url + '/keys', {
          id: dialog.key.id,
          version: dialog.key.version,
          action,
          ...(action === 'edit'
            ? {
                service_id: dialog.key.service_id,
                name,
                permissions,
                group_ids,
                host_ids: words(value(f, 'hosts')),
                days: f.get('days') ? Number(f.get('days')) : undefined,
              }
            : {}),
          ...(action === 'rotate' ? { overlap_secs: Number(f.get('overlap')) } : {}),
        });
      case 'service':
        return post(url + '/services', { name, permissions, group_ids });
      case 'role':
        return post(url + '/roles', { name, permissions });
      case 'key':
        return post(url + '/keys', {
          name,
          service_id: active?.id,
          permissions,
          group_ids,
          host_ids: words(value(f, 'hosts')),
          days: Number(f.get('days')),
        });
      default:
        throw new Error();
    }
  }
  const invitation = dialog?.kind === 'invite' || action === 'update';
  const restricted = space.kind === 'personal';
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
                  '个人空间仅对本人开放。新建团队后可邀请其他账户。',
                  'Personal spaces are private. Create a team to invite others.',
                )}
              </p>
            )}
            {space.members.map((m) => (
              <div className="ws-line" key={m.username}>
                <div className="ws-grow">
                  <h3>
                    {m.username}
                    <code>{m.role}</code>
                    <Status value={m.disabled ? 'disabled' : 'active'} />
                  </h3>
                  <p>{groupNames(m.group_ids)}</p>
                </div>
                {m.role !== 'owner' && auth.username !== m.username && (
                  <div className="ws-row">
                    {['update', m.disabled ? 'enable' : 'disable', 'remove'].map((a) => (
                      <button key={a} onClick={() => show({ kind: 'member', member: m, action: a })}>
                        {names[a]}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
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
              <h2>{t('服务账户', 'Service accounts')}</h2>
              <button disabled={!space.groups.length} onClick={() => show({ kind: 'service' })}>
                <Plus size={15} />
                {titles.service}
              </button>
            </div>
            {!space.services.length && (
              <Empty>
                {t(
                  '先在资源清单建立资源组，再创建服务账户，签发独立密钥。',
                  'First create a group under Inventory, then create a service account to issue keys.',
                )}
              </Empty>
            )}
            {space.services.map((s) => (
              <div className="ws-line" key={s.id}>
                <div className="ws-grow">
                  <h3>
                    {s.name}
                    <Status value={s.disabled ? 'disabled' : 'active'} />
                  </h3>
                  <p>
                    {groupNames(s.group_ids)} · {s.permissions.join(' · ')}
                  </p>
                </div>
                <div className="ws-row">
                  {!s.disabled && (
                    <button onClick={() => show({ kind: 'account', account: s, action: 'edit' })}>
                      {names.update}
                    </button>
                  )}
                  <button
                    onClick={() =>
                      show({ kind: 'account', account: s, action: s.disabled ? 'enable' : 'disable' })
                    }
                  >
                    {names[s.disabled ? 'enable' : 'disable']}
                  </button>
                </div>
              </div>
            ))}
          </section>
          <section className="ws-card">
            <div className="ws-head">
              <h2>{t('工作空间 API 密钥', 'Workspace API keys')}</h2>
              <div className="ws-row">
                {inactive.length > 1 && (
                  <button onClick={() => show({ kind: 'cleanup', keys: inactive })}>
                    <Trash2 size={15} />
                    {titles.cleanup} · {inactive.length}
                  </button>
                )}
                <button className="ws-primary" disabled={!active} onClick={() => show({ kind: 'key' })}>
                  <KeyRound size={15} />
                  {titles.key}
                </button>
              </div>
            </div>
            <p>
              {t(
                '使用独立 Bearer 令牌访问此空间。接口前缀',
                'Bearer token scoped to this workspace. API prefix',
              )}{' '}
              <code>/api/v1{url}</code>
            </p>
            {(() => {
              const filteredKeys = space.keys
                .filter((k) => {
                  const svc = space.services.find((s) => s.id === k.service_id);
                  const st = k.revoked
                    ? 'revoked'
                    : expired(k)
                      ? 'expired'
                      : k.disabled || !svc || svc.disabled
                        ? 'disabled'
                        : 'active';
                  if (keyStatus && st !== keyStatus) return false;
                  const q = keyQuery.trim().toLowerCase();
                  if (q && ![k.name, k.hint, svc?.name || '', ...k.permissions].join(' ').toLowerCase().includes(q)) {
                    return false;
                  }
                  return true;
                })
                .sort((a, b) => {
                  if (keySort === 'expires') return a.expires - b.expires;
                  if (keySort === 'last_used') return (b.last_used || 0) - (a.last_used || 0);
                  return a.name.localeCompare(b.name);
                });
              const safePage = Math.min(keyPage, Math.max(1, Math.ceil(filteredKeys.length / keyPageSize)));
              const visibleKeys = filteredKeys.slice((safePage - 1) * keyPageSize, safePage * keyPageSize);
              const pickedInactive = inactive.filter((k) => pickedKeys.includes(k.id));
              return (
                <>
                  {space.keys.length > 0 && (
                    <div className="ui-toolbar">
                      <SearchInput
                        value={keyQuery}
                        onChange={(v) => {
                          setKeyQuery(v);
                          setKeyPage(1);
                        }}
                        placeholder={t('搜索密钥名称、前缀或权限', 'Search key name, prefix, or scope')}
                      />
                      <Select
                        aria-label={t('按状态筛选密钥', 'Filter keys by status')}
                        value={keyStatus}
                        onChange={(e) => {
                          setKeyStatus(e.target.value);
                          setKeyPage(1);
                        }}
                        style={{ width: 'auto' }}
                      >
                        <option value="">{t('全部状态', 'All states')}</option>
                        <option value="active">{t('有效', 'Active')}</option>
                        <option value="disabled">{t('已停用', 'Disabled')}</option>
                        <option value="revoked">{t('已撤销', 'Revoked')}</option>
                        <option value="expired">{t('已过期', 'Expired')}</option>
                      </Select>
                      <Select
                        aria-label={t('排序方式', 'Sort keys')}
                        value={keySort}
                        onChange={(e) => setKeySort(e.target.value as 'name' | 'expires' | 'last_used')}
                        style={{ width: 'auto' }}
                      >
                        <option value="name">{t('按名称排序', 'Sort by name')}</option>
                        <option value="expires">{t('按到期时间', 'Sort by expiry')}</option>
                        <option value="last_used">{t('按最近调用', 'Sort by last used')}</option>
                      </Select>
                    </div>
                  )}
                  {pickedInactive.length > 0 && (
                    <div className="ui-batch-bar">
                      <strong>
                        {t(
                          `已选 ${pickedInactive.length} 把可清理密钥`,
                          `${pickedInactive.length} inactive key(s) selected`,
                        )}
                      </strong>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <Button
                          size="sm"
                          variant="danger"
                          icon={<Trash2 size={13} />}
                          onClick={() => {
                            show({ kind: 'cleanup', keys: pickedInactive });
                            setPickedKeys([]);
                          }}
                        >
                          {t('批量删除', 'Delete selected')}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => setPickedKeys([])}>
                          {t('取消选择', 'Clear')}
                        </Button>
                      </div>
                    </div>
                  )}
                  {!space.keys.length ? (
                    <EmptyState
                      icon={<KeyRound size={22} />}
                      title={t('暂无工作空间 API 密钥', 'No workspace API keys yet')}
                      description={t(
                        '先创建服务账户，再为自动化脚本或 AI 客户端签发受限作用域的 ows_ 密钥。',
                        'Create a service account first, then issue scoped ows_ keys for scripts or AI clients.',
                      )}
                    />
                  ) : !filteredKeys.length ? (
                    <EmptyState
                      title={t('无匹配的 API 密钥', 'No matching API keys')}
                      actions={
                        <Button
                          onClick={() => {
                            setKeyQuery('');
                            setKeyStatus('');
                            setKeyPage(1);
                          }}
                        >
                          {t('重置筛选', 'Reset filters')}
                        </Button>
                      }
                    />
                  ) : (
                    <>
                      {visibleKeys.map((k) => {
                        const svc = space.services.find((s) => s.id === k.service_id);
                        const status = k.revoked
                          ? 'revoked'
                          : expired(k)
                            ? 'expired'
                            : k.disabled || !svc || svc.disabled
                              ? 'disabled'
                              : 'active';
                        const isInactive = Boolean(k.revoked || expired(k));
                        return (
                          <div className="ws-line" key={k.id}>
                            {isInactive && (
                              <input
                                type="checkbox"
                                aria-label={t(`选择密钥 ${k.name}`, `Select key ${k.name}`)}
                                checked={pickedKeys.includes(k.id)}
                                onChange={() =>
                                  setPickedKeys((prev) =>
                                    prev.includes(k.id) ? prev.filter((x) => x !== k.id) : [...prev, k.id],
                                  )
                                }
                              />
                            )}
                            <div className="ws-grow">
                              <h3>
                                {k.name}
                                <code>{k.hint}…</code>
                                <Status value={status} />
                              </h3>
                              <p>
                                {svc?.name} · {groupNames(k.group_ids)} ·{' '}
                                {k.host_ids.join(', ') || t('动态范围', 'Dynamic scope')}
                              </p>
                              <p>{k.permissions.join(' · ')}</p>
                              {(k.permissions.includes('cloud.read') || k.permissions.includes('cloud.write')) && (
                                <small style={{ display: 'block', marginBottom: '0.2rem' }}>
                                  {t('生效云 MCP 工具', 'Effective cloud MCP tools')}:{' '}
                                  <code>
                                    {[
                                      ...(k.permissions.includes('cloud.read') ? ['cloud_accounts_list'] : []),
                                      'cloud_api_call',
                                    ].join(' · ')}
                                  </code>
                                </small>
                              )}
                              <small>
                                {t('到期', 'Expires')} {date(k.expires)} · {t('上次调用', 'Last used')}{' '}
                                {date(k.last_used)}
                                {(k.overlap_until || 0) > Date.now() / 1000 &&
                                  ' · ' + t('旧密钥失效', 'Old token expires') + ' ' + date(k.overlap_until)}
                              </small>
                            </div>
                            {isInactive ? (
                              <button onClick={() => show({ kind: 'token', key: k, action: 'delete' })}>
                                <Trash2 size={15} />
                                {names.delete}
                              </button>
                            ) : (
                              <div className="ws-row">
                                {[
                                  ...(status === 'active' ? ['edit', 'rotate'] : []),
                                  ...(svc && !svc.disabled ? [k.disabled ? 'enable' : 'disable'] : []),
                                  'revoke',
                                ].map((a) => (
                                  <button key={a} onClick={() => show({ kind: 'token', key: k, action: a })}>
                                    {names[a]}
                                  </button>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                      <Pagination
                        page={safePage}
                        pageSize={keyPageSize}
                        total={filteredKeys.length}
                        onPageChange={setKeyPage}
                      />
                    </>
                  )}
                </>
              );
            })()}
          </section>
        </>
      )}
      {dialog && (
        <Form
          title={titles[dialog.kind]}
          close={() => show(undefined)}
          submit={submit}
          danger={dialog.kind === 'cleanup' || ['disable', 'remove', 'revoke', 'delete'].includes(action)}
          impacts={
            dialog.kind === 'cleanup'
              ? [
                  t(`永久删除 ${dialog.keys.length} 把已撤销/过期密钥`, `Permanently delete ${dialog.keys.length} inactive key(s)`),
                  t('历史审计日志与计划记录将继续保留', 'Audit logs and plan records are preserved'),
                ]
              : ['revoke', 'disable', 'delete', 'remove'].includes(action)
                ? [
                    t('目标凭据或成员将立即失去当前工作空间的后续访问权', 'Target credential or member immediately loses workspace access'),
                    t('已下发执行中的任务不受影响，历史审计记录保留', 'In-flight tasks continue; audit logs are retained'),
                  ]
                : undefined
          }
        >
          {(dialog.kind === 'cleanup' || action === 'delete') && (
            <p>
              {dialog.kind === 'cleanup' && (
                <strong>{dialog.keys.map((k) => k.name).join(' · ')}</strong>
              )}{' '}
              {t('密钥删除后无法恢复。审计与计划记录会保留。',
                'Key deletion is permanent. Audit records and plan history will be kept.')}
            </p>
          )}
          {invitation && (
            <>
              {!member && (
                <>
                  <p>
                    {t(
                      '仅限已有平台账号。请在「账号与安全」创建仅限工作空间的子账号。',
                      'Use an existing platform identity. Create workspace-only accounts under Identity.',
                    )}
                  </p>
                  <label>
                    {t('用户名', 'Username')}
                    <input name="username" required maxLength={64} />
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
                <select required name="role" defaultValue={member?.role || 'viewer'}>
                  {roleOptions.map((r) => (
                    <option key={r.name}>{r.name}</option>
                  ))}
                </select>
              </label>
              <Groups selected={member?.group_ids} />
            </>
          )}
          {(editing || editingAccount || ['role', 'service', 'key'].includes(dialog.kind)) && (
            <label>
              {t('名称', 'Name')}
              <input required name="name" defaultValue={editing?.name || editingAccount?.name} maxLength={48} />
            </label>
          )}
          {dialog.kind === 'role' && (
            <Permissions
              options={space.permissions.filter(
                (p) => !['team.manage', 'keys.manage', 'policy.manage', 'cloud.manage'].includes(p),
              )}
            />
          )}
          {(dialog.kind === 'service' || editingAccount) && (
            <>
              <Permissions
                options={delegatable.filter((p) => space.permissions.includes(p))}
                checked={editingAccount?.permissions ?? ['monitor.read']}
              />
              <Groups required selected={editingAccount?.group_ids} />
            </>
          )}
          {editing && (
            <p>
              {t(
                '保存会结束并行令牌。有效期留空则保留原到期时间。',
                'Saving ends token overlap. Leave validity blank to keep the original expiry.',
              )}
            </p>
          )}
          {(dialog.kind === 'key' || editing) && active && (
            <>
              <label>
                {t('服务账户', 'Service account')}
                <select disabled={!!editing} value={active.id} onChange={(e) => select(e.target.value)}>
                  {services.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </label>
              <div key={active.id} className="ws-stack">
                <Permissions
                  options={active.permissions}
                  checked={
                    editing?.permissions ?? [
                      active.permissions.includes('monitor.read') ? 'monitor.read' : active.permissions[0],
                    ]
                  }
                />
                {(active.permissions.includes('cloud.read') || active.permissions.includes('cloud.write')) && (
                  <p>
                    {t(
                      '服务账户和密钥均需授予 cloud.read / cloud.write。权限变更立即生效，MCP 与 REST 动态暴露 cloud_accounts_list 和 cloud_api_call，固定主机 ID 不限制云访问。',
                      'Grant cloud.read / cloud.write to both the service account and key. Changes take effect immediately across MCP and REST (cloud_accounts_list & cloud_api_call). Static host IDs do not restrict cloud access.',
                    )}
                  </p>
                )}
                <Groups
                  required
                  options={space.groups.filter(
                    (g) => !active.group_ids.length || active.group_ids.includes(g.id),
                  )}
                  selected={editing?.group_ids ?? active.group_ids}
                />
              </div>
              <label>
                {t('固定主机 ID（逗号分隔）', 'Static host IDs, comma separated')}
                <input name="hosts" defaultValue={editing?.host_ids.join(', ')} />
              </label>
              <p>
                {t(
                  '留空时动态跟随组内主机。plan.create 需要固定主机。cloud.read / cloud.write 支持两种范围，cloud.sync 和 cloud.propose 需留空。',
                  'Leave blank to follow hosts in the groups. plan.create requires fixed hosts. cloud.read and cloud.write support either mode. Leave blank for cloud.sync and cloud.propose.',
                )}
              </p>
              <label>
                {t('有效期（天）', 'Validity in days')}
                <input name="days" required={!editing} type="number" min={1} max={365}
                  defaultValue={editing ? '' : 7} placeholder={editing && date(editing.expires)} />
              </label>
            </>
          )}
          {action === 'rotate' && (
            <>
              <label>
                {t('新旧令牌并行时间', 'Old token overlap')}
                <select name="overlap">
                  {[0, 300, 900, 3600].map((s) => (
                    <option key={s} value={s}>
                      {s / 60} min
                    </option>
                  ))}
                </select>
              </label>
              <p>
                {t(
                  '并行期间两个令牌均可访问，疑似泄漏请设为零。',
                  'Both tokens work during overlap. Use zero if compromised.',
                )}
              </p>
            </>
          )}
          {action && !['update', 'edit', 'rotate', 'delete'].includes(action) && (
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
