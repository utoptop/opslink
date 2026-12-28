import { useState } from 'react';
import { Check, ShieldCheck, UserRound } from 'lucide-react';
import { Pagination } from '../ui';
import { useText } from '../workspaces/shared';
export type User = {
  workspace_only?: boolean;
  username: string;
  role: string;
  disabled: boolean;
  mfa: boolean;
};
export function Directory({
  items,
  username,
  busy,
  edit,
  mutate,
}: {
  items: User[];
  username?: string;
  busy: boolean;
  edit: (action: 'mfa' | 'reset', username: string) => void;
  mutate: (action: string, username: string) => void;
}) {
  const t = useText();
  const [query, search] = useState('');
  const [filter, select] = useState('');
  const [active, choose] = useState('');
  const [page, set] = useState(1);
  const roles: Record<string, string> = {
    workspace: t('限工作空间', 'Workspace only'),
    viewer: t('只读成员', 'Viewer'),
    approver: t('审批员', 'Approver'),
    admin: t('管理员', 'Administrator'),
  };
  const results = items.filter(
    (u) =>
      u.username.toLowerCase().includes(query.toLowerCase().trim()) &&
      (!filter || filter === (u.workspace_only ? 'workspace' : u.role)) &&
      (!active || (active === 'disabled' ? u.disabled : active === 'enabled' ? !u.disabled : !u.mfa)),
  );
  const current = Math.max(1, Math.min(page, Math.ceil(results.length / 10)));
  const label = t('查找账号', 'Find account');
  return (
    <section className="ops-panel iam-people">
      <h3>
        {t('平台账号', 'Platform accounts')} · {results.length}
      </h3>
      <p>
        {t(
          '每位成员使用独立账号。组织角色和工作空间权限可在「组织与权限」中查看。',
          'Each person has a separate account. Inspect organization roles and workspace access in Organizations.',
        )}
      </p>
      <div className="iam-filters">
        <input
          aria-label={label}
          placeholder={label}
          type="search"
          value={query}
          onChange={(e) => {
            search(e.target.value);
            set(1);
          }}
        />
        <select
          aria-label={t('按角色筛选', 'Filter by role')}
          value={filter}
          onChange={(e) => {
            select(e.target.value);
            set(1);
          }}
        >
          <option value="">{t('全部角色', 'All roles')}</option>
          {Object.entries(roles).map(([id, n]) => (
            <option key={id} value={id}>
              {n}
            </option>
          ))}
        </select>
        <select
          aria-label={t('按状态筛选', 'Filter by status')}
          value={active}
          onChange={(e) => {
            choose(e.target.value);
            set(1);
          }}
        >
          <option value="">{t('全部状态', 'All statuses')}</option>
          <option value="enabled">{t('启用', 'Active')}</option>
          <option value="disabled">{t('停用', 'Disabled')}</option>
          <option value="single">{t('未启用 MFA', 'No MFA')}</option>
        </select>
      </div>
      {results.slice((current - 1) * 10, current * 10).map((u) => (
        <div className="iam-record user-row" key={u.username}>
          <div>
            <strong>
              {u.role === 'admin' ? <ShieldCheck size={15} /> : <UserRound size={15} />} {u.username}
            </strong>{' '}
            {username === u.username && <small>{t('当前账号', 'You')}</small>}
            <p>
              {roles[u.workspace_only ? 'workspace' : u.role] || u.role} ·{' '}
              {u.mfa ? 'TOTP ✓' : t('单因素', 'Single factor')} ·{' '}
              <span className={u.disabled ? 'iam-denied' : 'iam-granted'}>
                {u.disabled ? t('停用', 'Disabled') : t('启用', 'Active')}
              </span>
            </p>
          </div>
          {u.role !== 'admin' && u.username !== username && (
            <div className="ops-flex">
              <button disabled={busy} onClick={() => edit('mfa', u.username)}>
                {u.mfa ? t('更换 TOTP', 'Change TOTP') : t('绑定 TOTP', 'Link TOTP')}
              </button>
              <button disabled={busy} onClick={() => edit('reset', u.username)}>
                {t('重置密码', 'Reset password')}
              </button>
              <button disabled={busy} onClick={() => mutate('revoke', u.username)}>
                {t('注销会话', 'End sessions')}
              </button>
              <button disabled={busy} onClick={() => mutate(u.disabled ? 'enable' : 'disable', u.username)}>
                {u.disabled ? t('启用', 'Enable') : t('停用', 'Disable')}
              </button>
              <button disabled={busy} className="iam-danger" onClick={() => mutate('delete', u.username)}>
                {t('删除', 'Delete')}
              </button>
            </div>
          )}
          {username === u.username && <Check size={16} />}
        </div>
      ))}
      {!results.length && <p>{t('未找到匹配账号', 'No matching accounts')}</p>}
      <Pagination page={current} pageSize={10} total={results.length} onPageChange={set} />
    </section>
  );
}
