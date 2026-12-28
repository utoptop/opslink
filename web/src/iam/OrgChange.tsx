import { useState } from 'react';
import { request } from '../lib/api';
import { Form, Notice, value, list, useGet, useText, type Detail } from '../workspaces/shared';
import {
  orgPath,
  type Approval,
  type Binding,
  type Member,
  type OrgDetail,
  type Team,
  type Workspace,
} from './model';
export type Change =
  | { action: 'member.invite' | 'member.set' | 'member.remove' | 'owner.transfer'; member?: Member }
  | { action: 'team.set' | 'team.remove'; team?: Team }
  | { action: 'team.bind' | 'team.unbind'; binding?: Binding }
  | { action: 'space.policy'; space: Workspace }
  | { action: 'review'; approval: Approval; approve: boolean }
  | { action: 'role.create' | 'adopt' | 'workspace.create' };

function Choices({
  name,
  label,
  options,
  selected = [],
}: {
  name: string;
  label: string;
  options: [string, string][];
  selected?: string[];
}) {
  return (
    <fieldset data-select={name === 'permissions' ? 'yes' : undefined}>
      <legend>{label}</legend>
      <div className="ws-checks">
        {options.map(([id, title]) => (
          <label key={id}>
            <input type="checkbox" name={name} value={id} defaultChecked={selected.includes(id)} />
            {title}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function BindingRole({ id }: { id: string }) {
  const t = useText();
  const [rev, set] = useState(0);
  const snap = useGet<Detail>(id ? '/workspaces/' + encodeURIComponent(id) : null, rev);
  const detail = snap?.data;
  const roles =
    detail?.roles?.filter(
      (r) =>
        !['owner', 'admin'].includes(r.name) &&
        r.permissions.every(
          (p) => !['team.manage', 'policy.manage', 'keys.manage', 'cloud.manage'].includes(p),
        ),
    ) || [];
  const names = roles.length ? roles.map((r) => r.name) : ['viewer', 'operator', 'developer', 'auditor'];
  const [choice, pick] = useState('viewer');
  return (
    <>
      {id && !snap && <Notice snapshot={snap} onRetry={() => set((n) => n + 1)} />}
      <label>
        {t('工作空间角色', 'Workspace role')}
        <select name="role" required value={choice} onChange={(e) => pick(e.target.value)}>
          <option value="" disabled>
            —
          </option>
          {names.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </select>
      </label>
      <div className="iam-chips">
        {roles
          .find((r) => r.name === choice)
          ?.permissions.map((p) => (
            <code key={p}>{p}</code>
          ))}
      </div>
    </>
  );
}

export function OrgChange({
  org,
  permissions,
  change,
  close,
  reload,
}: {
  org: OrgDetail;
  permissions: string[];
  change: Change;
  close: () => void;
  reload: () => void;
}) {
  const t = useText();
  const { action } = change;
  const member = 'member' in change ? change.member : undefined;
  const team = 'team' in change ? change.team : undefined;
  const binding = 'binding' in change ? change.binding : undefined;
  const space = change.action === 'space.policy' ? change.space : undefined;
  const [workspace, choose] = useState(binding?.workspace_id || '');
  const [role, assign] = useState(member?.role || '');
  const titles = {
    'member.invite': t('邀请成员', 'Invite member'),
    'member.set': member ? t('修改成员', 'Edit member') : t('添加组织成员', 'Add organization member'),
    'member.remove': t('移除组织成员', 'Remove organization member'),
    'owner.transfer': t('转移组织所有权', 'Transfer ownership'),
    'team.set': team ? t('编辑团队', 'Edit team') : t('创建团队', 'Create team'),
    'team.remove': t('删除团队', 'Delete team'),
    'team.bind': t('绑定团队', 'Bind team'),
    'team.unbind': t('解除团队绑定', 'Unbind team'),
    'space.policy': t('工作空间策略', 'Workspace policy'),
    review:
      change.action === 'review' && change.approve
        ? t('批准变更', 'Approve change')
        : t('拒绝变更', 'Reject change'),
    'role.create': t('新增全局角色', 'New global role'),
    adopt: t('接管旧版组织', 'Adopt legacy organization'),
    'workspace.create': t('新建工作空间', 'New workspace'),
  };
  const danger = [
    'member.remove',
    'team.remove',
    'team.unbind',
    'owner.transfer',
    'review',
    'space.policy',
    'adopt',
  ].includes(action);
  const description =
    action === 'adopt'
      ? t(
          '接管会导入成员和角色，并撤销旧邀请码和待处理计划。',
          'Adoption imports members and roles and invalidates legacy invitations and pending plans.',
        )
      : action === 'owner.transfer'
        ? t('新所有者将掌握组织管理权限。', 'The new owner will control this organization.')
        : t(
            '变更仅作用于当前组织。敏感操作可能需要另一位管理员审批。',
            'Changes apply to this organization. Sensitive operations may require a second administrator.',
          );
  const options = permissions.map((p): [string, string] => [p, p]);
  async function submit(f: FormData) {
    const v = (k: string) => value(f, k),
      username = member?.username || v('username'),
      denies = list(f, 'denies');
    const payload: Record<string, unknown> = { action, revision: org.revision };
    switch (action) {
      case 'workspace.create':
        return request<{ id: string }>('/workspaces', {
          method: 'POST',
          body: JSON.stringify({ organization_id: org.id, name: v('name') }),
        });
      case 'member.invite':
        Object.assign(payload, { username, role });
        break;
      case 'member.set':
        Object.assign(payload, {
          username,
          role,
          denies,
          disabled: f.has('disabled'),
          expires_at: v('expires') ? Math.floor(new Date(v('expires')).valueOf() / 1000) : null,
        });
        break;
      case 'member.remove':
      case 'owner.transfer':
        Object.assign(payload, { username });
        break;
      case 'team.set':
        Object.assign(payload, { team_id: team?.id, name: v('name'), user_ids: list(f, 'user_ids'), denies });
        break;
      case 'team.remove':
        Object.assign(payload, { team_id: team?.id });
        break;
      case 'team.bind':
        Object.assign(payload, { workspace_id: workspace, team_id: v('team_id'), role: v('role') });
        break;
      case 'team.unbind':
        Object.assign(payload, { workspace_id: binding?.workspace_id, team_id: binding?.team_id });
        break;
      case 'space.policy':
        Object.assign(payload, { workspace_id: space?.id, paused: f.has('paused'), denies });
        break;
      case 'role.create':
        Object.assign(payload, { name: v('name'), permissions: list(f, 'permissions') });
        break;
      case 'review':
        if (change.action === 'review')
          Object.assign(payload, { id: change.approval.id, approve: change.approve });
        break;
    }
    const result = await request<{ pending?: boolean; token?: string }>(orgPath(org.id), {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    return result;
  }
  const expires = member?.expires_at ? new Date(member.expires_at * 1000) : null;
  return (
    <Form
      title={titles[action]}
      close={close}
      submit={submit}
      done={reload}
      danger={danger}
      impacts={[description]}
    >
      <strong>
        {org.name} · {member?.username || team?.name || space?.name || org.id}
      </strong>
      {!danger && <p>{description}</p>}
      {['member.set', 'member.invite'].includes(action) && (
        <>
          {!member && (
            <label>
              {t('已有平台账号', 'Existing platform account')}
              <input
                name="username"
                required
                maxLength={48}
                onChange={(e) => {
                  const exists = org.members.some(
                    (m) => m.username === e.currentTarget.value.trim().toLowerCase(),
                  );
                  e.currentTarget.setCustomValidity(
                    action === 'member.set' && exists
                      ? t(
                          '该成员已存在，请在成员列表中编辑。',
                          'This member already exists. Edit them from the member list.',
                        )
                      : '',
                  );
                }}
              />
            </label>
          )}
          <label>
            {t('组织角色', 'Organization role')}
            <select value={role} onChange={(e) => assign(e.target.value)} required>
              <option disabled value="">
                —
              </option>
              {org.roles
                .filter(
                  (r) =>
                    r.name !== 'owner' &&
                    (r.name !== 'admin' ||
                      (org.role === 'owner' &&
                        (action === 'member.invite' ||
                          org.members.some((m) => m.role === 'admin' && !m.disabled)))),
                )
                .map((r) => (
                  <option key={r.name}>{r.name}</option>
                ))}
            </select>
          </label>
          {action === 'member.set' &&
            !member &&
            org.role === 'owner' &&
            !org.members.some((m) => m.role === 'admin' && !m.disabled) && (
              <p>{t('首位管理员需通过邀请加入。', 'Invite the first administrator using an invitation.')}</p>
            )}
          {action === 'member.invite' && (
            <p>
              {t(
                '邀请码有效期 24 小时，仅限受邀账号使用。受邀人需在「账号与安全 → 组织与权限 → 加入组织」确认。所有者可邀请已有普通成员升级为首位管理员。',
                'Invitations expire in 24 hours and must be accepted under Account & security → Organizations → Join organization. Owners can invite an existing member to become the first administrator.',
              )}
            </p>
          )}
          <div className="iam-chips">
            {org.roles
              .find((r) => r.name === role)
              ?.permissions.map((p) => (
                <code key={p}>{p}</code>
              ))}
          </div>
        </>
      )}
      {action === 'member.set' && (
        <>
          <label>
            {t('到期时间（本地时间，留空为长期）', 'Expiry in local time, blank for no expiry')}
            <input
              type="datetime-local"
              name="expires"
              step="1"
              defaultValue={
                expires
                  ? new Date(expires.getTime() - expires.getTimezoneOffset() * 60000)
                      .toISOString()
                      .slice(0, 19)
                  : ''
              }
            />
          </label>
          {member && (
            <label className="iam-toggle">
              <input type="checkbox" name="disabled" defaultChecked={member?.disabled} />
              {t('停用此组织成员', 'Disable organization membership')}
            </label>
          )}
        </>
      )}
      {['team.set', 'role.create', 'workspace.create'].includes(action) && (
        <label>
          {t('名称', 'Name')}
          <input name="name" required maxLength={64} defaultValue={team?.name} />
        </label>
      )}
      {action === 'team.set' && (
        <Choices
          name="user_ids"
          label={t('组织成员', 'Organization members')}
          options={org.members.map((m) => [m.user_id, m.username])}
          selected={team?.user_ids}
        />
      )}
      {action === 'role.create' && (
        <Choices
          name="permissions"
          label={t('角色权限', 'Role permissions')}
          options={options.filter(([id]) => !id.endsWith('.manage'))}
        />
      )}
      {action === 'space.policy' && (
        <label className="iam-toggle">
          <input name="paused" type="checkbox" defaultChecked={space?.paused} />
          {t('暂停工作空间访问', 'Pause workspace access')}
        </label>
      )}
      {['member.set', 'space.policy', 'team.set'].includes(action) && (
        <Choices
          name="denies"
          label={t('明确拒绝（优先于允许）', 'Explicit denial overrides grants')}
          options={options}
          selected={member?.denies || space?.denies || team?.denies}
        />
      )}
      {action === 'team.bind' && (
        <>
          <label>
            {t('工作空间', 'Workspace')}
            <select required value={workspace} onChange={(e) => choose(e.target.value)}>
              <option value="" disabled>
                —
              </option>
              {org.spaces.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            {t('团队', 'Team')}
            <select required name="team_id" defaultValue="" key={workspace}>
              <option value="" disabled>
                —
              </option>
              {org.teams
                .filter((g) => !org.bindings.some((b) => b.team_id === g.id && b.workspace_id === workspace))
                .map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
            </select>
          </label>
          <BindingRole id={workspace} key={'role' + workspace} />
        </>
      )}
      {binding && (
        <p>
          {org.teams.find((g) => g.id === binding.team_id)?.name} ·{' '}
          {org.spaces.find((s) => s.id === binding.workspace_id)?.name} · {binding.role}
        </p>
      )}
      {change.action === 'review' && (
        <>
          <p>
            {change.approval.actor} · {change.approval.action}
          </p>
          <pre className="iam-json">{JSON.stringify(change.approval.change, null, 2)}</pre>
        </>
      )}
      {['owner.transfer', 'adopt', 'review'].includes(action) && (
        <label className="iam-toggle">
          <input type="checkbox" required />
          {t('我已确认目标和影响范围', 'I reviewed the target and impact')}
        </label>
      )}
    </Form>
  );
}
