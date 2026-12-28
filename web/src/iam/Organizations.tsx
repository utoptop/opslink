import { useState } from 'react';
import { Audit } from './Audit';
import {
  History,
  Building2,
  ClipboardCheck,
  KeyRound,
  Users,
  Layers3,
  Plus,
  RefreshCw,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import { Empty, Form, Notice, post, useGet, useText, value } from '../workspaces/shared';
import { EffectiveMatrix } from './Effective';
import { orgPath, stamp, type Iam, type OrgDetail } from './model';
import { OrgChange, type Change } from './OrgChange';
import '../workspaces/workspaces.css';

export type IamLink = { organization: string; workspace: string };
type Props = {
  username: string;
  member?: boolean;
  selection?: IamLink;
  select?: (s: IamLink, open?: boolean) => void;
  initial?: 'members' | 'permissions';
};
export function Organizations({ username, selection, select, initial, member }: Props) {
  const t = useText();
  const [rev, set] = useState(0);
  const [dialog, show] = useState<'create' | 'join'>();
  const refresh = () => set((n) => n + 1);
  const snapshot = useGet<Iam>('/iam', rev);
  const iam = snapshot?.data;
  const current = selection?.organization;
  const selected =
    iam?.username === username
      ? iam.organizations?.find((x) => x.id === current) || (!current ? iam.organizations?.[0] : undefined)
      : undefined;
  const detail = useGet<OrgDetail>(selected?.can_manage ? orgPath(selected.id) : null, rev);
  const org = detail?.data;
  const switchOrg = (id: string) => select?.({ organization: id, workspace: '' });
  return (
    <div className="iam-stack">
      <div className="iam-row">
        <div className="ops-flex">
          <Building2 size={18} />
          <select
            aria-label={t('切换组织', 'Switch organization')}
            value={selected?.id || ''}
            onChange={(e) => switchOrg(e.target.value)}
          >
            {!selected && (
              <option value="" disabled>
                {t('请选择组织', 'Choose organization')}
              </option>
            )}
            {iam?.username === username &&
              iam.organizations?.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name} · {o.role}
                </option>
              ))}
          </select>
          <button aria-label={t('刷新组织', 'Refresh organizations')} onClick={refresh}>
            <RefreshCw size={14} />
          </button>
        </div>
        <div className="ops-flex">
          <button onClick={() => show('join')}>{t('加入组织', 'Join organization')}</button>
          {!member && (
            <button className="primary" onClick={() => show('create')}>
              <Plus size={14} />
              {t('新建组织', 'Create organization')}
            </button>
          )}
        </div>
      </div>
      <Notice snapshot={snapshot} onRetry={refresh} />
      {iam && iam.username !== username && (
        <p role="alert">
          {t('登录账号已变更，请刷新。', 'The signed-in identity changed. Reload the page.')}
        </p>
      )}
      {iam?.username === username && !iam.organizations?.length && (
        <Empty>
          {t(
            '尚无组织。可以新建组织或使用邀请码加入。',
            'Create an organization or join with an invitation.',
          )}
        </Empty>
      )}
      {selected?.can_manage && <Notice snapshot={detail} onRetry={refresh} />}
      {selected && !selected.can_manage && (
        <section className="ops-panel">
          <h3>
            {selected.name} · {selected.role}
          </h3>
          <p>
            {t(
              '仅组织所有者和管理员可查看成员与权限。',
              'Only owners and administrators can manage organization access.',
            )}
          </p>
          {selected.spaces.map((s) => (
            <button key={s.id} onClick={() => select?.({ organization: selected.id, workspace: s.id }, true)}>
              {s.name}
            </button>
          ))}
        </section>
      )}
      {selected && !selected.can_manage && selected.role === 'auditor' && (
        <Audit key={selected.id} org={selected.id} />
      )}
      {iam && org && org.id === selected?.id && selected.can_manage && (
        <Directory
          key={org.id}
          org={org}
          iam={iam}
          member={member}
          reload={refresh}
          selection={selection}
          select={select}
          initial={initial}
        />
      )}
      {dialog && (
        <Form
          title={
            dialog === 'join' ? t('加入组织', 'Join organization') : t('新建组织', 'Create organization')
          }
          close={() => show(undefined)}
          submit={(f) =>
            dialog === 'join'
              ? post('/iam/join', { token: value(f, 'token') })
              : post('/iam/organizations', { name: value(f, 'name') })
          }
          done={(result) => {
            switchOrg(result?.id || '');
            refresh();
          }}
        >
          {dialog === 'join' ? (
            <label>
              {t('组织邀请码', 'Organization invitation')}
              <input name="token" type="password" required autoComplete="off" />
            </label>
          ) : (
            <label>
              {t('组织名称', 'Organization name')}
              <input name="name" required maxLength={64} />
            </label>
          )}
        </Form>
      )}
    </div>
  );
}

function Directory({
  org,
  iam,
  reload,
  selection,
  select,
  initial,
  member: restricted,
}: { org: OrgDetail; iam: Iam; reload: () => void } & Omit<Props, 'username'>) {
  const t = useText();
  const tabs = [
    ['members', Users, t('组织成员', 'Members'), org.members.length],
    ['teams', Layers3, t('团队', 'Teams'), org.teams.length],
    ['roles', KeyRound, t('全局角色', 'Global roles'), org.roles.length],
    ['spaces', Building2, t('空间绑定', 'Workspaces'), org.spaces.length],
    ['permissions', ShieldCheck, t('权限预览', 'Effective access'), undefined],
    ['approvals', ClipboardCheck, t('审批', 'Reviews'), org.approvals.length],
    ['audit', History, t('组织审计', 'Audit'), undefined],
  ] as const;
  const [tab, open] = useState<(typeof tabs)[number][0]>(initial || 'members');
  const [query, search] = useState('');
  const [change, set] = useState<{ change: Change; version: OrgDetail }>();
  const show = (change: Change) => set({ change, version: org });
  const [workspace, choose] = useState(selection?.workspace || org.spaces[0]?.id || '');
  const [user, pick] = useState(
    org.members.find((m) => m.username === iam.username)?.username || org.members[0]?.username || '',
  );
  const owner = org.role === 'owner';
  const pane = t('搜索名称或角色', 'Search names or roles');
  const matching = (...values: string[]) =>
    values.join(' ').toLowerCase().includes(query.trim().toLowerCase());
  const preview = (username: string) => {
    pick(username);
    open('permissions');
    search('');
  };
  const spaceName = (id: string) => org.spaces.find((s) => s.id === id)?.name || id;
  const teamName = (id: string) => org.teams.find((g) => g.id === id)?.name || id;
  return (
    <>
      {org.legacy && (
        <div className="iam-row ops-panel">
          <p>
            {t(
              '旧版组织为只读模式。接管前请先核对成员及权限。',
              'Legacy organization. Review members and access before adopting it.',
            )}
          </p>
          {owner && (
            <button onClick={() => show({ action: 'adopt' })}>
              {t('接管旧版组织', 'Adopt legacy organization')}
            </button>
          )}
        </div>
      )}
      <nav className="iam-tabs" aria-label={t('组织权限管理', 'Organization access')}>
        {tabs
          .filter(([id]) => !org.legacy || id !== 'audit')
          .map(([id, Icon, label, count]) => (
            <button
              key={id}
              aria-current={id === tab ? 'page' : undefined}
              onClick={() => {
                open(id);
                search('');
              }}
            >
              <Icon size={14} />
              {label}
              {count !== undefined && <small>{count}</small>}
            </button>
          ))}
      </nav>
      {tab === 'audit' ? (
        <Audit org={org.id} members={org.members} />
      ) : (
        <section className="ops-panel">
          {tab !== 'permissions' && (
            <div className="iam-row">
              <input
                type="search"
                value={query}
                placeholder={pane}
                aria-label={pane}
                onChange={(e) => search(e.target.value)}
              />
              {!org.legacy && (
                <div className="ops-flex">
                  {tab === 'members' && (
                    <>
                      <button onClick={() => show({ action: 'member.invite' })}>
                        {t('生成邀请', 'Invite')}
                      </button>
                      <button onClick={() => show({ action: 'member.set' })}>
                        <UserPlus size={14} />
                        {t('添加组织成员', 'Add member')}
                      </button>
                    </>
                  )}
                  {tab === 'teams' && (
                    <button onClick={() => show({ action: 'team.set' })}>
                      <Plus size={14} />
                      {t('创建团队', 'Create team')}
                    </button>
                  )}
                  {tab === 'roles' && (
                    <button onClick={() => show({ action: 'role.create' })}>
                      <Plus size={14} />
                      {t('新增全局角色', 'Create role')}
                    </button>
                  )}
                  {tab === 'spaces' && (
                    <>
                      <button
                        disabled={!org.spaces.length || !org.teams.length}
                        onClick={() => show({ action: 'team.bind' })}
                      >
                        {t('绑定团队', 'Bind team')}
                      </button>
                      {owner && !restricted && (
                        <button onClick={() => show({ action: 'workspace.create' })}>
                          <Plus size={14} />
                          {t('新建工作空间', 'New workspace')}
                        </button>
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
          )}
          {tab === 'members' &&
            org.members
              .filter((m) => matching(m.username, m.role))
              .map((member) => (
                <div className="iam-record" key={member.user_id}>
                  <div>
                    <strong>{member.username}</strong> <code>{member.role}</code>
                    <p>
                      {member.disabled
                        ? t('停用', 'Disabled')
                        : member.expires_at && member.expires_at * 1000 <= Date.now()
                          ? t('已过期', 'Expired')
                          : t('启用', 'Enabled')}
                      {member.expires_at ? ' · ' + stamp(member.expires_at) : ''} · {t('拒绝', 'Denied')}{' '}
                      {member.denies.length}
                    </p>
                  </div>
                  <div className="ops-flex">
                    <button onClick={() => preview(member.username)}>
                      {t('查看权限', 'Inspect access')}
                    </button>
                    {!org.legacy &&
                      member.username !== iam.username &&
                      member.role !== 'owner' &&
                      (owner || member.role !== 'admin') && (
                        <>
                          <button onClick={() => show({ action: 'member.set', member })}>
                            {t('编辑', 'Edit')}
                          </button>
                          {owner &&
                            !member.disabled &&
                            member.role === 'admin' &&
                            !member.expires_at &&
                            !member.denies.length && (
                              <button onClick={() => show({ action: 'owner.transfer', member })}>
                                {t('转移所有权', 'Transfer ownership')}
                              </button>
                            )}
                          <button
                            className="iam-danger"
                            onClick={() => show({ action: 'member.remove', member })}
                          >
                            {t('移除', 'Remove')}
                          </button>
                        </>
                      )}
                  </div>
                </div>
              ))}
          {tab === 'teams' &&
            org.teams
              .filter((g) => matching(g.name))
              .map((team) => (
                <div key={team.id} className="iam-record">
                  <div>
                    <strong>{team.name}</strong>
                    <p>
                      {team.user_ids.length} {t('位成员', 'members')} · {t('拒绝', 'Denied')}{' '}
                      {team.denies.length}
                    </p>
                    <div className="iam-chips">
                      {team.user_ids.map((id) => (
                        <code key={id}>{org.members.find((m) => m.user_id === id)?.username || id}</code>
                      ))}
                    </div>
                  </div>
                  {!org.legacy && (
                    <div className="ops-flex">
                      <button onClick={() => show({ action: 'team.set', team })}>{t('编辑', 'Edit')}</button>
                      <button className="iam-danger" onClick={() => show({ action: 'team.remove', team })}>
                        {t('删除', 'Delete')}
                      </button>
                    </div>
                  )}
                </div>
              ))}
          {tab === 'roles' &&
            org.roles
              .filter((r) => matching(r.name, ...r.permissions))
              .map((r) => (
                <details key={r.name} className="iam-role">
                  <summary>
                    {r.name} · {r.builtin ? t('内置', 'Built-in') : t('自定义', 'Custom')} ·{' '}
                    {r.permissions.length}
                  </summary>
                  <div className="iam-chips">
                    {r.permissions.map((p) => (
                      <code key={p}>{p}</code>
                    ))}
                  </div>
                </details>
              ))}
          {tab === 'spaces' && (
            <>
              {org.spaces
                .filter((s) => matching(s.name))
                .map((space) => (
                  <div key={space.id} className="iam-record">
                    <div>
                      <strong>{space.name}</strong>
                      <p>
                        {space.paused ? t('已暂停', 'Paused') : t('启用', 'Active')} · {t('拒绝', 'Denied')}{' '}
                        {space.denies.length}
                      </p>
                    </div>
                    <div className="ops-flex">
                      <button
                        onClick={() => {
                          choose(space.id);
                          open('permissions');
                        }}
                      >
                        {t('查看权限', 'Inspect access')}
                      </button>
                      {!org.legacy && (
                        <button onClick={() => show({ action: 'space.policy', space })}>
                          {t('空间策略', 'Policy')}
                        </button>
                      )}
                      {select && (
                        <button
                          disabled={space.paused}
                          onClick={() => select({ organization: org.id, workspace: space.id }, true)}
                        >
                          {t('打开空间', 'Open workspace')}
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              {!!org.bindings.length && <h3>{t('团队绑定', 'Team bindings')}</h3>}
              {org.bindings
                .filter((b) => matching(spaceName(b.workspace_id), teamName(b.team_id), b.role))
                .map((binding) => (
                  <div key={binding.workspace_id + ':' + binding.team_id} className="iam-record">
                    <div>
                      {teamName(binding.team_id)} → {spaceName(binding.workspace_id)}{' '}
                      <code>{binding.role}</code>
                    </div>
                    {!org.legacy && (
                      <button className="iam-danger" onClick={() => show({ action: 'team.unbind', binding })}>
                        {t('解除绑定', 'Unbind')}
                      </button>
                    )}
                  </div>
                ))}
            </>
          )}
          {tab === 'approvals' &&
            org.approvals
              .filter((a) => matching(a.actor, a.action))
              .map((approval) => (
                <div key={approval.id} className="iam-record">
                  <div>
                    <strong>{approval.action}</strong>
                    <p>
                      {approval.actor} · {stamp(approval.expires_at)}
                    </p>
                    <details>
                      <summary>{t('查看变更', 'Show change')}</summary>
                      <pre className="iam-json">{JSON.stringify(approval.change, null, 2)}</pre>
                    </details>
                  </div>
                  {!org.legacy &&
                    (approval.actor === iam.username || approval.actor === iam.user_id ? (
                      <small>{t('等待其他管理员复核', 'Awaiting independent review')}</small>
                    ) : (
                      approval.expires_at * 1000 > Date.now() && (
                        <div className="ops-flex">
                          <button onClick={() => show({ action: 'review', approval, approve: false })}>
                            {t('拒绝', 'Reject')}
                          </button>
                          <button onClick={() => show({ action: 'review', approval, approve: true })}>
                            {t('批准', 'Approve')}
                          </button>
                        </div>
                      )
                    ))}
                </div>
              ))}
          {tab !== 'permissions' && <p className="iam-empty">{t('暂无匹配记录', 'No matching records')}</p>}
          {tab === 'permissions' && (
            <>
              <div className="ops-flex">
                <select
                  aria-label={t('预览成员', 'Preview member')}
                  value={user}
                  onChange={(e) => pick(e.target.value)}
                >
                  <option value="" disabled>
                    —
                  </option>
                  {org.members.map((m) => (
                    <option key={m.user_id}>{m.username}</option>
                  ))}
                </select>
                <select
                  aria-label={t('预览工作空间', 'Preview workspace')}
                  value={workspace}
                  onChange={(e) => choose(e.target.value)}
                >
                  <option value="" disabled>
                    —
                  </option>
                  {org.spaces.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </div>
              {org.members.some((m) => m.username === user) && org.spaces.some((s) => s.id === workspace) ? (
                <EffectiveMatrix org={org.id} workspace={workspace} user={user} revision={org.revision} />
              ) : (
                <p>{t('请选择成员及工作空间。', 'Select a member and a workspace.')}</p>
              )}
            </>
          )}
        </section>
      )}
      {change && (
        <OrgChange
          org={change.version}
          permissions={iam.permissions}
          change={change.change}
          close={() => set(undefined)}
          reload={reload}
        />
      )}
    </>
  );
}
