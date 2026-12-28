import { useState } from 'react';
import { Cloud, GitFork } from 'lucide-react';
import { Form, Empty, Notice, Status, post, value, useRead, useText, useWorkspace } from './shared';
type Account = {
  kind: 'github' | 'cloud';
  account_id: string;
  name: string;
  provider: string;
  enabled: boolean;
  bound: boolean;
  group_id: string | null;
  allow_write: boolean;
  allow_delete: boolean;
  version: number;
  can_manage: boolean;
};
type Change = { account: Account; action: 'bind' | 'unbind' };
export function Integrations() {
  const { space, url, auth } = useWorkspace();
  const t = useText();
  const snapshot = useRead<{ workspace_id: string; accounts: Account[] }>('/integrations');
  const accounts = snapshot?.data?.workspace_id === space.id ? snapshot.data.accounts : undefined;
  const [q, search] = useState('');
  const [edit, show] = useState<Change>();
  const [write, allowWrite] = useState(false);
  const [remove, allowDelete] = useState(false);
  const title = t('按账号或提供商搜索', 'Search accounts or providers');
  const rows = accounts?.filter((a) =>
    [a.name, a.provider, a.kind].join(' ').toLowerCase().includes(q.trim().toLowerCase()),
  );
  const groupName = (id: string | null) => space.groups.find((g) => g.id === id)?.name || id || '—';
  function start(account: Account, action: Change['action']) {
    show({ account, action });
    allowWrite(account.bound && account.allow_write);
    allowDelete(account.bound && account.allow_delete);
  }
  const account = edit?.account;
  const detach = edit?.action === 'unbind';
  return (
    <section className="ws-card">
      <div className="ws-head">
        <h2>{t('集成账号', 'Integration accounts')}</h2>
        <input
          type="search"
          aria-label={title}
          placeholder={title}
          value={q}
          onChange={(e) => search(e.target.value)}
        />
      </div>
      <p>
        {t(
          '工作空间按授权引用已保存的账号。实际操作还受成员、资源组和上游权限限制。',
          'Workspaces reference existing accounts. Member, resource group and provider permissions also apply.',
        )}
      </p>
      <Notice snapshot={snapshot} />
      {rows?.length === 0 && <Empty>{t('没有可用的集成账号', 'No integration accounts available')}</Empty>}
      {rows?.map((a) => (
        <div key={a.kind + ':' + a.account_id} className="ws-line">
          <div className="ws-grow">
            <h3>
              {a.kind === 'github' ? <GitFork size={16} /> : <Cloud size={16} />}
              {a.name} <code>{a.provider}</code>
              <Status value={a.enabled ? 'active' : 'disabled'} />
            </h3>
            <p>
              {a.bound
                ? [
                    groupName(a.group_id),
                    a.allow_write ? t('可写', 'Write') : t('只读', 'Read only'),
                    a.allow_delete ? t('可删除', 'Delete') : '',
                  ]
                    .filter(Boolean)
                    .join(' · ')
                : t('未绑定', 'Not bound')}
            </p>
          </div>
          {a.can_manage && auth.role === 'admin' && !auth.workspace_only && (
            <div className="ws-row">
              <button disabled={!a.enabled || !space.groups.length} onClick={() => start(a, 'bind')}>
                {a.bound ? t('修改授权', 'Edit access') : t('绑定账号', 'Bind account')}
              </button>
              {a.bound && <button onClick={() => start(a, 'unbind')}>{t('解除绑定', 'Unbind')}</button>}
            </div>
          )}
        </div>
      ))}
      {accounts?.some((a) => a.can_manage) && !space.groups.length && (
        <p>{t('请先在资源清单中新建资源组。', 'Create a resource group in Inventory first.')}</p>
      )}
      {edit && account && (
        <Form
          title={detach ? t('解除绑定', 'Unbind') : t('绑定账号', 'Bind account')}
          close={() => show(undefined)}
          submit={(f) =>
            post(url + '/integrations', {
              action: edit.action,
              kind: account.kind,
              account_id: account.account_id,
              group_id: detach ? account.group_id : value(f, 'group_id'),
              version: account.version,
              ...(!detach
                ? {
                    allow_write: write,
                    ...(account.kind === 'github' ? { allow_delete: write && remove } : {}),
                  }
                : {}),
            })
          }
          danger={detach || write}
          impacts={[
            detach
              ? t(
                  '此空间将失去该账号的后续访问权，原始凭据保留。',
                  'This workspace loses access. The original credential is retained.',
                )
              : t(
                  '此资源组内具有对应权限的成员可提交写入操作。',
                  'Members with the required permissions may submit changes in this group.',
                ),
          ]}
        >
          <strong>
            {space.name} · {account.name} · {account.provider}
          </strong>
          {detach ? (
            <p>{groupName(account.group_id)}</p>
          ) : (
            <>
              <label>
                {t('资源组', 'Resource group')}
                <select name="group_id" required defaultValue={account.group_id || ''}>
                  <option disabled value="">
                    —
                  </option>
                  {space.groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name} · {g.environment}
                    </option>
                  ))}
                </select>
              </label>
              <label className="iam-toggle">
                <input
                  type="checkbox"
                  checked={write}
                  onChange={(e) => {
                    allowWrite(e.target.checked);
                    allowDelete(false);
                  }}
                />
                {t('允许写入', 'Allow writes')}
              </label>
              {account.kind === 'github' && (
                <label className="iam-toggle">
                  <input
                    type="checkbox"
                    disabled={!write}
                    checked={remove}
                    onChange={(e) => allowDelete(e.target.checked)}
                  />
                  {t('允许删除', 'Allow deletion')}
                </label>
              )}
            </>
          )}
        </Form>
      )}
    </section>
  );
}
