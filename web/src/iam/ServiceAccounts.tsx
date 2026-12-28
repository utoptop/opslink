import { useState } from 'react';
import { Button, EmptyState, SearchInput, Select, StatusBadge } from '../ui';
import { Notice, useGet, useText, type Detail } from '../workspaces/shared';
import type { AccessKeyItem, OverviewPayload } from '../components/AccessCenter';
import './iam.css';

export function ServiceAccounts({
  data,
  initial,
  edit,
}: {
  data: OverviewPayload;
  initial: string;
  edit: (k: AccessKeyItem) => void;
}) {
  const t = useText();
  const [workspace, select] = useState(initial || data.workspaces[0]?.id || '');
  const [query, search] = useState('');
  const [rev, bump] = useState(0);
  const available = data.workspaces.some((w) => w.id === workspace);
  const details = useGet<Detail>(available ? '/workspaces/' + encodeURIComponent(workspace) : null, rev);
  const space = details?.data?.id === workspace ? details.data : undefined;
  const rows = space?.services?.filter((a) => a.name.toLowerCase().includes(query.trim().toLowerCase()));
  return (
    <section className="iam-services">
      <div className="iam-row">
        <Select
          value={available ? workspace : ''}
          aria-label={t('服务账户工作空间', 'Service account workspace')}
          onChange={(e) => {
            select(e.target.value);
            search('');
          }}
        >
          {!available && (
            <option value="" disabled>
              {t('选择空间', 'Select workspace')}
            </option>
          )}
          {data.workspaces.map((w) => (
            <option key={w.id} value={w.id}>
              {w.organization ? w.organization + ' / ' : ''}
              {w.name}
            </option>
          ))}
        </Select>
        <SearchInput
          value={query}
          onChange={search}
          placeholder={t('按服务账户名称搜索', 'Search service accounts')}
        />
      </div>
      <p>
        {t(
          '服务账户限定工作空间密钥可使用的权限和资源组。选择关联密钥可查看或调整客户端授权。',
          'Service accounts limit the permissions and resource groups of workspace keys. Select a linked key to review or edit client access.',
        )}
      </p>
      {available && <Notice snapshot={details} onRetry={() => bump((v) => v + 1)} />}
      {rows?.length === 0 && <EmptyState title={t('没有匹配的服务账户', 'No matching service accounts')} />}
      {rows?.map((a) => {
        const keys = data.keys.filter((k) => k.workspace_id === workspace && k.service_id === a.id);
        return (
          <article key={a.id}>
            <div className="iam-row">
              <strong>{a.name}</strong>
              <StatusBadge status={a.disabled ? 'disabled' : 'active'} />
            </div>
            <p>
              {t('资源组', 'Groups')} ·{' '}
              {a.group_ids.map((id) => space?.groups.find((g) => g.id === id)?.name || id).join(' · ') || '—'}
            </p>
            <div className="iam-chips">
              {a.permissions.map((p) => (
                <code key={p}>{p}</code>
              ))}
            </div>
            <div className="iam-linked">
              {t('关联密钥', 'Linked keys')} · {keys.length}
              {keys.map((k) => (
                <Button key={k.id} size="sm" onClick={() => edit(k)}>
                  {k.name} · {k.status}
                </Button>
              ))}
            </div>
          </article>
        );
      })}
    </section>
  );
}
