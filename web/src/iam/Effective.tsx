import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { Notice, useGet, useText } from '../workspaces/shared';
import { orgPath, type Effective } from './model';
import './iam.css';

export function EffectiveMatrix({
  org,
  workspace,
  user,
  revision = 0,
}: {
  org: string;
  workspace: string;
  user: string;
  revision?: number;
}) {
  const t = useText();
  const [q, search] = useState('');
  const [refresh, bump] = useState(0);
  const path =
    org && workspace && user
      ? orgPath(org) + '/effective?' + new URLSearchParams({ workspace_id: workspace, username: user })
      : null;
  const state = useGet<Effective>(path, revision + refresh);
  const data = state?.data;
  if (!path) return <p>{t('请选择工作空间与成员。', 'Select a workspace and a member.')}</p>;
  if (!data) return <Notice snapshot={state} onRetry={() => bump((n) => n + 1)} />;
  if (data.username !== user)
    return <p role="alert">{t('成员已变更，请刷新。', 'The member changed. Refresh to continue.')}</p>;
  const rows = Array.from(
    new Set([
      ...data.permissions,
      ...data.denied,
      ...data.sources.flatMap((s) => [...s.permissions, ...s.denies]),
    ]),
  ).sort();
  const label = t('查找权限或来源', 'Search permissions or sources');
  return (
    <div className="iam-matrix">
      <div className="iam-row">
        <strong>
          <ShieldCheck size={15} /> {data.username} · {data.role}
        </strong>
        <input
          aria-label={label}
          placeholder={label}
          type="search"
          value={q}
          onChange={(e) => search(e.target.value)}
        />
      </div>
      <p>
        {t('生效权限', 'Effective permissions')} {data.permissions.length} ·{' '}
        {t('明确拒绝', 'Explicit denial')} {data.denied.length} · {t('资源组', 'Groups')}{' '}
        {data.groups.join(', ') || t('无额外组限制', 'No additional group restriction')}
      </p>
      <div className="iam-table">
        <table>
          <thead>
            <tr>
              <th>{t('权限', 'Permission')}</th>
              <th>{t('结果', 'Result')}</th>
              <th>{t('授权来源', 'Granted by')}</th>
              <th>{t('拒绝来源', 'Denied by')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((p) => {
              const ceiling = data.sources.find((s) => s.name.startsWith('organization/'));
              const plus = data.sources
                .filter((s) => s !== ceiling && s.permissions.includes(p))
                .map((s) => s.name);
              const minus = data.sources.filter((s) => s.denies.includes(p)).map((s) => s.name);
              if (ceiling && plus.length && !ceiling.permissions.includes(p))
                minus.push(t('组织上限', 'Organization ceiling') + ' · ' + ceiling.name);
              if (![p, ...plus, ...minus].join(' ').toLowerCase().includes(q.trim().toLowerCase()))
                return null;
              const denied = data.denied.includes(p);
              const granted = !denied && data.permissions.includes(p);
              return (
                <tr key={p}>
                  <td>
                    <code>{p}</code>
                  </td>
                  <td>
                    <span className={denied ? 'iam-denied' : granted ? 'iam-granted' : ''}>
                      {denied
                        ? t('拒绝', 'Denied')
                        : granted
                          ? t('允许', 'Allowed')
                          : t('未授予', 'Not granted')}
                    </span>
                  </td>
                  <td data-label={t('授权来源', 'Granted by')}>{plus.join(' · ') || '—'}</td>
                  <td data-label={t('拒绝来源', 'Denied by')}>{minus.join(' · ') || '—'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
