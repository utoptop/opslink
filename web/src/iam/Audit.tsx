import { useState } from 'react';
import { useGet, useText, Notice } from '../workspaces/shared';
import { orgPath, stamp, type Member } from './model';
type Row = {
  seq: number;
  actor_id: string;
  operation: string;
  subject: string;
  outcome: string;
  at: number;
  trace_id: string;
};
export function Audit({ org, members = [] }: { org: string; members?: Member[] }) {
  const t = useText();
  const [actor, pick] = useState('');
  const [op, search] = useState('');
  const [history, page] = useState<number[]>([]);
  const [rev, set] = useState(0);
  const query = new URLSearchParams({ limit: '25' });
  if (actor) query.set('actor_id', actor);
  if (op) query.set('operation', op);
  if (history.length) query.set('before', String(history.at(-1)));
  const snapshot = useGet<{ items: Row[]; next_before?: number }>(orgPath(org) + '/audit?' + query, rev);
  const next = snapshot?.data?.next_before;
  const label = t('操作名（精确匹配）', 'Exact operation name');
  const name = (id: string) => members.find((m) => m.user_id === id)?.username || id;
  return (
    <section className="ops-panel">
      <form
        className="ops-flex"
        onSubmit={(e) => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          search(String(form.get('op') || '').trim());
          pick(String(form.get('actor') || ''));
          page([]);
          set((n) => n + 1);
        }}
      >
        <input type="search" name="op" placeholder={label} aria-label={label} />
        {!!members.length && (
          <select aria-label={t('操作人', 'Actor')} name="actor">
            <option value="">{t('全部成员', 'All members')}</option>
            {members.map((m) => (
              <option key={m.user_id} value={m.user_id}>
                {m.username}
              </option>
            ))}
          </select>
        )}
        <button type="submit">{t('查询', 'Search')}</button>
      </form>
      <Notice snapshot={snapshot} onRetry={() => set((n) => n + 1)} />
      {snapshot?.data?.items.map((r) => (
        <div key={r.seq} className="iam-record">
          <div>
            <strong>{r.operation}</strong> · {r.outcome}
            <p>
              {name(r.actor_id)} → {name(r.subject)} · {stamp(r.at)}
            </p>
            <small>Trace {r.trace_id}</small>
          </div>
        </div>
      ))}
      {snapshot?.data?.items.length === 0 && <p>{t('没有记录', 'No records')}</p>}
      <div className="ops-flex">
        {!!history.length && (
          <button onClick={() => page((h) => h.slice(0, -1))}>{t('上一页', 'Previous')}</button>
        )}
        {next != null && <button onClick={() => page((h) => [...h, next])}>{t('下一页', 'Next')}</button>}
      </div>
    </section>
  );
}
