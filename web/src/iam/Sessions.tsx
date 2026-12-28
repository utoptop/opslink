import { useState } from 'react';
import { MonitorSmartphone } from 'lucide-react';
import { Form, Notice, post, useGet, useText } from '../workspaces/shared';
import { stamp } from './model';
type Session = { id: string; current: boolean; created_at: string; expires_at: string; device: string };
export function Sessions() {
  const t = useText();
  const [rev, refresh] = useState(0);
  const [target, set] = useState<Session | 'others'>();
  const snapshot = useGet<{ sessions: Session[] }>('/iam/sessions', rev);
  const list = snapshot?.data?.sessions;
  const reload = () => refresh((n) => n + 1);
  return (
    <section className="ops-panel iam-sessions">
      <div className="iam-row">
        <h3>
          <MonitorSmartphone size={16} />
          {t('登录会话', 'Sign-in sessions')}
        </h3>
        {list?.some((s) => !s.current) && (
          <button onClick={() => set('others')}>{t('退出其他设备', 'Sign out other devices')}</button>
        )}
      </div>
      <Notice snapshot={snapshot} onRetry={reload} />
      {list?.map((s) => (
        <div key={s.id} className="iam-record">
          <div>
            <strong>{s.device || t('未知设备', 'Unknown device')}</strong>
            <p>
              {stamp(s.created_at)} · {t('到期', 'Expires')} {stamp(s.expires_at)}
            </p>
          </div>
          {s.current ? (
            <small>{t('当前会话', 'Current session')}</small>
          ) : (
            <button onClick={() => set(s)}>{t('撤销', 'Revoke')}</button>
          )}
        </div>
      ))}
      {target && (
        <Form
          title={t('撤销登录会话', 'Revoke sign-in sessions')}
          close={() => set(undefined)}
          danger
          impacts={[
            t(
              '所选设备需要重新登录，当前会话不受影响。',
              'Selected devices must sign in again. The current session stays active.',
            ),
          ]}
          submit={() => post('/iam/sessions', target === 'others' ? { others: true } : { id: target.id })}
          done={reload}
        >
          <p>
            {target === 'others'
              ? t('所有其他设备', 'All other devices')
              : target.device + ' · ' + stamp(target.created_at)}
          </p>
        </Form>
      )}
    </section>
  );
}
