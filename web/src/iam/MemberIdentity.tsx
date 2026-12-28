import { useState } from 'react';
import { ArrowLeft, LogOut } from 'lucide-react';
import { SecurityMethods } from '../components/SecurityMethods';
import { useText } from '../workspaces/shared';
import type { AuthStatus } from '../types';
import { Organizations, type IamLink } from './Organizations';
import { Sessions } from './Sessions';

export default function MemberIdentity({
  auth,
  leave,
  logout,
}: {
  auth: AuthStatus;
  leave: (scope?: IamLink) => void;
  logout: () => Promise<void>;
}) {
  const t = useText();
  const [org, show] = useState(false);
  const [selection, choose] = useState<IamLink>();
  return (
    <main className="ops iam" style={{ height: '100%' }}>
      <div className="ops-inner">
        <div className="iam-row">
          <button onClick={() => leave()}>
            <ArrowLeft size={14} />
            {t('返回工作空间', 'Return to workspace')}
          </button>
          <button onClick={() => void logout()}>
            <LogOut size={14} />
            {t('退出登录', 'Sign out')}
          </button>
        </div>
        <div className="iam-title">
          <h2>{auth.username}</h2>
          <p>{t('账号与安全', 'Account & security')}</p>
        </div>
        <nav className="ops-tabs identity-nav">
          <button data-on={!org} onClick={() => show(false)}>
            {t('登录与安全', 'Sign-in security')}
          </button>
          <button data-on={org} onClick={() => show(true)}>
            {t('组织与权限', 'Organizations')}
          </button>
        </nav>
        {org ? (
          <Organizations
            username={auth.username || ''}
            selection={selection}
            select={(s, open) => {
              choose(s);
              if (open) leave(s);
            }}
            member
          />
        ) : (
          <>
            <SecurityMethods auth={auth} member />
            <Sessions />
          </>
        )}
      </div>
    </main>
  );
}
