import { useState } from 'react';
import { ArrowRight, GitBranch, KeyRound, ShieldCheck } from 'lucide-react';
import { date, keyType, useText, type Overview } from './projectModel';

export function SecretLibrary({
  busy,
  data,
  useKey,
  onGitHub,
}: {
  busy: boolean;
  data: Overview;
  useKey: (id: string) => void;
  onGitHub: () => void;
}) {
  const t = useText();
  const [query, set] = useState('');
  const rows = data.keys.filter((k) =>
    (k.label + ' ' + keyType(k)).toLowerCase().includes(query.trim().toLowerCase()),
  );
  return (
    <>
      <header className="proj-title">
        <div>
          <h2>{t('部署密钥库', 'Deployment secrets')}</h2>
          <p>
            {t(
              '选择已绑定的 GitHub 账号部署。请在「集成 → GitHub」管理仓库授权。',
              'Choose a linked account to deploy from. Manage repository access under Integrations → GitHub.',
            )}
          </p>
        </div>
        <button className="proj-primary" disabled={busy} onClick={onGitHub}>
          <KeyRound />
          {t('管理 GitHub 账号', 'Manage GitHub accounts')}
        </button>
      </header>
      <section className="proj-box proj-key-list">
        <header>
          <input
            type="search"
            value={query}
            onChange={(e) => set(e.target.value)}
            placeholder={t('搜索名称、服务商…', 'Search credentials…')}
          />
          <span className="proj-info">
            <ShieldCheck />
            {t('加密存储', 'Encrypted')}
          </span>
        </header>
        {!rows.length && (
          <div className="proj-empty">
            <KeyRound />
            <h3>
              {query ? t('没有匹配结果', 'No matching keys') : t('还没有服务密钥', 'No credentials yet')}
            </h3>
          </div>
        )}
        {rows.map((k) => (
          <article className="proj-key" key={k.id}>
            <span className="proj-icon">
              <GitBranch />
            </span>
            <div className="proj-name">
              <b>
                {k.label}
                {k.github_login ? ` (@${k.github_login})` : ''}
              </b>
              <p>
                {keyType(k)} · v{k.version} · {date(k.updated)}
                {k.private_repos_access ? ` · ${t('私有仓库', 'Private repos')}` : ''}
                {k.orgs && k.orgs.length > 0
                  ? ` · ${t('组织', 'Orgs')}: ${k.orgs.slice(0, 3).join(', ')}`
                  : ''}
                {(k.unattended_keys_count || 0) > 0
                  ? ` · ${k.unattended_keys_count} ${t('个后台独立密钥', 'unattended key(s)')}`
                  : ''}
              </p>
              {k.last_error && <p style={{ color: 'var(--danger)' }}>{k.last_error}</p>}
            </div>
            <small
              data-status={k.verified ? 'success' : 'new'}
              title={k.verified ? new Date(k.verified * 1000).toLocaleString() : ''}
            >
              {k.status === 'disabled'
                ? t('已停用', 'Disabled')
                : k.status === 'expired'
                  ? t('已过期', 'Expired')
                  : k.verified
                    ? t('已验证', 'Verified')
                    : t('未验证', 'Untested')}
            </small>
            <div className="proj-row">
              {k.kind === 'github' && (
                <button
                  disabled={busy || k.status === 'disabled' || k.status === 'expired'}
                  onClick={() => useKey(k.id)}
                >
                  {t('用于项目', 'Use for a project')}
                  <ArrowRight />
                </button>
              )}
            </div>
          </article>
        ))}
      </section>
    </>
  );
}
