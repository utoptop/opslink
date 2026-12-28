import { useState, type FormEvent } from 'react';
import { LockKeyhole } from 'lucide-react';
import { post, useText, type Mutation } from '../components/projectModel';
import { ApiError } from '../lib/api';
import type { GitHubApp } from './model';

export function AppURLs({ origin, appId }: { origin?: string; appId: string }) {
  const t = useText();
  if (!origin)
    return <p className="proj-attention">{t('请先配置 public_url。', 'Configure public_url first.')}</p>;
  const base = origin.replace(/\/$/, '') + '/api/v1/projects/github/';
  return (
    <div className="gh-app-urls">
      <span>{t('授权回调 URL', 'Callback URL')}</span>
      <code>{base}callback</code>
      {appId && (
        <>
          <span>Webhook URL</span>
          <code>
            {base}apps/{appId}/webhook
          </code>
        </>
      )}
    </div>
  );
}

type Props = Mutation & {
  current?: GitHubApp;
  origin?: string;
  saved: (id: string) => void;
};
export function GitAppCredentials({ current, origin, busy, act, tell, saved }: Props) {
  const t = useText();
  const [id, setId] = useState(current?.app_id || '');
  const [upload, setUpload] = useState(true);
  const [isPublic, setPublic] = useState(current?.visibility === 'public');
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const fields = new FormData(form);
    // Do not keep secrets in the form, React state, or browser storage after submission.
    form
      .querySelectorAll<
        HTMLInputElement | HTMLTextAreaElement
      >('input[type=password],input[type=file],textarea')
      .forEach((input) => {
        input.value = '';
      });
    void act(async () => {
      const file = fields.get('pem');
      if (file instanceof File && file.size > 8192)
        throw new Error(t('PEM 文件不能超过 8 KiB。', 'The PEM file must be at most 8 KiB.'));
      const key = file instanceof File ? await file.text() : String(fields.get('private_key') || '');
      const secret = fields.get('webhook_secret');
      try {
        const response = await post<{ app_id: string }>('/github/apps', {
          app_id: id,
          client_id: String(fields.get('client_id')).trim(),
          client_secret: fields.get('client_secret'),
          private_key: key.trim(),
          ...(secret ? { webhook_secret: secret } : {}),
          visibility: isPublic ? 'public' : 'private',
          ...(current ? { version: current.version } : {}),
        });
        if (response?.app_id !== id) throw new Error('Mismatched registration');
      } catch (e) {
        // Never display proxy or provider messages that could echo credential fields.
        const status = e instanceof ApiError ? e.status : 0;
        throw new Error(
          status === 409
            ? t(
                '应用已存在或版本已变化，请刷新应用列表。',
                'App exists or version changed. Refresh the app list.',
              )
            : t(
                '保存失败，请检查应用凭据、独立 Webhook 密钥和连接。',
                'Could not save. Check credentials, unique webhook secret and connectivity.',
              ) + (status ? ' HTTP ' + status : ''),
        );
      }
      tell(current ? t('应用凭据已轮换', 'App credentials rotated') : t('应用已导入', 'App imported'));
      saved(id);
    });
  }
  return (
    <form autoComplete="off" onSubmit={submit}>
      <fieldset disabled={busy}>
        <p className={current ? 'proj-attention' : undefined}>
          {current
            ? t(
                '轮换会影响所有安装实例。请重新填写所有密钥，并检查相关连接及后台托付。',
                'This replaces credentials for all installations. Re-enter every credential and review connections and unattended grants.',
              )
            : t(
                '从 GitHub 开发者设置导入，使用独立于登录服务的 GitHub App。请在 GitHub 配置以下地址。',
                'Import a GitHub App separate from sign-in. Configure these URLs in GitHub developer settings.',
              )}
        </p>
        <div className="gh-fields">
          <label>
            App ID
            <input
              required
              inputMode="numeric"
              pattern="[1-9][0-9]{0,18}"
              maxLength={19}
              readOnly={!!current}
              value={id}
              onChange={(e) => setId(e.target.value)}
            />
          </label>
          <label>
            Client ID
            <input
              name="client_id"
              required
              readOnly={!!current}
              defaultValue={current?.client_id}
              pattern="[a-zA-Z0-9._\-]+"
              maxLength={128}
              autoCapitalize="none"
              spellCheck={false}
            />
          </label>
        </div>
        <AppURLs origin={origin} appId={/^[1-9][0-9]{0,18}$/.test(id) ? id : ''} />
        <label className="gh-check">
          <input
            type="checkbox"
            disabled={!!current}
            checked={isPublic}
            onChange={(e) => setPublic(e.target.checked)}
          />
          {t(
            '这是公开应用（仅记录，不修改 GitHub 可见性）',
            'Public app (records visibility without changing GitHub settings)',
          )}
        </label>
        <label>
          Client secret
          <input
            required
            type="password"
            autoComplete="new-password"
            name="client_secret"
            pattern="[!-~]{1,256}"
            maxLength={256}
          />
        </label>
        <div className="gh-row">
          <b>{t('应用私钥', 'App private key')} · PEM</b>
          <button type="button" onClick={() => setUpload(!upload)}>
            {upload ? t('改为粘贴', 'Paste instead') : t('选择文件', 'Choose a file')}
          </button>
        </div>
        {upload ? (
          <input aria-label={t('选择 PEM 文件', 'PEM file')} name="pem" type="file" accept=".pem" required />
        ) : (
          <textarea
            aria-label={t('粘贴 PEM 私钥', 'PEM private key')}
            rows={3}
            name="private_key"
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            maxLength={8192}
            required
          />
        )}
        <label>
          Webhook secret {!current?.webhook_configured && t('（可选）', '(optional)')}
          <input
            type="password"
            autoComplete="new-password"
            name="webhook_secret"
            minLength={32}
            maxLength={128}
            pattern="[!-~]{32,128}"
            required={current?.webhook_configured}
          />
          <small>
            {t(
              '32–128 位可见 ASCII 字符，每个应用使用独立随机密钥。',
              '32–128 visible ASCII characters. Use a unique random secret per app.',
            )}
          </small>
        </label>
        {current && (
          <label className="gh-check">
            <input type="checkbox" required />
            {t('我确认替换此应用的凭据', 'I confirm replacing credentials for this app')} · {current.slug} v
            {current.version}
          </label>
        )}
        <button type="submit" className="proj-primary">
          <LockKeyhole />
          {current ? t('确认轮换', 'Confirm rotation') : t('验证并导入', 'Verify & import')}
        </button>
      </fieldset>
    </form>
  );
}
