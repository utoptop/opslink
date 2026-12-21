import { useEffect, useState, type FormEvent } from 'react';
import { Fingerprint, GitBranch, KeyRound, Loader2, ShieldCheck, X } from 'lucide-react';
import { api, ApiError, request } from '../lib/api';
import type { AuthStatus } from '../types';
import { useI18n } from '../lib/i18n';
import { Authenticator, randomSecret } from './Authenticator';
import './securityMethods.css';

export type SsoProvider = 'google' | 'github';
type Method = 'totp' | SsoProvider;
type State = { totp: boolean; linked: SsoProvider[]; providers: Record<SsoProvider, boolean> };
const labels = { google: 'Google', github: 'GitHub' };
export function ProviderIcon({ provider }: { provider: SsoProvider }) {
  return provider === 'google' ? (
    <strong aria-hidden="true" className="security-letter">
      G
    </strong>
  ) : (
    <GitBranch size={17} />
  );
}
export async function startSso(provider: SsoProvider, body: Record<string, unknown>) {
  const { url } = await request<{ url: string }>(`/auth/sso/${provider}/start`, {
    method: 'POST',
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  const target = new URL(url);
  if (target.origin !== (provider === 'google' ? 'https://accounts.google.com' : 'https://github.com'))
    throw new Error('Invalid sign-in destination');
  location.assign(target.href);
}

export function SecurityMethods({ auth, member = false }: { auth: AuthStatus; member?: boolean }) {
  const zh = useI18n().locale === 'zh';
  const [data, load] = useState<State>();
  const [editing, edit] = useState<{ method: Method; bind: boolean }>();
  const [password, pw] = useState(''),
    [otp, current] = useState(''),
    [secret, seed] = useState(''),
    [code, next] = useState('');
  const [error, fail] = useState(''),
    [busy, wait] = useState(false);

  useEffect(() => {
    const restore = (e: PageTransitionEvent) => {
      if (!e.persisted) return;
      wait(false);
      edit(undefined);
      pw('');
      current('');
      seed('');
      next('');
    };
    window.addEventListener('pageshow', restore);
    return () => window.removeEventListener('pageshow', restore);
  }, []);
  useEffect(() => {
    let live = true;
    request<State>('/auth/methods')
      .then((v) => {
        if (live) load(v);
      })
      .catch((e) => {
        if (live) fail(e.message);
      });
    return () => {
      live = false;
    };
  }, [auth.username]);
  useEffect(() => {
    if (!member) return;
    let time = 0;
    const active = (e: Event) => {
      if (!e.isTrusted || Date.now() - time < 15000) return;
      time = Date.now();
      void api.activity().catch((e) => {
        if (e instanceof ApiError && e.status === 401) location.reload();
      });
    };
    const events = ['pointerdown', 'keydown', 'wheel', 'touchstart'];
    events.forEach((k) => window.addEventListener(k, active, { passive: true }));
    return () => events.forEach((k) => window.removeEventListener(k, active));
  }, [member]);
  function close() {
    edit(undefined);
    pw('');
    current('');
    seed('');
    next('');
    fail('');
  }
  function open(method: Method, bind: boolean) {
    close();
    edit({ method, bind });
    if (method === 'totp' && bind) seed(randomSecret());
  }
  const bindingTotp = editing?.method === 'totp' && editing.bind;
  const linkingSso = editing?.method !== 'totp' && editing?.bind;
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!editing || busy) return;
    wait(true);
    fail('');
    try {
      const { method, bind } = editing;
      if (method !== 'totp' && bind) {
        await startSso(method, { password, otp, bind: true });
        return;
      }
      await request('/auth/methods', {
        method: 'POST',
        body: JSON.stringify({
          action: method + (bind ? '.bind' : '.unbind'),
          password,
          otp,
          secret,
          code,
        }),
      });
      location.replace('/');
    } catch (e) {
      fail(
        e instanceof ApiError && e.status !== 401
          ? e.message
          : zh
            ? '验证未通过。请检查密码和动态码，已使用的动态码需等待下一个周期。'
            : 'Check your password and use a new authenticator code.',
      );
      wait(false);
    } finally {
      pw('');
      current('');
      next('');
    }
  }
  const label = (method: Method) =>
    method === 'totp' ? (zh ? '身份验证器' : 'Authenticator') : labels[method];
  return (
    <section className="security-methods ops-panel" aria-label={zh ? '登录方式' : 'Sign-in methods'}>
      <header>
        <h3>
          <ShieldCheck size={17} />
          {zh ? '登录方式' : 'Sign-in methods'}
        </h3>
        {auth.require_totp && <small>{zh ? '部署策略要求双重验证' : 'Two-step verification required'}</small>}
      </header>
      {data ? (
        <div className="security-grid">
          {(['totp', 'google', 'github'] as const).map((method) => {
            const mfa = method === 'totp',
              linked = mfa ? data.totp : data.linked.includes(method);
            const enabled = mfa || data.providers[method];
            return (
              <div className="security-method" key={method} data-linked={linked}>
                <span>{mfa ? <Fingerprint size={18} /> : <ProviderIcon provider={method} />}</span>
                <div>
                  <b>{label(method)}</b>
                  <small>
                    {mfa
                      ? linked
                        ? zh
                          ? '双重验证已开启'
                          : 'Two-step verification on'
                        : zh
                          ? '动态码 · TOTP'
                          : 'One-time code'
                      : !enabled
                        ? zh
                          ? linked
                            ? '已绑定 · 服务未配置'
                            : '部署时配置后启用'
                          : 'Service disabled'
                        : linked
                          ? zh
                            ? '已绑定'
                            : 'Linked'
                          : method === 'google'
                            ? 'OpenID Connect'
                            : zh
                              ? '仅验证登录身份'
                              : 'Sign-in only'}
                  </small>
                </div>
                {((!linked && enabled) || (linked && mfa)) && (
                  <button disabled={busy} type="button" onClick={() => open(method, true)}>
                    {linked ? (zh ? '更换' : 'Change') : zh ? '绑定' : 'Link'}
                  </button>
                )}
                {linked && (!mfa || !auth.require_totp) && (
                  <button
                    className="security-unlink"
                    disabled={busy}
                    type="button"
                    onClick={() => open(method, false)}
                  >
                    {zh ? '解绑' : 'Unlink'}
                  </button>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        !error && <Loader2 size={16} className="animate-spin" />
      )}
      {editing && data && (
        <form className="security-form" onSubmit={submit}>
          <header>
            <h3>
              <KeyRound size={16} />
              {editing.bind
                ? data.totp && bindingTotp
                  ? zh
                    ? '更换'
                    : 'Change '
                  : zh
                    ? '绑定'
                    : 'Link '
                : zh
                  ? '解绑'
                  : 'Unlink '}
              {label(editing.method)}
            </h3>
            <button type="button" aria-label={zh ? '取消' : 'Cancel'} disabled={busy} onClick={close}>
              <X size={16} />
            </button>
          </header>
          <p>
            {linkingSso
              ? zh
                ? '请先验证当前身份。绑定后可免密码登录和解锁，已开启的动态码仍需验证。项目仓库授权保持独立。'
                : 'Verify your identity to enable passwordless sign-in. Existing MFA and separate repository permissions are preserved.'
              : zh
                ? '保存后本账号所有设备均需重新登录。动态码每 30 秒更新，登录时使用过的验证码不能重用。'
                : 'All devices will be signed out. Wait for a new code if you just signed in.'}
          </p>
          <div className="security-fields">
            <label>
              {zh ? '当前登录密码' : 'Current password'}
              <input
                type="password"
                autoComplete="current-password"
                required
                autoFocus
                maxLength={256}
                value={password}
                onChange={(e) => pw(e.target.value)}
              />
            </label>
            {data.totp && (
              <label>
                {zh ? '当前动态码' : 'Current authenticator code'}
                <input
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  required
                  maxLength={6}
                  pattern="[0-9]{6}"
                  placeholder="000000"
                  value={otp}
                  onChange={(e) => current(e.target.value)}
                />
              </label>
            )}
          </div>
          {bindingTotp && (
            <Authenticator name={auth.username ?? ''} secret={secret} code={code} setCode={next} />
          )}
          <footer>
            {error && <span role="alert">{error}</span>}
            <button className="primary" type="submit" disabled={busy}>
              {busy && <Loader2 size={14} className="animate-spin" />}
              {linkingSso
                ? zh
                  ? '验证并继续'
                  : 'Verify and continue'
                : editing.bind
                  ? zh
                    ? '验证并保存'
                    : 'Verify and save'
                  : zh
                    ? '确认解绑'
                    : 'Confirm unlink'}
            </button>
          </footer>
        </form>
      )}
      {!editing && error && <p role="alert">{error}</p>}
    </section>
  );
}
