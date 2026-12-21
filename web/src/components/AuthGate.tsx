import { Authenticator, randomSecret } from './Authenticator';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { LogOut, ArrowRight, ShieldCheck } from 'lucide-react';
import { LoginArtwork } from './LoginArtwork';
import { ProviderIcon, startSso, type SsoProvider } from './SecurityMethods';
import './securityMethods.css';
import { Brand } from './Sidebar';
import { api, ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { AuthStatus } from '../types';
import { ThemeLangSwitcher } from './ThemeLangSwitcher';

interface AuthGateProps {
  monitor: () => void;
  status: AuthStatus;
  onStatusChange: (next: AuthStatus) => void;
}

export function AuthGate({ monitor, status, onStatusChange }: AuthGateProps) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh';
  const [username, setName] = useState(status.username ?? ''),
    [otp, setOtp] = useState(''),
    [challenge, setChallenge] = useState(''),
    [retry, setRetry] = useState(0);
  const [loginPass, setLoginPass] = useState(''),
    [repeat, setRepeat] = useState(''),
    [secret, seed] = useState('');
  const [recovering, recover] = useState(false),
    [recovery, setCode] = useState(''),
    [notice, notify] = useState('');
  const [remember, setRemember] = useState(true);
  const localOtp = !!status.login_pending && !recovering;
  const checkingOtp = localOtp || (!!status.sso_pending && !status.authenticated && !recovering);
  const verification = localOtp ? '/auth/login' : '/auth/sso';
  const providers = (['google', 'github'] as const).filter((key) => status.providers?.[key]);
  const enrolling = !status.managed || recovering;
  const account = !enrolling && !checkingOtp;
  const widget = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!status.site_key || !widget.current) return;
    type Cloud = {
      render: (target: Element, opts: Record<string, unknown>) => string;
      remove: (id: string) => void;
    };
    const cf = () => (window as Window & { turnstile?: Cloud }).turnstile;
    let id: string | undefined;
    function render() {
      if (widget.current)
        id = cf()?.render(widget.current, {
          sitekey: status.site_key,
          callback: setChallenge,
          'expired-callback': () => setChallenge(''),
          'error-callback': () => setChallenge(''),
          size: 'flexible',
        });
    }
    let script = document.querySelector<HTMLScriptElement>('#turnstile');
    if (!script) {
      script = document.createElement('script');
      script.id = 'turnstile';
      script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      document.head.append(script);
    }
    if (cf()) render();
    else script.addEventListener('load', render);
    return () => {
      script.removeEventListener('load', render);
      if (id) cf()?.remove(id);
    };
  }, [status.site_key, retry, status.authenticated, checkingOtp]);
  const [password, setPassword] = useState('');
  const [legacy, setLegacy] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mode: 'setup' | 'unlock' | 'login' = enrolling
    ? 'setup'
    : status.authenticated && !status.vault_unlocked
      ? 'unlock'
      : 'login';

  const [switchAccount, switchTo] = useState<SsoProvider>();
  const [redirecting, redirect] = useState<SsoProvider>();
  useEffect(() => {
    if (status.authenticated) return;
    const url = new URL(location.href);
    const result = url.searchParams.get('sso');
    if (!result || !['failed', 'cancelled', 'unlinked', 'conflict', 'upgrade', 'key'].includes(result))
      return;
    const provider = url.searchParams.get('provider');
    if (provider === 'github' || provider === 'google') switchTo(provider);
    if (result === 'upgrade') {
      notify(
        zh
          ? '旧版绑定需要一次本地登录来启用免密解锁。请用原账号登录一次，无需重新绑定。'
          : 'Sign in once with your local account to migrate the existing link. No relinking is needed.',
      );
    } else if (result === 'key') {
      setError(
        zh
          ? '无法读取单点登录密钥。请用本地账号登录，并检查 sso.key 或 auth.sso_key。'
          : 'SSO key unavailable. Use your local account and check sso.key or auth.sso_key.',
      );
    } else if (result === 'unlinked') {
      setError(
        zh
          ? '此身份未关联可用的 OpsLink 账号。请换一个已绑定的账号，或用账号密码登录。'
          : 'No active OpsLink account is linked to this identity. Choose another account or use your password.',
      );
    } else if (result === 'cancelled') {
      notify(
        zh
          ? '已取消授权。可以切换账号或使用密码登录。'
          : 'Sign-in cancelled. Choose another account or use your password.',
      );
    } else {
      setError(
        zh
          ? '单点登录未完成。请切换已绑定的账号重试，或使用密码登录。'
          : 'Sign-in failed. Choose a linked account or sign in with a password.',
      );
    }
    url.searchParams.delete('sso');
    url.searchParams.delete('provider');
    history.replaceState(history.state, '', url.pathname + url.search + url.hash);
  }, [zh, status.authenticated]);
  useEffect(() => {
    // Navigating back from an external provider may restore a busy form
    // from the browser's page cache, without a React remount.
    function restore(event: PageTransitionEvent) {
      if (!event.persisted) return;
      setBusy(false);
      setPassword('');
      setLegacy('');
      setOtp('');
      setChallenge('');
      setRetry((v) => v + 1);
      redirect(undefined);
      void api
        .authStatus()
        .then(onStatusChange)
        .catch(() => {});
    }
    window.addEventListener('pageshow', restore);
    return () => window.removeEventListener('pageshow', restore);
  }, [onStatusChange]);
  async function via(provider: SsoProvider) {
    if (busy) return;
    setBusy(true);
    switchTo(provider);
    redirect(provider);
    setPassword('');
    setLegacy('');
    setError(null);
    notify('');
    try {
      await startSso(provider, { remember, challenge });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t('auth.errFailed'));
      setChallenge('');
      setRetry((v) => v + 1);
      redirect(undefined);
      setBusy(false);
    }
  }
  async function cancelVerification() {
    setBusy(true);
    try {
      setError(null);
      await request(verification + '/cancel', { method: 'POST', body: '{}' });
      setOtp('');
      onStatusChange(await api.authStatus());
    } catch {
      setError(t('auth.errFailed'));
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (enrolling && loginPass !== repeat) {
      setError(zh ? '两次账号密码不一致' : 'Login passwords do not match');
      return;
    }
    setBusy(true);
    notify('');
    try {
      if (checkingOtp) {
        const next = await request<AuthStatus>(verification + '/verify', {
          method: 'POST',
          body: JSON.stringify({ otp }),
        });
        setOtp('');
        if (next.role === 'admin' && !next.vault_unlocked) monitor();
        onStatusChange(next);
        return;
      }
      const next = await request<AuthStatus>(
        '/auth/' + (recovering ? 'recover' : enrolling ? 'setup' : 'login/start'),
        {
          method: 'POST',
          body: JSON.stringify({
            username,
            remember,
            password: enrolling ? loginPass : password,
            master_password: legacy || undefined,
            challenge,
            ...(enrolling ? { secret, otp, recovery } : {}),
          }),
        },
      );
      seed('');
      setRepeat('');
      setLoginPass('');
      setOtp('');
      if (!next.login_pending) setName('');
      setPassword('');
      setLegacy('');
      setCode('');
      if (recovering) {
        recover(false);
        notify(
          zh
            ? '恢复完成，请使用新密码登录并重新生成恢复码。'
            : 'Password reset. Sign in and generate new recovery codes.',
        );
        return;
      }
      onStatusChange(next);
    } catch (err) {
      if (checkingOtp) {
        setOtp('');
        await api
          .authStatus()
          .then(onStatusChange)
          .catch(() => {});
        setError(
          !localOtp && err instanceof ApiError && err.status === 423
            ? zh
              ? '无法读取单点登录密钥。请使用本地账号并检查密钥配置。'
              : 'SSO key unavailable. Sign in locally and check your key configuration.'
            : zh
              ? '动态码无效、已使用或验证已过期，请重新登录。'
              : 'Invalid or expired code. Start sign-in again.',
        );
      } else if (account && err instanceof ApiError && err.status === 401) {
        setError(
          err.message === 'Please retry in one minute'
            ? zh
              ? '尝试次数过多，请稍后再试。'
              : err.message
            : zh
              ? '账号或密码不正确，请重试。'
              : 'Invalid account ID or password.',
        );
      } else setError(err instanceof ApiError ? err.message : t('auth.errFailed'));
    } finally {
      setChallenge('');
      setRetry((x) => x + 1);
      setBusy(false);
    }
  }

  async function handleLogout() {
    setBusy(true);
    try {
      const next = await api.logout();
      onStatusChange(next);
    } finally {
      setChallenge('');
      setRetry((x) => x + 1);
      setBusy(false);
    }
  }

  return (
    <main className="auth-screen">
      <div className="absolute top-5 left-6">
        <Brand />
      </div>
      <div className="absolute top-5 right-6 z-10">
        <ThemeLangSwitcher compact />
      </div>
      <LoginArtwork />
      <div className={'surface-modal auth-card' + (enrolling ? ' onboarding' : '')}>
        <div className="mb-7">
          <div className="vault-mark">
            <svg
              width="35"
              height="35"
              viewBox="0 0 32 32"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
            >
              <rect x="5" y="13" width="22" height="16" rx="5" />
              <path d="M10 13V9a6 6 0 0 1 12 0v4M16 20v3" />
            </svg>
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-primary">
              {checkingOtp
                ? zh
                  ? '双重验证'
                  : 'Two-step verification'
                : recovering
                  ? zh
                    ? '恢复管理员'
                    : 'Recover access'
                  : enrolling
                    ? zh
                      ? '创建唯一管理员'
                      : 'Create administrator'
                    : mode === 'unlock'
                      ? zh
                        ? '解锁凭据库'
                        : 'Unlock your vault'
                      : t('auth.loginTitle')}
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              {checkingOtp
                ? zh
                  ? localOtp
                    ? '请输入身份验证器中的 6 位动态码，3 分钟内完成验证。'
                    : '账号验证已通过。请在 3 分钟内输入身份验证器中的 6 位动态码。'
                  : 'Enter the six-digit code from your authenticator within three minutes.'
                : recovering
                  ? zh
                    ? '输入管理员 ID、恢复码和新密码。旧恢复码、会话、动态码和单点登录绑定将失效。'
                    : 'Use your ID, recovery code and new password. Existing codes, sessions, MFA and linked accounts will be revoked.'
                  : enrolling
                    ? zh
                      ? '账号密码同时保护加密凭据，登录后请生成离线恢复码。'
                      : 'Your password protects the vault. Save recovery codes after sign-in.'
                    : mode === 'unlock'
                      ? zh
                        ? providers.length
                          ? '使用已绑定的账号或本地密码解锁，也可继续查看监控。'
                          : '使用本地密码解锁，或继续查看监控。'
                        : 'You are signed in. Unlock encrypted credentials or continue to monitoring.'
                      : zh
                        ? providers.length
                          ? '通过已绑定的账号免密登录，或使用本地账号。'
                          : '使用账号 ID 和密码登录 OpsLink。'
                        : providers.length
                          ? 'Continue with a linked identity or your local account.'
                          : 'Sign in with your OpsLink account ID and password.'}
            </p>
          </div>
        </div>

        <form key={checkingOtp ? 'otp' : 'credentials'} onSubmit={handleSubmit} className="space-y-4">
          {account && providers.length > 0 && (
            <section className="security-providers">
              <div>
                {providers.map((p) => (
                  <button
                    type="button"
                    data-provider={p}
                    data-switch={switchAccount === p}
                    disabled={busy || (!!status.site_key && !challenge)}
                    key={p}
                    onClick={() => void via(p)}
                  >
                    <ProviderIcon provider={p} />
                    {switchAccount === p
                      ? zh
                        ? `切换 ${p === 'google' ? 'Google' : 'GitHub'} 账号`
                        : `Switch ${p === 'google' ? 'Google' : 'GitHub'} account`
                      : p === 'google'
                        ? 'Google'
                        : 'GitHub'}
                  </button>
                ))}
              </div>
              <div className="provider-divider">{zh ? '或使用本地账号' : 'Or use a local account'}</div>
            </section>
          )}
          {enrolling && (
            <div className="admin-enroll">
              <label>
                {zh ? '管理员 ID' : 'Administrator ID'}
                <input
                  name="username"
                  autoFocus
                  autoComplete="username"
                  minLength={3}
                  maxLength={48}
                  required
                  pattern="[a-zA-Z0-9._\-]+"
                  value={username}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="admin"
                />
              </label>
              <div>
                <label>
                  {zh ? '登录密码' : 'Login password'}
                  <input
                    name="login-pass"
                    type="password"
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={loginPass}
                    onChange={(e) => setLoginPass(e.target.value)}
                    placeholder={zh ? '至少 12 位' : '12+ characters'}
                  />
                </label>
                <label>
                  {zh ? '确认登录密码' : 'Confirm password'}
                  <input
                    name="repeat"
                    type="password"
                    required
                    autoComplete="new-password"
                    value={repeat}
                    onChange={(e) => setRepeat(e.target.value)}
                  />
                </label>
              </div>
            </div>
          )}
          {account && (
            <input
              className="input-themed w-full rounded-xl p-3 text-sm"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setName(e.target.value)}
              placeholder={zh ? '账号 ID' : 'Account ID'}
              name="username"
              autoFocus
            />
          )}
          {account && (
            <input
              type="password"
              name="vault-or-login"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={zh ? '账号密码' : 'Password'}
              className="input-themed w-full rounded-xl p-3 text-sm"
            />
          )}
          {recovering && (
            <input
              type="password"
              required
              name="recovery"
              autoComplete="off"
              value={recovery}
              onChange={(e) => setCode(e.target.value)}
              placeholder={zh ? '一次性恢复码' : 'Recovery code'}
              className="input-themed w-full rounded-xl p-3 text-sm"
            />
          )}
          {!checkingOtp && !recovering && ((enrolling && status.initialized) || status.migration) && (
            <label className="block text-xs text-muted">
              {zh
                ? '旧版管理员首次登录需迁移凭据，普通用户留空。'
                : 'Existing administrators only · enter the old vault password once.'}
              <input
                className="input-themed mt-2 w-full rounded-xl p-3 text-sm"
                name="legacy"
                type="password"
                autoComplete="off"
                value={legacy}
                onChange={(e) => setLegacy(e.target.value)}
                placeholder={zh ? '原凭据库主密码（仅本次）' : 'Previous vault password (once)'}
              />
            </label>
          )}
          {notice && (
            <p role="status" className="text-xs text-secondary">
              {notice}
            </p>
          )}
          {enrolling && (
            <div>
              <button
                type="button"
                className="btn-watch"
                onClick={() => {
                  seed(secret ? '' : randomSecret());
                  setOtp('');
                }}
              >
                {secret ? (zh ? '取消绑定' : 'Cancel') : zh ? '扫码绑定身份验证器' : 'Pair authenticator'}{' '}
                {status.require_totp ? ' *' : ''}
              </button>
              {secret && <Authenticator name={username} secret={secret} code={otp} setCode={setOtp} />}
            </div>
          )}
          {checkingOtp && (
            <label className="security-code">
              <span>
                <ShieldCheck size={16} />
                {zh ? '验证器动态码' : 'Authenticator code'}
              </span>
              <input
                name="otp"
                inputMode="numeric"
                autoComplete="one-time-code"
                aria-label="TOTP"
                className="input-themed"
                placeholder="000000"
                autoFocus
                required
                pattern="[0-9]{6}"
                maxLength={6}
                value={otp}
                onChange={(e) => setOtp(e.target.value.replace(/\D/g, '').slice(0, 6))}
              />
            </label>
          )}
          {!checkingOtp && !recovering && !!status.login_cache_secs && (
            <label
              className="security-remember"
              title={
                zh
                  ? '仅真实操作续期，锁库后需重新验证'
                  : 'Activity extends sign-in. Reauthenticate after locking.'
              }
            >
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
              <span>{zh ? '在此设备保持登录' : 'Stay signed in'}</span>
              <small>
                {Math.ceil(status.login_cache_secs / 60)} {zh ? '分钟' : 'min'}
              </small>
            </label>
          )}
          {status.site_key && !checkingOtp && <div ref={widget} />}
          {mode === 'unlock' && !checkingOtp && (
            <button type="button" className="btn-watch" onClick={monitor}>
              {zh ? '保持锁定，查看实时监控' : 'View monitoring while locked'} ↗
            </button>
          )}
          {error && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-400"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={
              busy ||
              (checkingOtp && otp.length !== 6) ||
              (!!status.site_key && !challenge && !checkingOtp) ||
              !!(enrolling && status.require_totp && !secret)
            }
            className="btn-accent flex w-full items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-60"
          >
            {redirecting
              ? zh
                ? '正在前往账号选择…'
                : 'Opening account chooser…'
              : busy
                ? checkingOtp
                  ? zh
                    ? '正在验证…'
                    : 'Verifying…'
                  : t('auth.deriving')
                : checkingOtp
                  ? zh
                    ? mode === 'unlock'
                      ? '验证并解锁'
                      : '验证并登录'
                    : mode === 'unlock'
                      ? 'Verify and unlock'
                      : 'Verify and sign in'
                  : mode === 'unlock'
                    ? zh
                      ? '解锁'
                      : 'Unlock'
                    : recovering
                      ? zh
                        ? '重设密码'
                        : 'Reset password'
                      : enrolling
                        ? zh
                          ? '创建管理员并进入'
                          : 'Create administrator'
                        : zh
                          ? '登录'
                          : 'Sign in'}
            {!busy && <ArrowRight size={17} />}
          </button>

          {checkingOtp && (
            <button
              type="button"
              disabled={busy}
              className="btn-watch w-full"
              onClick={() => void cancelVerification()}
            >
              {zh ? '返回登录' : 'Back to sign-in'}
            </button>
          )}
          {status.managed && !checkingOtp && (
            <button
              type="button"
              className="btn-watch w-full"
              disabled={busy}
              onClick={() => {
                recover(!recovering);
                setError(null);
                setOtp('');
                seed('');
                setPassword('');
                setLoginPass('');
                setRepeat('');
                setCode('');
                setLegacy('');
                notify('');
              }}
            >
              {recovering
                ? zh
                  ? '返回登录'
                  : 'Back to sign-in'
                : zh
                  ? '使用管理员恢复码'
                  : 'Use a recovery code'}
            </button>
          )}
          {mode === 'unlock' && !checkingOtp && (
            <button
              type="button"
              onClick={handleLogout}
              disabled={busy}
              className="hover-elevated flex w-full items-center justify-center gap-1.5 rounded-xl border border-subtle bg-panel px-4 py-2 text-xs font-medium text-secondary transition"
            >
              <LogOut className="h-3.5 w-3.5" />
              {t('auth.signOutSession')}
            </button>
          )}
        </form>

        <div className="mt-5 border-t border-subtle pt-4 text-[11px] leading-relaxed text-muted">
          {t('auth.securityFootnote', {
            mins: Math.round(status.idle_timeout_secs / 60),
          })}
        </div>
      </div>
    </main>
  );
}
