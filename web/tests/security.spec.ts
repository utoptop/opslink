import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });

test('Security · short cookie, MFA enrollment, unlink, SSO state and lock', async ({ page }, info) => {
  test.setTimeout(65000);
  page.setDefaultTimeout(7000);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-security-'));
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  socket.close();
  const base = 'http://' + bind;
  const config = join(dir, 'opslink.toml');
  writeFileSync(
    config,
    `[server]
bind = "${bind}"
data_dir = ${JSON.stringify(dir)}
public_url = "${base}"
[auth]
secure_cookie = false
login_cache_secs = 180
require_totp = false
[github]
client_id = "fixture-github"
client_secret = "private-github"
[google]
client_id = "fixture-google"
client_secret = "private-google"
`,
    { mode: 0o600 },
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], {
    cwd: resolve('..'),
    stdio: 'ignore',
  });
  const url = base + '/api/v1/auth';
  const snapshot = (name: string) => page.screenshot({ path: info.outputPath(name + '.png') });
  const post = (path: string, data: object) => page.request.post(url + path, { data });
  const status = async () => (await page.request.get(url + '/status')).json();
  try {
    await expect
      .poll(() =>
        fetch(base + '/api/v1/health')
          .then((r) => r.ok)
          .catch(() => false),
      )
      .toBeTruthy();
    const account = { username: 'security-owner', password: 'private-fixture-password' };
    const session = await post('/setup', { ...account, remember: true });
    expect(session.ok()).toBe(true);
    expect(session.headers()['set-cookie']).toContain('Max-Age=180');
    const started = await status();
    expect(started).toMatchObject({
      authenticated: true,
      providers: { github: true, google: true },
      login_cache_secs: 180,
    });
    expect(JSON.stringify(started)).not.toContain('private');
    const active = await post('/activity', {});
    expect(active.status()).toBe(204);
    expect(active.headers()['set-cookie']).toContain('Max-Age=180');
    const cached = (await page.context().cookies()).find((c) => c.name === 'aegis_session')!;
    expect(cached.httpOnly).toBe(true);
    expect(cached.sameSite).toBe('Lax');
    const lock = await post('/lock', {});
    expect(lock.ok()).toBe(true);
    expect((await lock.json()).vault_unlocked).toBe(false);
    expect(lock.headers()['set-cookie']).not.toContain('Max-Age');
    expect((await post('/activity', {})).status()).toBe(423);
    expect((await post('/sso/google/start', { bind: true, password: account.password })).status()).toBe(423);
    await page.goto(base);
    await expect(page.locator('.security-providers button')).toHaveCount(2);
    const unlock = await post('/sso/github/start', {});
    expect(unlock.ok()).toBe(true);
    expect((await status()).authenticated).toBe(false);
    const unlockState = new URL((await unlock.json()).url).searchParams.get('state')!;
    const cancelled = await page.request.get(
      url + '/sso/github/callback?error=access_denied&state=' + unlockState,
      { maxRedirects: 0 },
    );
    expect(cancelled.headers().location).toBe('/?sso=cancelled&provider=github');
    await page.goto(base + '/?sso=upgrade');
    await expect(page.getByText(/旧版绑定需要一次本地登录/)).toBeVisible();
    await expect(
      (await page.request.get(url + '/status', { headers: { Cookie: 'aegis_session=' + cached.value } }))
        .json()
        .then((s) => s.authenticated),
    ).resolves.toBe(false);
    await page.goto(base);
    await expect(page.locator('.security-providers button')).toHaveCount(2);
    await expect(page.locator('.security-remember')).toContainText('3 分钟');
    await expect(page.locator('.auth-card [autocomplete=one-time-code]')).toHaveCount(0);
    await snapshot('login');
    const missing = await post('/login/start', { ...account, username: 'missing-user' });
    const wrong = await post('/login/start', { ...account, password: 'wrong' });
    expect(missing.status()).toBe(401);
    expect(wrong.status()).toBe(401);
    const { request_id: unknownId, ...unknownAccount } = await missing.json();
    const { request_id: failedId, ...badPassword } = await wrong.json();
    expect(unknownId).toMatch(/^[0-9a-f-]{36}$/i);
    expect(failedId).toMatch(/^[0-9a-f-]{36}$/i);
    expect(unknownId).not.toBe(failedId);
    expect(unknownAccount).toEqual(badPassword);
    expect((await status()).login_pending).toBe(false);
    const signIn = async () => {
      await page.locator('.auth-card [name=username]').fill(account.username);
      await page.locator('.auth-card [name=vault-or-login]').fill(account.password);
      await page.locator('.auth-card button[type=submit]').click();
    };
    for (const name of ['google', 'github']) {
      const init = await post('/sso/' + name + '/start', {});
      const u = new URL((await init.json()).url);
      expect(u.searchParams.get('redirect_uri')).toBe(url + '/sso/' + name + '/callback');
      expect(u.searchParams.get('code_challenge_method')).toBe('S256');
      expect(u.searchParams.get('code_challenge')).toHaveLength(43);
      expect(u.searchParams.get('prompt')).toBe('select_account');
      expect(u.searchParams.get('scope')).toBe(name === 'github' ? 'read:user' : 'openid');
      expect(u.searchParams.has('login')).toBe(false);
      expect(u.searchParams.get('state')).toHaveLength(43);
      expect(u.searchParams.has('nonce')).toBe(name === 'google');
      expect(u.toString()).not.toContain('private');
      const failed = await page.request.get(
        url + '/sso/' + name + '/callback?code=local&state=' + 'A'.repeat(43),
        { headers: { 'Sec-Fetch-Site': 'cross-site' }, maxRedirects: 0 },
      );
      expect(failed.status()).toBe(303);
      expect(failed.headers().location).toBe('/?sso=failed');
      expect((await status()).authenticated).toBe(false);
    }
    expect((await post('/sso/github/start', { scope: 'repo' })).status()).toBe(422);
    await page.goto(base + '/?sso=unlinked&provider=github');
    await expect(page.getByText(/此身份未关联/)).toBeVisible();
    await expect(page).toHaveURL(base + '/');
    await snapshot('login-switch');
    const states = new Set<string>();
    const provider = 'https://github.com/login/oauth/authorize**';
    await page.route(provider, async (route) => {
      const u = new URL(route.request().url());
      const state = u.searchParams.get('state')!;
      states.add(state);
      await route.fulfill({
        status: 302,
        headers: { location: url + '/sso/github/callback?error=access_denied&state=' + state },
        body: '',
      });
    });
    for (const count of [1, 2]) {
      await page.getByRole('button', { name: '切换 GitHub 账号' }).click();
      await expect.poll(() => states.size).toBe(count);
      await expect(page.getByText(/已取消授权/)).toBeVisible();
      await expect(page).toHaveURL(base + '/');
      await expect(page.locator('.auth-card [name=vault-or-login]')).toBeEnabled();
      expect((await status()).authenticated).toBe(false);
    }
    await page.unroute(provider);
    const local = await post('/login', { ...account, remember: false });
    expect(local.headers()['set-cookie']).not.toContain('Max-Age');
    expect((await post('/sso/github/start', { bind: true, password: 'incorrect' })).status()).toBe(401);
    expect((await post('/sso/github/start', { bind: true, password: account.password })).status()).toBe(200);
    await page.reload();
    const nav = () => page.locator('.rail nav button').filter({ hasText: '账号与安全' }).click();
    await nav();
    const auth = page.locator('.security-method').filter({ hasText: '身份验证器' });
    await auth.getByRole('button', { name: '绑定', exact: true }).click();
    const seed = (await page.locator('.security-form .seed').textContent())!;
    const bits = Array.from(seed, (c) =>
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0'),
    ).join('');
    const key = Buffer.from(bits.match(/.{8}/g)!.map((s) => parseInt(s, 2)));
    const code = (step: number) => {
      const c = Buffer.alloc(8);
      c.writeBigInt64BE(BigInt(step));
      const mac = createHmac('sha1', key).update(c).digest();
      return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
    };
    if (Date.now() % 30000 > 24500) await page.waitForTimeout(5800);
    const step = Math.floor(Date.now() / 30000);
    await page.locator('.security-form input[type=password]').fill(account.password);
    await page.locator('.security-form [aria-label=TOTP]').fill(code(step - 1));
    await page.locator('.security-form button[type=submit]').click();
    await expect(page.locator('.auth-card')).toBeVisible();
    expect((await post('/login', { ...account, otp: code(step - 1) })).status()).toBe(401);
    expect((await post('/login', account)).status()).toBe(401);
    await signIn();
    const input = page.locator('.auth-card input[name=otp]');
    await expect(input).toBeFocused();
    await expect(page.locator('.auth-card [name=vault-or-login]')).toHaveCount(0);
    expect(await status()).toMatchObject({
      authenticated: false,
      vault_unlocked: false,
      login_pending: true,
    });
    expect((await page.request.get(url + '/methods')).status()).toBe(401);
    const challenge = (await page.context().cookies()).find((c) => c.name === 'opslink_password_mfa')!;
    expect(challenge.httpOnly).toBe(true);
    expect(challenge.sameSite).toBe('Strict');
    expect(challenge.expires - Date.now() / 1000).toBeLessThan(185);
    await page.reload();
    await expect(input).toBeFocused();
    await snapshot('otp');
    await page.getByRole('button', { name: '返回登录' }).click();
    await expect(input).toHaveCount(0);
    expect((await status()).login_pending).toBe(false);
    const replay = () =>
      page.request.post(url + '/login/verify', {
        data: { otp: code(step) },
        headers: { Cookie: 'opslink_password_mfa=' + challenge.value },
      });
    expect((await replay()).status()).toBe(401);
    await signIn();
    await input.fill(code(step - 1));
    await page.locator('.auth-card button[type=submit]').click();
    await expect(page.getByRole('alert')).toContainText('动态码无效');
    expect((await status()).authenticated).toBe(false);
    await signIn();
    await input.fill(code(step));
    const submitted = page.waitForRequest((r) => r.url() === url + '/login/verify');
    await page.locator('.auth-card button[type=submit]').click();
    expect((await submitted).postDataJSON()).toEqual({ otp: code(step) });
    await expect(page.locator('.auth-card')).toHaveCount(0);
    expect(await status()).toMatchObject({
      authenticated: true,
      vault_unlocked: true,
      login_pending: false,
    });
    const stored = await page.context().cookies();
    expect(stored.find((c) => c.name === 'aegis_session')!.expires).toBeGreaterThan(Date.now() / 1000);
    expect(stored.some((c) => c.name === 'opslink_password_mfa')).toBe(false);
    await nav();
    await expect(auth).toContainText('双重验证已开启');
    await snapshot('security');
    const unlink = { action: 'totp.unbind', password: account.password };
    expect((await post('/methods', { ...unlink, otp: code(step) })).status()).toBe(401);
    await auth.getByRole('button', { name: '解绑' }).click();
    await page.locator('.security-form input[type=password]').fill(account.password);
    await page.locator('.security-form input[inputmode=numeric]').fill(code(step + 1));
    await page.locator('.security-form button[type=submit]').click();
    await expect(page.locator('.auth-card')).toBeVisible();
    await signIn();
    await expect(page.locator('.auth-card')).toHaveCount(0);
    expect(await status()).toMatchObject({
      authenticated: true,
      vault_unlocked: true,
      login_pending: false,
    });
    expect((await (await page.request.get(url + '/methods')).json()).totp).toBe(false);
    expect((await post('/logout', {})).ok()).toBe(true);
    // The signed identity is verified in the Rust tests. Simulate only the UI
    // handoff returned after the provider callback, never an external login.
    const signedOut = await status();
    let approved = false;
    await page.route(url + '/status', (route) =>
      route.fulfill({ json: approved ? started : { ...signedOut, sso_pending: true } }),
    );
    await page.route(url + '/sso/verify', (route) => {
      approved = true;
      return route.fulfill({ json: { ...started, sso_pending: false } });
    });
    await page.goto(base);
    await expect(page.getByText(/账号验证已通过/)).toBeVisible();
    await expect(input).toBeFocused();
    await expect(page.locator('.auth-card [name=username], .auth-card input[type=password]')).toHaveCount(0);
    await snapshot('sso-otp');
    await input.fill('123456');
    const verified = page.waitForRequest((request) => request.url() === url + '/sso/verify');
    await page.locator('.auth-card button[type=submit]').click();
    expect((await verified).postDataJSON()).toEqual({ otp: '123456' });
    await expect(page.locator('.auth-card')).toHaveCount(0);
  } finally {
    backend.kill('SIGTERM');
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
