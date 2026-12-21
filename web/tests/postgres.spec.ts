import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });

test('PostgreSQL 19 · preview, typed confirmation and lock boundary', async ({ page }, info) => {
  test.setTimeout(40000);
  page.setDefaultTimeout(6500);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-projects-'));
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  socket.close();
  const base = 'http://' + bind;
  const file = join(dir, 'opslink.toml');
  writeFileSync(
    file,
    `[server]
bind = "${bind}"
public_url = "${base}"
data_dir = "${dir}"
[auth]
secure_cookie = false
`,
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', file], {
    cwd: resolve('..'),
    stdio: 'ignore',
  });
  const photo = (name: string) => page.screenshot({ path: info.outputPath(name + '.png') });
  const api = base + '/api/v1';
  const post = async (path: string, data: unknown) => {
    const result = await page.request.post(api + path, { data });
    expect(result.ok(), await result.text()).toBeTruthy();
    return result.json();
  };
  try {
    await expect
      .poll(
        () =>
          fetch(api + '/health')
            .then((r) => r.ok)
            .catch(() => false),
        { timeout: 15000 },
      )
      .toBe(true);
    const endpoint = '/projects/environments/test/postgres';
    expect((await page.request.get(api + endpoint)).status()).toBe(401);
    await post('/auth/setup', { username: 'owner7', password: 'fixture-user-pass-918' });
    const host = await post('/hosts', {
      name: 'pg-test',
      hostname: '127.0.0.1',
      username: 'ops',
      port: 1,
      auth_type: 'password',
      password: 'fixture-only',
      tags: [],
    });
    const fingerprint = 'SHA256:fixture-ssh-pg19-only';
    await post('/hosts/' + host.id + '/trust-key', { algorithm: 'ssh-ed25519', fingerprint });
    await post('/projects/catalog/projects', { name: 'Store' });
    const catalog = await (await page.request.get(api + '/projects/catalog')).json();
    const path = '/projects/environments/' + catalog.environments[0].id + '/postgres';
    const payload = {
      name: 'sales-db',
      host_id: host.id,
      database_name: 'app',
      username: 'app_admin',
      fingerprint,
      confirm: 'wrong',
    };
    expect((await page.request.post(api + path, { data: payload })).status()).toBe(400);
    expect(
      (
        await page.request.post(api + path, {
          data: { ...payload, confirm: 'sales-db', fingerprint: 'stale' },
        })
      ).status(),
    ).toBe(409);
    expect(await (await page.request.get(api + path)).json()).toEqual([]);
    await page.goto(base);
    await page.locator('.rail nav').getByRole('button', { name: /^项目/ }).click();
    const view = page.locator('.proj');
    await view.getByRole('button', { name: /Store/ }).click();
    await view.getByRole('button', { name: '数据库', exact: true }).click();
    await view.getByRole('button', { name: /创建 PostgreSQL/ }).click();
    await view.getByPlaceholder('orders-pg').fill('sales-db');
    await expect(view.getByText(fingerprint)).toBeVisible();
    const submit = view.getByRole('button', { name: '确认部署' });
    await expect(submit).toBeDisabled();
    await view.getByLabel(/输入服务名确认操作/).fill('sales-db');
    await expect(submit).toBeEnabled();
    await photo('pg-preview');
    await page.setViewportSize({ width: 390, height: 830 });
    expect(await view.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
    await photo('pg-mobile');
    // The fixture points at a closed loopback port. No server is contacted.
    await submit.click();
    await expect(view.locator('.pg-live')).toHaveText('待检查', { timeout: 10000 });
    await view.locator('.pg-detail summary').click();
    await expect(view.getByText(/~\/.opslink-postgres\/.*\/password/)).toBeVisible();
    const rows = await (await page.request.get(api + path)).json();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ status: 'unknown', name: 'sales-db' });
    expect(rows[0]).not.toHaveProperty('password');
    await post('/auth/lock', {});
    expect((await page.request.get(api + path)).status()).toBe(423);
  } finally {
    backend.kill('SIGTERM');
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
