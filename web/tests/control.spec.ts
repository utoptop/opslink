import { test, expect } from '@playwright/test';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test('control stream, pause across restart, stale requests and authenticated resume', async ({
  page,
}, info) => {
  test.setTimeout(120000);
  const constrained = process.env.OPSLINK_CONSTRAINED === '1';
  if (constrained) {
    const session = await page.context().newCDPSession(page);
    await session.send('Emulation.setCPUThrottlingRate', { rate: 4 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
  }
  const dir = mkdtempSync(join(tmpdir(), 'opslink-controls-'));
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  const base = 'http://' + bind;
  const api = base + '/api/v1';
  const config = join(dir, 'opslink.toml');
  writeFileSync(config, '[server]\nbind="' + bind + '"\ndata_dir="' + dir + '"\n', { mode: 0o600 });
  socket.close();
  const start = () =>
    spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], { cwd: dir, stdio: 'ignore' });
  let backend = start();
  const stop = async () => {
    if (backend.exitCode !== null || backend.signalCode !== null) return;
    const stopped = once(backend, 'exit');
    backend.kill('SIGTERM');
    await stopped;
  };
  const ready = () =>
    expect
      .poll(
        () =>
          fetch(api + '/ready')
            .then((r) => r.ok)
            .catch(() => false),
        { timeout: 15000 },
      )
      .toBe(true);
  const password = randomBytes(24).toString('hex');
  const account = { username: 'control-owner', password };
  const read = async () => (await page.request.get(api + '/control')).json();
  const change = (data: object) => page.request.put(api + '/control', { data });
  try {
    await ready();
    expect((await page.request.get(api + '/control')).status()).toBe(401);
    expect((await page.request.get(api + '/control/events')).status()).toBe(401);
    expect((await page.request.post(api + '/auth/setup', { data: account })).ok()).toBe(true);
    expect(await read()).toMatchObject({ paused: false, revision: 0, active_keys: 0 });
    const cross = await page.request.put(api + '/control', {
      headers: { Origin: 'https://untrusted.invalid' },
      data: { paused: true, revision: 0 },
    });
    expect(cross.status()).toBe(403);
    const host = await page.request.post(api + '/hosts', {
      data: {
        name: 'dev-local',
        hostname: '127.0.0.1',
        port: 1,
        username: 'dev',
        auth_type: 'password',
        password: randomBytes(12).toString('hex'),
        tags: [],
      },
    });
    expect(host.ok()).toBe(true);
    const { id: hostId } = await host.json();
    const trust = await page.request.post(api + '/hosts/' + hostId + '/trust-key', {
      data: { algorithm: 'ssh-ed25519', fingerprint: 'SHA256:isolatedcontrolfixture' },
    });
    expect(trust.ok()).toBe(true);
    const client = await page.request.post(api + '/clients', {
      data: {
        name: 'Observability',
        days: 1,
        scopes: ['monitor'],
        host_ids: [hostId],
        password,
      },
    });
    expect(client.ok()).toBe(true);
    const { token } = await client.json();
    await page.addInitScript(() => localStorage.setItem('opslink.locale', 'zh'));
    await page.goto(base);
    if (constrained) {
      expect(await page.evaluate(() => !!document.createElement('canvas').getContext('webgl2'))).toBe(false);
    }
    await page.locator('aside.rail').getByRole('button', { name: '控制台', exact: true }).click();
    const overview = page.locator('.control-overview');
    await expect(overview.getByText('实时同步')).toBeVisible();
    const call = (history = false) =>
      fetch(api + '/client/tools/' + (history ? 'metrics_history' : 'hosts_list'), {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: JSON.stringify(history ? { host_id: hostId, limit: 1 } : {}),
      });
    const history = await call(true);
    expect(history.ok).toBe(true);
    expect(history.headers.get('x-request-id')).toBeTruthy();
    expect(history.headers.get('x-trace-id')).toMatch(/^[0-9a-f]{32}$/);
    await expect(overview.locator('.co-flow')).toContainText('metrics_history');
    await expect(overview.locator('.co-flow')).toContainText('dev-local');
    await expect(overview.locator('.co-flow')).toContainText('Observability');
    expect(JSON.stringify(await read()).includes(token)).toBe(false);
    await overview.getByRole('button', { name: '暂停写入' }).click();
    await page.getByRole('dialog').getByRole('button', { name: '确认', exact: true }).click();
    await expect(overview.getByRole('button', { name: '恢复写入' })).toBeEnabled();
    expect(await read()).toMatchObject({ paused: true, revision: 1 });
    expect((await change({ paused: true, revision: 0 })).status()).toBe(409);
    expect((await change({ paused: false, revision: 1 })).ok()).toBe(false);
    expect((await call()).ok).toBe(true);
    await expect(overview.locator('.co-table tbody tr')).toHaveCount(2);
    await overview.locator('.co-table tbody tr button').last().click();
    await expect(overview.getByRole('button', { name: '跟随最新' })).toBeVisible();
    for (const width of [1280, 768, 375]) {
      await page.setViewportSize({ width, height: 860 });
      expect(await overview.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(1);
      await page.screenshot({ path: info.outputPath('control-' + width + '.png') });
    }
    // Interrupt the isolated service while the browser is subscribed. The next
    // call happens during the outage from the browser's perspective.
    const closed = once(backend, 'exit');
    await page.context().setOffline(true);
    backend.kill('SIGKILL');
    await closed;
    await expect(overview.getByText('等待同步')).toBeVisible();
    backend = start();
    await ready();
    expect((await page.request.post(api + '/auth/login', { data: account })).ok()).toBe(true);
    expect(await read()).toMatchObject({ paused: true, revision: 1 });
    expect((await call()).ok).toBe(true);
    const resumed = Date.now();
    await page.context().setOffline(false);
    await expect(overview.getByText('实时同步')).toBeVisible({ timeout: 25000 });
    await expect(overview.locator('.co-table tbody tr')).toHaveCount(3);
    if (constrained) console.log('reconnect_ms', Date.now() - resumed);
    expect((await change({ paused: false, revision: 1, password })).ok()).toBe(true);
    expect(await read()).toMatchObject({ paused: false, revision: 2 });

    // No SSH server or automatic execution. The only approval attempt is made
    // after pause has durably rejected the proposal.
    const writer = await page.request.post(api + '/clients', {
      data: { name: 'review-only', days: 1, scopes: ['operate'], host_ids: [hostId], direct: false, password },
    });
    expect(writer.ok()).toBe(true);
    const { token: writerToken } = await writer.json();
    const send = (requestId: string) =>
      fetch(api + '/client/tools/server_exec', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + writerToken, 'Content-Type': 'application/json' },
        body: JSON.stringify({ host_id: hostId, request_id: requestId, command: 'printf local_fixture' }),
      });
    const pending = await (await send('pause_test')).json();
    expect(pending.status, pending.code).toBe('pending');
    expect((await (await send('pause_test')).json()).id).toBe(pending.id);
    expect(await read()).toMatchObject({ pending: 1 });
    const paused = await change({ paused: true, revision: 2 });
    expect(await paused.json()).toMatchObject({ revision: 3, cancelled: 1 });
    const blocked = await send('new_during_pause');
    expect(blocked.status).toBe(423);
    expect((await blocked.json()).code).toBe('CLIENT_WRITES_PAUSED');
    const approval = api + '/clients/requests/' + pending.id;
    expect((await change({ paused: false, revision: 3, password })).ok()).toBe(true);
    expect((await page.request.post(approval, { data: { approve: true } })).status()).toBe(409);
    expect(await (await page.request.get(approval)).json()).toMatchObject({
      status: 'rejected', phase: 'cancelled',
    });
    expect(await read()).toMatchObject({ paused: false, pending: 0, running: 0, queued: 0 });
  } finally {
    await stop();
    rmSync(dir, { force: true, recursive: true });
  }
});
