import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });
test('Deploy agents in bulk, show pending and verified states, protect existing enrollment', async ({
  page,
}, info) => {
  test.setTimeout(40000);
  page.setDefaultTimeout(4500);
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  socket.close();
  const dir = mkdtempSync(join(tmpdir(), 'opslink-enroll-'));
  const config = join(dir, 'opslink.toml');
  writeFileSync(
    config,
    '[server]\nbind=' +
      JSON.stringify(bind) +
      '\ndata_dir=' +
      JSON.stringify(dir) +
      '\n[monitor]\nbackground_secs=300\n',
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], { cwd: dir });
  const base = 'http://' + bind;
  const api = base + '/api/v1/';
  const end = Date.parse('2026-12-20T10:24:00Z');
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  try {
    await expect
      .poll(async () => {
        try {
          return (await fetch(api + 'health')).ok;
        } catch {
          return false;
        }
      })
      .toBeTruthy();
    const post = async (path: string, data: object) => {
      const r = await page.request.post(api + path, { data });
      expect(r.ok()).toBeTruthy();
      return r.json();
    };
    await post('auth/setup', { username: 'viewer-test', password: 'fixture-access-only-886' });
    const host = await post('hosts', {
      name: 'edge-prod',
      hostname: '192.0.2.27',
      port: 22,
      username: 'fixture',
      auth_type: 'password',
      password: 'example',
    });

    expect((await page.request.get(api + 'agent/installations')).ok()).toBeTruthy();
    const hosts = ['edge-prod', 'cache-02', 'db-shanghai'].map((name, i) => ({
      id: i === 0 ? host.id : 'test-' + i,
      name,
      hostname: '192.0.2.' + (27 + i),
      port: 22,
      fingerprint: 'SHA256:test' + i,
      stamp: 'fixture',
      registered: false,
      last_seen: 0,
      live: false,
      status: '',
      job: 0,
      version: '',
    }));
    await page.route('**/api/v1/agent/installations', (r) =>
      r.fulfill({ json: { version: '2.8.1', origin: 'https://ops.example.org', hosts } }),
    );
    let count = 0;
    await page.route('**/api/v1/hosts/*/agent', (r) => {
      const id = new URL(r.request().url()).pathname.split('/').at(-2);
      const h = hosts.find((h) => h.id === id)!;
      expect(r.request().postDataJSON()).toEqual({
        action: 'deploy',
        stamp: 'fixture',
        fingerprint: h.fingerprint,
        confirm: h.name,
        replace: false,
      });
      h.status = 'running';
      h.job = ++count;
      return r.fulfill({ json: { status: h.status, job: h.job } });
    });
    await page.goto(base);
    await page.getByRole('button', { name: '部署 Agent' }).click();
    const modal = page.getByRole('dialog');
    const install = modal.getByRole('button', { name: '一键部署' });
    await expect(install).toBeDisabled();
    await modal.getByText('选择未部署主机').click();
    await expect(modal.getByText('已选 3 台')).toBeVisible();
    await modal.screenshot({ path: info.outputPath('agent-install.png') });
    await install.click();
    await expect(modal.getByText('等待首报')).toHaveCount(3);
    expect(count).toBe(3);
    for (const h of hosts)
      Object.assign(h, {
        status: 'success',
        registered: true,
        live: true,
        last_seen: 1797762000,
        version: '2.8.1',
      });
    await expect(modal.getByText('上报正常')).toHaveCount(3);
    await expect(modal.getByText('选择未部署主机')).toBeDisabled();
    await modal.screenshot({ path: info.outputPath('agent-live.png') });
    await modal.getByLabel('cache-02').check();
    await expect(modal.getByText('部署并轮换')).toBeVisible();
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await modal.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
    await page.keyboard.press('Escape');
    await expect(modal).toHaveCount(0);
    expect(errors).toEqual([]);
  } finally {
    backend.kill();
    if (backend.exitCode === null && !backend.signalCode) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
