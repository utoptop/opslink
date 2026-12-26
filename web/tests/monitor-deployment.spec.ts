import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });
test('Generate single-use Docker templates in bulk, display first reports and protect replacements', async ({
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
      '\npublic_url="https://ops.example.org"\ndata_dir=' +
      JSON.stringify(dir) +
      '\n[monitor]\nbackground_secs=300\n',
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], { cwd: dir });
  const base = 'http://' + bind;
  const api = base + '/api/v1/';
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

    const inventory = await (await page.request.get(api + 'agent/installations')).json();
    const registrationPath = 'hosts/' + host.id + '/agent';
    const plan = await post(registrationPath, {
      action: 'deploy', docker: false, stamp: inventory.hosts[0].stamp, confirm: host.name, replace: false,
    });
    expect(plan.run.includes('docker run') && plan.compose.includes('utoptop/opslink-agent:')).toBe(true);
    expect(plan.run.includes('docker.sock') || plan.compose.includes('docker.sock') || !!plan.token).toBe(false);
    const code = plan.run.match(/OPSLINK_REGISTRATION=([A-Z2-7]{52})/)?.[1];
    expect(Boolean(code && plan.compose.includes(code))).toBeTruthy();
    await post('auth/lock', {});
    const metrics = { rss_bytes: 2097152, cpu_percent: 0.25, uptime_secs: 120 };
    const push = (enroll: boolean) => page.request.post(api + 'agent/push', {
      headers: { authorization: 'Bearer ' + 'A'.repeat(52), ...(enroll ? { 'X-OpsLink-Enrollment': code } : {}) },
      data: {
        runtime: 'rust-docker-v1', version: inventory.version,
        sample: '===AEGIS_OS===\nLinux\n===AEGIS_MEM===\nMemTotal: 1234 kB\nMemAvailable: 234 kB\n===AEGIS_AGENT===\n' + JSON.stringify(metrics),
      },
    });
    expect((await push(false)).status()).toBe(401);
    expect((await push(true)).status()).toBe(204);
    await post('auth/login', { username: 'viewer-test', password: 'fixture-access-only-886' });
    const status = await (await page.request.get(api + 'ops/status')).json();
    expect(status.hosts[0].agent_metrics).toEqual(metrics);
    const replay = await page.request.get(api + 'ops/replay/' + host.id);
    expect((await replay.json()).samples.length).toBeGreaterThan(0);
    await post(registrationPath, { action: 'revoke' });
    expect((await push(true)).status()).toBe(401);
    const hosts = ['edge-prod', 'cache-02', 'db-shanghai'].map((name, i) => ({
      id: i === 0 ? host.id : 'test-' + i,
      name,
      hostname: '192.0.2.' + (27 + i),
      port: 22,
      stamp: 'fixture',
      registered: false,
      last_seen: 0,
      live: false,
      status: '',
      job: 0,
      version: '',
    }));
    await page.route('**/api/v1/agent/installations', (r) =>
      r.fulfill({ json: { version: '3.0.2', origin: 'https://ops.example.org', hosts } }),
    );
    let count = 0;
    await page.route('**/api/v1/hosts/*/agent', (r) => {
      const id = new URL(r.request().url()).pathname.split('/').at(-2);
      const h = hosts.find((h) => h.id === id)!;
      expect(r.request().postDataJSON()).toEqual({
        action: 'deploy',
        stamp: 'fixture',
        docker: h.registered,
        confirm: h.name,
        replace: h.registered,
      });
      h.status = 'running';
      h.job = ++count;
      return r.fulfill({ json: {
        status: h.status, job: h.job, expires: Math.floor(Date.now() / 1000) + 900,
        run: 'docker run fixture-' + h.name, compose: 'services:\n  agent:\n    image: fixture-' + h.name,
      } });
    });
    await page.addInitScript(() => {
      let value = '';
      Object.defineProperty(navigator, 'clipboard', {
        value: { writeText: async (s: string) => { value = s; }, readText: async () => value },
      });
    });
    await page.goto(base);
    const open = page.getByRole('button', { name: '添加 Agent' });
    await open.click();
    const modal = page.getByRole('dialog');
    const install = modal.getByRole('button', { name: '生成部署配置' });
    const docker = modal.getByLabel(/采集容器指标/);
    await expect(docker).not.toBeChecked();
    await expect(install).toBeDisabled();
    await modal.getByText('选择未部署主机').click();
    await expect(modal.getByText('已选 3 台')).toBeVisible();
    await modal.screenshot({ path: info.outputPath('agent-install.png') });
    await install.click();
    await expect(modal.getByText('等待首报')).toHaveCount(3);
    expect(count).toBe(3);
    const plans = modal.getByLabel('选择部署配置');
    await expect(plans.locator('option')).toHaveCount(3);
    await plans.selectOption('test-1');
    await expect(modal.locator('textarea')).toHaveValue('docker run fixture-cache-02');
    await modal.getByRole('button', { name: 'Docker Compose' }).click();
    await modal.getByRole('button', { name: '复制', exact: true }).click();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('services:\n  agent:\n    image: fixture-cache-02');
    await expect(modal).not.toContainText('OPSLINK_DOCKER_GID');
    for (const h of hosts)
      Object.assign(h, {
        status: 'success',
        registered: true,
        live: true,
        last_seen: 1797762000,
        version: '3.0.2',
      });
    await expect(modal.getByText('上报正常')).toHaveCount(3);
    await expect(plans).toHaveCount(0);
    await expect(modal.getByText('选择未部署主机')).toBeDisabled();
    await modal.screenshot({ path: info.outputPath('agent-live.png') });
    await modal.getByLabel('cache-02').check();
    await docker.check();
    await modal.getByRole('button', { name: '生成替换配置' }).click();
    await page.getByRole('button', { name: '确认生成替换配置', exact: true }).click();
    await modal.getByRole('button', { name: 'Docker Compose' }).click();
    await expect(modal).toContainText('OPSLINK_DOCKER_GID');
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await modal.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
    await page.keyboard.press('Escape');
    await expect(modal).toHaveCount(0);
    await open.click();
    await expect(modal.getByText('等待首报')).toHaveCount(1);
    await expect(modal.locator('textarea')).toHaveCount(0);
    await expect(docker).not.toBeChecked();
    expect(await page.evaluate(() => [localStorage, sessionStorage].some(s => JSON.stringify(s).includes('fixture-cache-02')))).toBe(false);
    expect(errors).toEqual([]);
  } finally {
    backend.kill();
    if (backend.exitCode === null && !backend.signalCode) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
