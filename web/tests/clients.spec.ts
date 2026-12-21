import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { expect, test } from '@playwright/test';
import { template } from '../src/components/clientTemplates';

test.use({
  channel: process.env.PW_CHANNEL || 'chrome',
  viewport: { width: 1360, height: 880 },
  trace: 'off',
  video: 'off',
  screenshot: 'off',
});

test('Client API · scoped setup, same-origin probes, Turbo, approvals, history, revoke', async ({
  page,
}, info) => {
  test.setTimeout(65000);
  page.setDefaultTimeout(7000);
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  socket.close();
  const base = 'http://' + bind;
  const dir = mkdtempSync(join(tmpdir(), 'opslink-client-ui-'));
  const config = join(dir, 'opslink.toml');
  writeFileSync(
    config,
    '[server]\nbind=' +
      JSON.stringify(bind) +
      '\npublic_url=' +
      JSON.stringify(base) +
      '\ndata_dir=' +
      JSON.stringify(dir) +
      '\n[monitor]\nbackground_secs=300\n',
    { mode: 0o600 },
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], { cwd: dir });
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const api = base + '/api/v1';
  const view = page.locator('section.ca');
  const snapshot = async (name: string) => {
    // Never photograph the one-time secret or the admin password, even in a fixture.
    expect(await view.locator('.ca-issued').count()).toBe(0);
    expect(
      await view
        .locator('input[type=password]')
        .evaluateAll((els) => els.every((el) => !(el as HTMLInputElement).value)),
    ).toBe(true);
    for (const locator of [page.locator('.workbar'), page.locator('.ops-inner'), view]) {
      expect(await locator.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
    }
    await page.screenshot({
      path: info.outputPath(name + '.png'),
      animations: 'disabled',
      mask: [view.locator('.ca-key header code')],
      maskColor: '#56647d',
    });
  };
  // A loopback peer that rejects the SSH handshake guarantees no remote command can run.
  const peer = createServer();
  peer.on('connection', (s) => s.destroy());
  peer.listen(0, '127.0.0.1');
  await once(peer, 'listening');
  try {
    await expect
      .poll(async () =>
        fetch(api + '/health')
          .then((r) => r.ok)
          .catch(() => false),
      )
      .toBeTruthy();
    const create = async (path: string, data: unknown) => {
      const response = await page.request.post(api + path, { data });
      expect(response.ok()).toBeTruthy();
      return response.json();
    };
    const password = randomBytes(20).toString('hex');
    await create('/auth/setup', { username: 'owner7', password });
    const hosts = [];
    for (const [i, name] of ['reports-staging', 'billing-production'].entries()) {
      hosts.push(
        await create('/hosts', {
          name,
          hostname: '192.0.2.' + (20 + i),
          username: 'ops',
          port: 22,
          auth_type: 'password',
          password: 'local example',
          tags: [],
        }),
      );
    }
    const local = await create('/hosts', {
      name: 'local-fixture',
      hostname: '127.0.0.1',
      port: (peer.address() as { port: number }).port,
      username: 'fixture',
      auth_type: 'password',
      password: 'fixture',
    });
    await create('/hosts/' + local.id + '/trust-key', {
      algorithm: 'ssh-ed25519',
      fingerprint: 'SHA256:fixtureexampleonly',
    });

    // Test only the clipboard payload, never write a generated secret to the OS clipboard.
    await page.addInitScript(() => {
      let contents = '';
      Object.defineProperty(navigator, 'clipboard', {
        value: {
          writeText: async (text: string) => {
            contents = text;
          },
          readText: async () => contents,
        },
      });
    });
    await page.goto(base);
    const copied = () => page.evaluate(() => navigator.clipboard.readText());
    const tab = (label: string) => view.locator('nav').getByText(label).click();
    await page.locator('.rail nav').getByRole('button', { name: '账号与安全' }).click();
    await page.locator('.identity-nav').getByText('API 与客户端').click();
    await expect(view).toContainText('还没有客户端密钥');
    await view.getByRole('button', { name: '创建密钥' }).click();
    const form = view.locator('form');
    const issue = form.getByRole('button', { name: '签发密钥' });
    await expect(issue).toBeDisabled();
    await form.locator('[name=name]').fill('Gemini CLI · Staging');
    await form.locator('[name=days]').selectOption('7');
    await form.getByLabel(/reports-staging/).check();
    await expect(form.getByLabel('监控与告警')).toBeChecked();
    const operate = form.getByLabel('Shell 命令执行');
    await operate.check();
    const direct = form.getByLabel(/允许直控/);
    await expect(direct).not.toBeChecked();
    await snapshot('client-scopes');
    await operate.uncheck();
    await expect(direct).toHaveCount(0);
    await form.locator('[name=pw]').fill(password);
    await issue.click();
    const token = await view.locator('.ca-issued code').innerText();
    const valid = /^olk_[\w-]{43}$/.test(token);
    const selector = view.getByLabel('接入方式');
    const connect = view.getByRole('button', { name: '测试连接' });
    const copy = view.getByRole('button', { name: '复制配置', exact: true });
    await expect(selector).toHaveValue('Gemini CLI');
    await copy.click();
    const geminiConfig = JSON.parse(await copied()).mcpServers.opslink;
    expect(geminiConfig.httpUrl).toBe(api + '/client/mcp');
    expect(geminiConfig.trust).toBe(false);
    expect(geminiConfig.headers.Authorization === 'Bearer YOUR_OPSLINK_KEY').toBeTruthy();
    await selector.selectOption('Antigravity');
    await view.getByLabel('本次复制包含密钥').check();
    await view.getByRole('button', { name: '复制含密钥配置' }).click();
    const embedded = JSON.parse(await copied()).mcpServers.opslink;
    expect(embedded.serverUrl).toBe(api + '/client/mcp');
    expect(embedded.headers.Authorization === 'Bearer ' + token).toBeTruthy();
    await expect(view.getByLabel('本次复制包含密钥')).not.toBeChecked();
    expect((await view.locator('.ca-template').innerText()).includes(token)).toBe(false);
    await selector.selectOption('Codex');
    await copy.click();
    expect(await copied()).toContain('bearer_token_env_var = "OPSLINK_API_KEY"');
    await selector.selectOption('GPT Actions');
    await expect(connect).toBeDisabled();
    await expect(view.locator('.ca-format')).toContainText('server.public_url');
    const gpt = template('GPT Actions', 'https://ops.example.org', (zh) => zh);
    expect(gpt.text).toBe('https://ops.example.org/api/v1/client/openapi.json');
    expect(gpt.tip).toContain('Bearer');
    for (const mode of ['Gemini CLI', 'Antigravity', 'Codex', 'OpenAI', 'Gemini', 'REST']) {
      await selector.selectOption(mode);
      const req = page.waitForRequest((req) => req.url().endsWith('/client/whoami'));
      await connect.click();
      const headers = await (await req).allHeaders();
      expect(Boolean(headers.cookie)).toBe(false);
      expect(headers.authorization === 'Bearer ' + token).toBe(true);
      await expect(view.locator('.ca-report')).toContainText('鉴权与调用成功');
      await expect(view.locator('.ca-report')).toHaveAttribute('data-ok', 'true');
    }
    await view.locator('.ca-issued').getByRole('button', { name: '已保存，隐藏' }).click();
    await expect(view.locator('.ca-issued')).toHaveCount(0);
    expect(valid).toBe(true);
    await tab('访问密钥');
    const key = view.locator('article').filter({ hasText: 'Gemini CLI · Staging' });
    await expect(key).toContainText('只读');
    await expect(key).toContainText('reports-staging');
    await expect(key).not.toContainText('billing-production');
    expect((await (await page.request.get(api + '/clients')).text()).includes(token)).toBe(false);
    expect((await view.innerText()).includes(token)).toBe(false);
    // Plain fetch deliberately carries no login cookies.
    const call = (path: string, body?: unknown) =>
      fetch(api + '/client/' + path, {
        method: body ? 'POST' : 'GET',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      });
    const identity = await call('whoami');
    expect(identity.status).toBe(200);
    expect(await identity.json()).toMatchObject({
      host_ids: [hosts[0].id],
      scopes: ['monitor'],
      direct: false,
    });
    expect((await call('tools/host_metrics', { host_id: hosts[1].id })).status).toBe(403);
    const { tools } = await (await call('tools')).json();
    const names = tools.map((t: { name: string }) => t.name);
    expect(names).toContain('host_metrics');
    expect(names).not.toContain('terminal_tail');
    expect(names).toContain('fleet_status');
    await key.getByRole('button', { name: '配置与测试' }).click();
    for (const mode of ['MCP', 'OpenAI', 'Gemini', 'REST']) {
      await selector.selectOption(mode);
      await expect(view.locator('.ca-copy code')).toContainText(
        '/api/v1/client/' + (mode === 'REST' ? 'tools' : mode.toLowerCase()),
      );
    }
    await selector.selectOption('Gemini CLI');
    await connect.click();
    await expect(view.locator('.ca-report')).toContainText('匿名访问已拦截');
    await view.locator('.ca-secret input').fill(token);
    await connect.click();
    await expect(view.locator('.ca-report')).toContainText('鉴权与调用成功');
    await view.getByRole('button', { name: '清除密钥' }).click();
    await expect(view.locator('.ca-report')).toHaveCount(0);
    await snapshot('clients');
    await page.setViewportSize({ width: 390, height: 844 });
    await snapshot('mobile-clients');
    await tab('调用记录');
    const calls = view.locator('.ca-calls');
    for (const x of ['MCP', 'REST', 'OPENAI', 'GEMINI', '无权限']) await expect(calls).toContainText(x);
    await snapshot('mobile-calls');
    await page.setViewportSize({ width: 1360, height: 880 });
    await snapshot('client-calls');
    expect((await calls.innerText()).includes(token)).toBe(false);
    const operator = await create('/clients', {
      name: 'CLI · Approvals',
      password,
      days: 1,
      host_ids: [local.id],
      scopes: ['operate'],
    });
    const submit = async (id: string) => {
      const req = await fetch(api + '/client/tools/server_exec', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + operator.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ host_id: local.id, request_id: id, command: 'printf approval_test' }),
      });
      expect(req.status).toBe(200);
      return req.json();
    };
    expect((await submit('request_one')).status).toBe('pending');
    await tab('访问密钥');
    const other = view.locator('.ca-key').filter({ hasText: 'CLI · Approvals' });
    await other.getByRole('button', { name: 'Turbo', exact: true }).click();
    await expect(other.locator('select')).toHaveValue('5');
    await snapshot('client-turbo');
    await other.locator('[name=pw]').fill(password);
    await other.getByRole('button', { name: '开启 Turbo' }).click();
    await expect(other).toContainText('恢复审批');
    const active = await (await page.request.get(api + '/clients')).json();
    expect(active.keys.find((k: { id: string }) => k.id === operator.id).turbo_until).toBeGreaterThan(
      active.server_time,
    );
    expect(active.requests.find((r: { request_id: string }) => r.request_id === 'request_one').status).toBe(
      'pending',
    );
    await other.getByRole('button', { name: '关闭 Turbo' }).click();
    await expect(other).not.toContainText('恢复审批');
    await tab('审批与执行');
    const one = view.locator('article').filter({ hasText: 'request_one' });
    await expect(one).toContainText('printf approval_test');
    await one.getByRole('button', { name: '拒绝' }).click();
    await expect(one).toContainText('已拒绝');
    expect((await submit('request_two')).status).toBe('pending');
    const two = view.locator('article').filter({ hasText: 'request_two' });
    await expect(two).toContainText('待审批', { timeout: 12500 });
    await snapshot('client-approve');
    page.once('dialog', (d) => d.accept());
    await two.getByRole('button', { name: '批准执行' }).click();
    await expect(two).toContainText('待核实', { timeout: 12500 });
    await two.getByRole('button', { name: '查看结果' }).click();
    await expect(two.locator('pre')).toContainText('Verify manually before retrying');
    await tab('访问密钥');
    await other.getByRole('button', { name: '查看调用' }).click();
    await expect(calls).toContainText('已拒绝');
    await expect(calls).not.toContainText('printf approval_test');
    await expect(calls.locator('.ca-call').filter({ hasText: 'Gemini CLI · Staging' })).toHaveCount(0);

    await page.setViewportSize({ width: 390, height: 844 });
    await tab('访问密钥');
    await expect(view.locator('.ca-issued')).toHaveCount(0);
    page.once('dialog', (d) => d.accept());
    await key.getByRole('button', { name: '撤销' }).click();
    await expect(key).toContainText('已撤销');
    expect((await call('whoami')).status).toBe(401);
    expect(errors).toEqual([]);
  } finally {
    peer.close();
    backend.kill();
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
