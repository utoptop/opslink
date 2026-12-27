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
  test.setTimeout(240000);
  page.setDefaultTimeout(15000);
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
  const view = page.locator('.ac-shell');
  const snapshot = async (name: string) => {
    // Never photograph the one-time secret or the admin password, even in a fixture.
    expect(await view.locator('.ac-issued-banner').count()).toBe(0);
    expect(
      await view
        .locator('input[type=password]')
        .evaluateAll((els) => els.every((el) => !(el as HTMLInputElement).value)),
    ).toBe(true);
    for (const locator of [page.locator('.workbar'), page.locator('html'), view]) {
      expect(await locator.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
    }
    await page.screenshot({
      path: info.outputPath(name + '.png'),
      animations: 'disabled',
      mask: [view.locator('.ac-mono-chip, .ac-activity code')],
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
    const switchTab = async (group: string, name: RegExp) => {
      const target = view.getByRole('tablist', { name: group }).getByRole('tab', { name });
      await target.click();
      await expect(target).toHaveAttribute('aria-selected', 'true');
    };
    const tab = (label: string) => switchTab('授权中心视图', new RegExp(label));
    const pane = (label: string) => switchTab('密钥详情', new RegExp(label));
    const refresh = () => view.getByRole('button', { name: '刷新授权中心' }).click();
    const dialog = page.getByRole('dialog');
    await page.locator('.rail nav').getByRole('button', { name: '授权中心' }).click();
    await expect(view).toContainText('点击上方按钮创建第一把客户端密钥');
    const directory = view.locator('.ac-col--list');
    const form = view.locator('.ac-col--editor');
    await expect(directory).toBeVisible();
    await expect(form).toHaveCount(0);
    await view.getByRole('button', { name: '新建密钥', exact: true }).click();
    await expect(form).toBeVisible();
    await expect(directory).toBeHidden();
    await expect(form.getByRole('tab', { name: '基本设置' })).toHaveAttribute('aria-selected', 'true');
    const preview = view.locator('.ac-col--preview');
    const issue = form.getByRole('button', { name: '创建并签发密钥' });
    await expect(issue).toBeDisabled();
    await form.getByPlaceholder(/Claude 生产巡检/).fill('Gemini CLI · Staging');
    await form.getByPlaceholder('30', { exact: true }).fill('7');
    await form.getByRole('radio', { name: /仅手动解锁时运行/ }).click();
    await pane('资源权限');
    await form.getByLabel(/reports-staging/).check();
    const role = form.getByLabel('主机 reports-staging 角色预设');
    await expect(role).toHaveValue('readonly');
    await role.selectOption('custom');
    const toolsPicker = form.locator('.ac-tool-picker');
    const operate = toolsPicker.getByLabel('server_exec');
    await expect(operate).not.toBeChecked();
    await operate.check();
    await pane('安全策略');
    await expect(form.getByRole('button', { name: '面板审批', exact: true })).toHaveAttribute('data-selected', 'true');
    await pane('预览与模拟');
    const access = preview.locator('.ac-preview-section').first();
    await expect(access).toContainText('server_exec');
    await snapshot('client-scopes');
    await pane('资源权限');
    await operate.uncheck();
    await pane('预览与模拟');
    await expect(access).toBeVisible();
    await expect(access).not.toContainText('server_exec');
    await pane('资源权限');
    // Restrict the profile to exactly the three cached-monitoring tools under test.
    const allowed = ['hosts_list', 'fleet_status', 'host_metrics'];
    for (const label of await toolsPicker.locator('label:has(:checked)').allTextContents()) {
      if (!allowed.includes(label.trim())) await toolsPicker.getByLabel(label.trim(), { exact: true }).uncheck();
    }
    for (const tool of allowed) await expect(toolsPicker.getByLabel(tool)).toBeChecked();
    await issue.click();
    const token = await view.locator('.ac-issued-token span').innerText();
    expect(/^olk_[\w-]{43}$/.test(token)).toBe(true);
    await expect(form.getByRole('button', { name: '保存更改' })).toBeVisible();
    await pane('接入配置');
    const selector = preview.getByLabel('配置格式');
    const connect = preview.getByRole('button', { name: '测试连接' });
    const report = preview.locator('[data-ok]');
    const copy = preview.getByRole('button', { name: /一键复制配置片段|已复制配置/ });
    await selector.selectOption('Gemini CLI');
    await copy.click();
    const geminiConfig = JSON.parse(await copied()).mcpServers.opslink;
    expect(geminiConfig.httpUrl).toBe(base + '/mcp');
    expect(geminiConfig.trust).toBe(false);
    expect(geminiConfig.headers.Authorization === 'Bearer YOUR_OPSLINK_KEY').toBeTruthy();
    const embed = preview.getByLabel('复制时自动嵌入刚签发的明文密钥');
    await embed.check();
    expect((await preview.innerText()).includes(token)).toBe(false);
    await preview.getByRole('button', { name: '复制含密钥配置' }).click();
    const embedded = JSON.parse(await copied()).mcpServers.opslink;
    expect(embedded.headers.Authorization === 'Bearer ' + token).toBeTruthy();
    await expect(embed).not.toBeChecked();
    await selector.selectOption('Antigravity');
    await expect(embed).toHaveCount(0);
    await copy.click();
    const antigravity = JSON.parse(await copied()).mcpServers.opslink;
    expect(antigravity.serverUrl).toBe(base + '/mcp');
    expect(antigravity.headers).toBeUndefined();
    await selector.selectOption('Codex');
    await copy.click();
    expect(await copied()).toContain('bearer_token_env_var = "OPSLINK_API_KEY"');
    const copiedNotice = page.locator('.ui-toast').filter({ hasText: '已复制到剪贴板' });
    await expect(copiedNotice).toHaveCount(1);
    await copiedNotice.getByRole('button', { name: '关闭通知' }).click();
    await expect(copiedNotice).toHaveCount(0);
    await selector.selectOption('GPT Actions');
    await expect(preview.locator('.ac-code-pre')).toHaveText(api + '/client/openapi.json');
    await expect(view).toContainText('HTTPS public_url');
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
      await expect(report).toContainText('鉴权与调用成功');
      await expect(report).toHaveAttribute('data-ok', 'true');
    }
    await view.locator('.ac-issued-banner').getByRole('button', { name: '隐藏' }).click();
    await expect(view.locator('.ac-issued-banner')).toHaveCount(0);
    const key = view.locator('.ac-key-row').filter({ hasText: 'Gemini CLI · Staging' });
    await expect(key).toContainText('1 主机');
    await pane('预览与模拟');
    await expect(access).toContainText('reports-staging');
    await expect(access).not.toContainText('billing-production');
    const issued = (await (await page.request.get(api + '/clients')).json()).keys[0];
    expect(issued.expires - issued.created).toBe(7 * 86400);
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
    expect(names.sort()).toEqual([...allowed].sort());
    await pane('接入配置');
    for (const mode of ['MCP', 'OpenAI', 'Gemini', 'REST']) {
      await selector.selectOption(mode);
      await expect(preview.locator('.ac-code-pre')).toContainText(
        mode === 'MCP' ? base + '/mcp' : '/api/v1/client/' + (mode === 'REST' ? 'tools' : mode.toLowerCase()),
      );
    }
    await selector.selectOption('Gemini CLI');
    await connect.click();
    await expect(report).toContainText('匿名访问已拦截');
    await preview.getByLabel('测试密钥').fill(token);
    await connect.click();
    await expect(report).toContainText('鉴权与调用成功');
    await preview.getByRole('button', { name: '清除密钥' }).click();
    await expect(report).toHaveCount(0);
    await snapshot('clients');
    await page.setViewportSize({ width: 390, height: 844 });
    await snapshot('mobile-clients');
    await form.getByRole('button', { name: '查看此密钥的调用审计' }).click();
    await expect(form).toHaveCount(0);
    await expect(view.getByRole('tab', { name: '调用审计' })).toHaveAttribute('aria-selected', 'true');
    const calls = view.locator('.ac-activity-card');
    await expect(calls.getByLabel('筛选密钥')).toHaveValue(issued.id);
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
    // Short grants remain owner-only REST operations in the unified Access Center.
    const turbo = '/clients/' + operator.id + '/turbo';
    expect((await page.request.post(api + turbo, { data: { minutes: 5 } })).status()).toBe(401);
    await create(turbo, { minutes: 5, password });
    const active = await (await page.request.get(api + '/clients')).json();
    expect(active.keys.find((k: { id: string }) => k.id === operator.id).turbo_until).toBeGreaterThan(
      active.server_time,
    );
    expect(active.requests.find((r: { request_id: string }) => r.request_id === 'request_one').status).toBe(
      'pending',
    );
    expect((await create(turbo, { minutes: 0 })).turbo_until).toBeNull();
    await tab('审批队列');
    await refresh();
    const one = view.locator('article').filter({ hasText: 'request_one' });
    await expect(one).toContainText('printf approval_test');
    await one.getByRole('button', { name: '拒绝' }).click();
    await dialog.getByRole('button', { name: '确认拒绝' }).click();
    await expect(one).toContainText('已拒绝');
    expect((await submit('request_two')).status).toBe('pending');
    await refresh();
    const two = view.locator('article').filter({ hasText: 'request_two' });
    await expect(two).toContainText('待审批');
    await snapshot('client-approve');
    await two.getByRole('button', { name: '批准执行' }).click();
    await dialog.getByRole('button', { name: '批准执行' }).click();
    await expect.poll(async () => {
      const status = await two.innerText();
      if (!status.includes('待核实')) await refresh();
      return status;
    }, { timeout: 20000 }).toContain('待核实');
    await two.getByRole('button', { name: '查看结果' }).click();
    await expect(two.locator('pre').first()).toContainText('Verify manually before retrying');
    await tab('调用审计');
    await calls.getByLabel('筛选密钥').selectOption(operator.id);
    await expect(calls).toContainText('已拒绝');
    await expect(calls).not.toContainText('printf approval_test');
    await expect(calls.locator('.ac-activity-call-row').filter({ hasText: 'Gemini CLI · Staging' })).toHaveCount(0);

    await page.setViewportSize({ width: 390, height: 844 });
    await tab('客户端授权');
    await expect(view.locator('.ac-issued-banner')).toHaveCount(0);
    await key.click();
    await expect(form.getByRole('tab', { name: '基本设置' })).toHaveAttribute('aria-selected', 'true');
    await form.getByRole('button', { name: '撤销', exact: true }).click();
    await dialog.getByRole('button', { name: '确认撤销' }).click();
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
