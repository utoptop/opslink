import { expect, test, type Page } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', trace: 'off', video: 'off', screenshot: 'off' });

async function shot(page: Page, name: string) {
  await page.evaluate(() => document.fonts.ready);
  expect(await page.locator('.ws-sheet,input[type=password]').count()).toBe(0);
  for (const part of ['.ws-top, .ws-embedded-bar', '.ws', '.ws main', '.ws-wrap']) {
    const overflow = await page.locator(part).evaluate((el) => el.scrollWidth - el.clientWidth);
    expect(overflow, name + ' ' + part).toBeLessThanOrEqual(1);
  }
  await page.screenshot({ path: test.info().outputPath(name + '.png'), animations: 'disabled' });
}
test('3.0 · workspace-only login never requests legacy inventory, clears previous space and revoked rights', async ({
  page,
}) => {
  const origin = 'http://127.0.0.1:48594';
  const requests: string[] = [];
  const crashes: string[] = [];
  page.on('pageerror', (e) => crashes.push(e.message));
  const username = 'reviewer';
  const permissions = [
    'inventory.read',
    'monitor.read',
    'events.read',
    'cloud.read',
    'plan.read',
    'plan.approve',
  ];
  const teams = ['Northwind', 'Orchard'].map((name, i) => ({
    id: 'space-' + i,
    name,
    organization: 'Acme',
    kind: 'team',
    role: 'operator',
    permissions,
  }));
  const groups = [
    { id: 'edge', name: 'Edge', environment: 'production', project: 'Gateway' },
    { id: 'core', name: 'Core', environment: 'test', project: 'Apps' },
  ];
  let revoked = false;
  await page.route('**/*', async (route) => {
    const u = new URL(route.request().url());
    if (u.origin !== origin) return route.abort();
    const path = u.pathname;
    if (!path.startsWith('/api/')) {
      if (path === '/' || /^\/(assets\/)?[\w.-]+$/.test(path))
        return route
          .fulfill({ path: resolve('dist', path === '/' ? 'index.html' : path.slice(1)) })
          .catch(() => route.abort());
      return route.abort();
    }
    const key = path.replace('/api/v1/', '');
    requests.push(key);
    function send(json: unknown) {
      return route.fulfill({ json });
    }
    if (key === 'auth/status')
      return send({
        initialized: true,
        authenticated: true,
        managed: true,
        username,
        role: 'viewer',
        vault_unlocked: true,
        workspace_only: true,
      });
    if (key === 'workspaces') return send({ username, workspace_only: true, spaces: revoked ? [] : teams });
    const [, id, subpath] = key.split('/');
    const team = teams.find((x) => x.id === id);
    if (!team || revoked) return route.fulfill({ status: 403, json: {} });
    if (!subpath)
      return send({
        ...team,
        groups,
        members: [],
        roles: [],
        keys: [],
        services: [],
        policy: { approvals: 1, production_approvals: 2, max_batch: 5, window_start: 0, window_end: 24 },
      });
    if (subpath === 'monitor') {
      const hosts = ['edge-gateway', 'api-primary', 'worker-arm64', 'staging-db'].map((name, i) => ({
        host_id: name,
        name,
        group_id: i < 2 ? 'edge' : 'core',
        sampled_at: '2026-12-20T10:26:10Z',
        age_secs: i === 3 ? 690 : 14,
        freshness: i === 3 ? 'stale' : 'fresh',
        collection_status: i === 3 ? 'offline' : 'online',
        cpu_percent: [18.2, 62.5, 31.9, 12.1][i],
        mem_used_percent: [64.4, 78.1, 89.2, 54.6][i],
        disk_max_percent: [62.1, 45, 58.8, 30.2][i],
      }));
      return send({ hosts: team.name === 'Northwind' ? hosts : [] });
    }
    if (subpath === 'resources') {
      const items = ['Gateway', 'API', 'PostgreSQL', 'Object storage'].map((name, i) => ({
        id: String(i),
        name,
        kind: ['proxy', 'service', 'database', 'storage'][i],
        group_id: i < 2 ? 'edge' : 'core',
        external_id: 'ext' + i,
        labels: ['linux', 'west'],
        version: 1,
        updated: 1797772000,
        state: 'online',
      }));
      const edges = [
        ['0', '1', 'routes_to'],
        ['1', '2', 'depends_on'],
        ['1', '3', 'uses'],
      ].map(([source, target, relation], i) => ({ source, target, relation, confirmed: i !== 2 }));
      return send({ items, edges, shared: [], cursor: 4, more: false });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.setViewportSize({ width: 1366, height: 820 });
  await page.goto(origin);
  const nav = page.locator('.ws nav'),
    main = page.locator('.ws main');
  await expect(main).toContainText('edge-gateway');
  await expect(main).toContainText('数据过期');
  await expect(main).not.toContainText('Invalid Date');
  await expect(page.getByText('返回控制台')).toHaveCount(0);
  await expect(nav).not.toContainText('成员与角色');
  await shot(page, 'overview-fixture');
  await page.setViewportSize({ width: 375, height: 812 });
  await shot(page, 'monitor-mobile-fixture');
  await nav.getByText('依赖拓扑').click();
  await expect(main).toContainText('PostgreSQL');
  await shot(page, 'topology-mobile-fixture');
  await page.setViewportSize({ width: 1366, height: 820 });
  await shot(page, 'topology-fixture');
  await page.getByLabel('切换工作空间').selectOption('space-1');
  await expect(main).toContainText('Orchard');
  await expect(main).not.toContainText('PostgreSQL');
  await expect(main).not.toContainText('edge-gateway');
  revoked = true;
  await main.getByRole('button', { name: '刷新', exact: true }).click();
  // The index may finish before the per-space 403 or vice versa. Both paths
  // must drop prior data immediately and remain empty on the next refresh.
  await expect(main).toContainText(/授权状态已变化|还没有可访问的空间/);
  await expect(main).not.toContainText('Orchard');
  await main.getByRole('button', { name: '刷新', exact: true }).click();
  await expect(main).toContainText('还没有可访问的空间');
  await expect(main).not.toContainText('Orchard');
  expect(requests.filter((x) => !x.startsWith('workspaces') && x !== 'auth/status')).toEqual([]);
  expect(crashes).toEqual([]);
});

async function withServer(fn: (base: string) => Promise<void>) {
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  socket.close();
  const base = 'http://' + bind;
  const dir = mkdtempSync(join(tmpdir(), 'opslink-web30-'));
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
  const server = spawn(
    resolve(process.env.OPSLINK_TEST_BIN || '../target/debug/aegis-ssh'),
    ['--config', config],
    { cwd: dir },
  );
  server.stdout.resume();
  server.stderr.resume();
  try {
    await expect
      .poll(() =>
        fetch(base + '/api/v1/health')
          .then((r) => r.ok)
          .catch(() => false),
      )
      .toBeTruthy();
    await fn(base);
  } finally {
    if (server.exitCode === null) {
      server.kill('SIGTERM');
      await once(server, 'exit');
    }
    rmSync(dir, { recursive: true, force: true });
  }
}

test('3.0 · isolated server membership, cloud intake, asset links, review, key lifecycle and removal', async ({
  page,
  browser,
}) => {
  test.setTimeout(100000);
  page.setDefaultTimeout(7000);
  await withServer(async (base) => {
    const api = base + '/api/v1';
    const password = randomBytes(24).toString('hex');
    const teamPassword = randomBytes(24).toString('hex');
    const errors: string[] = [];
    page.on('pageerror', (e) => errors.push(e.message));
    expect(
      (await page.request.post(api + '/auth/setup', { data: { username: 'admin30', password } })).ok(),
    ).toBeTruthy();
    await page.setViewportSize({ width: 1366, height: 860 });
    await page.goto(base);
    await page.locator('.rail nav').getByText('账号与安全').click();
    await page.locator('.identity-nav').getByText('团队成员').click();
    const user = page.locator('form.ops-panel').filter({ hasText: '新增账号' });
    await user.getByLabel('用户名').fill('review30');
    await expect(user.getByLabel('角色')).toHaveValue('workspace');
    await user.getByLabel('独立登录密码').fill(teamPassword);
    await user.getByRole('button', { name: '创建账号' }).click();
    await expect(page.locator('.user-row').filter({ hasText: 'review30' })).toBeVisible();
    await page.locator('.rail nav').getByRole('button', { name: '工作空间', exact: true }).click();
    const nav = page.locator('.ws-embedded-nav'),
      main = page.locator('.ws main'),
      dialog = page.getByRole('dialog');
    async function submit(expectToken = false) {
      const request = page.waitForResponse(
        (r) => r.url().includes('/workspaces') && r.request().method() === 'POST',
      );
      await dialog.locator('button[type=submit]').click();
      const r = await request;
      expect(r.ok(), new URL(r.url()).pathname + ' HTTP ' + r.status()).toBeTruthy();
      if (!expectToken) await expect(dialog).toBeHidden();
    }
    await page.getByRole('button', { name: '新建团队' }).click();
    await dialog.getByLabel('组织').fill('星云科技');
    await dialog.getByLabel('团队名称').fill('应用运行组');
    await submit();
    await expect(main).toContainText('应用运行组');
    const space = await page.getByLabel('切换工作空间').inputValue();
    expect(space).not.toEqual('personal');
    const path = api + '/workspaces/' + space;
    await nav.getByText('资源清单').click();
    await main.getByText('新建资源组').click();
    await dialog.getByLabel('资源组名称').fill('API 测试组');
    await dialog.getByLabel('项目').fill('Relay');
    await dialog.getByLabel('环境').selectOption('test');
    await submit();
    await expect(main).toContainText('API 测试组');
    for (const [kind, name, id] of [
      ['service', 'Relay API', 'relay-api'],
      ['database', '数据库', 'database-main'],
    ]) {
      await main.getByText('登记资源').click();
      await dialog.locator('[name=group_id]').selectOption({ index: 1 });
      await dialog.getByLabel('资源类型').selectOption(kind);
      await dialog.getByLabel('外部 ID').fill(id);
      await dialog.getByLabel('名称').fill(name);
      await submit();
      await expect(main).toContainText(name);
    }
    await expect(main).toContainText('实时订阅中');
    const group_id = (await (await page.request.get(path)).json()).groups[0].id;
    const update = await page.request.post(path + '/resources', {
      data: { name: 'SSE resource', kind: 'storage', group_id, external_id: 'delta-only' },
    });
    expect(update.ok()).toBeTruthy();
    await expect(main).toContainText('SSE resource', { timeout: 8000 });
    await nav.getByText('依赖拓扑').click();
    await main.getByText('添加依赖').click();
    await dialog.getByLabel('已人工核实').check();
    await submit();
    await expect(main).toContainText('已确认');
    await nav.getByText('云账户').click();
    await expect(main).toContainText('Cloudflare');
    await main.locator('section').getByRole('button', { name: '添加云账户' }).click();
    await expect(dialog).toContainText('新增 DNS 记录');
    await expect(dialog).toContainText('实际操作还需工作空间授权和云账号权限');
    await dialog.getByLabel('账户名称').fill('DNS inventory');
    await dialog.locator('[name=group_id]').selectOption({ index: 1 });
    const credential = randomBytes(24).toString('hex');
    await dialog.locator('[name=token]').fill(credential);
    await submit();
    await expect(main).toContainText('DNS inventory');
    expect((await page.content()).includes(credential)).toBeFalsy();
    expect((await (await page.request.get(path + '/cloud')).text()).includes(credential)).toBeFalsy();
    await shot(page, 'cloud-local');
    await page.setViewportSize({ width: 360, height: 800 });
    await expect(nav.locator('[aria-current="page"]')).toBeInViewport({ ratio: 0.95 });
    await shot(page, 'cloud-mobile-local');
    await page.setViewportSize({ width: 1366, height: 860 });
    // Legacy ows_ issuance remains available through the workspace API.
    // Lifecycle controls moved to Access Center, scoped to this workspace.
    const scope = { group_ids: [group_id], permissions: ['monitor.read'] };
    const service = await page.request.post(path + '/services', { data: { name: 'fleet-reader', ...scope } });
    expect(service.ok()).toBeTruthy();
    const created = await page.request.post(path + '/keys', {
      data: { name: 'local-client', service_id: (await service.json()).id, ...scope },
    });
    expect(created.ok()).toBeTruthy();
    const token = (await created.json()).token;
    expect(token.startsWith('ows_')).toBeTruthy();
    await nav.getByText('客户端密钥').click();
    await main.getByRole('button', { name: /前往授权中心（按此空间筛选）/ }).click();
    const center = page.locator('.ac-shell');
    await expect(center.getByLabel('按工作空间筛选')).toHaveValue(space);
    const key = center.locator('.ac-key-row', { hasText: 'local-client' });
    await key.click();
    const keyEditor = center.locator('.ac-col--editor');
    await expect(keyEditor.getByRole('tab', { name: '基本设置' })).toHaveAttribute('aria-selected', 'true');
    const machine = (value: string) =>
      fetch(path + '/monitor', { headers: { Authorization: 'Bearer ' + value } });
    expect((await machine(token)).ok).toBeTruthy();
    expect((await page.content()).includes(token)).toBeFalsy();
    expect(
      await page.evaluate(
        (value) => [localStorage, sessionStorage].some((s) => JSON.stringify(s).includes(value)),
        token,
      ),
    ).toBeFalsy();
    await keyEditor.getByRole('button', { name: '无感轮换' }).click();
    await dialog.locator('select').selectOption('300');
    await dialog.getByRole('button', { name: '确认签发新令牌' }).click();
    const replacement = await center.locator('.ac-issued-token span').innerText();
    expect(replacement.startsWith('ows_') && replacement !== token).toBeTruthy();
    await keyEditor.getByRole('button', { name: '隐藏', exact: true }).click();
    expect((await machine(token)).ok).toBeTruthy();
    expect((await machine(replacement)).ok).toBeTruthy();
    await keyEditor.getByRole('button', { name: '撤销', exact: true }).click();
    await dialog.getByRole('button', { name: '确认撤销' }).click();
    await expect(key).toContainText('已撤销');
    expect((await machine(token)).status).toBe(401);
    expect((await machine(replacement)).status).toBe(401);
    await keyEditor.getByRole('button', { name: '删除', exact: true }).click();
    await expect(dialog).toContainText('历史审计与调用日志将保留');
    await dialog.getByRole('button', { name: '确认删除' }).click();
    await expect(key).toHaveCount(0);
    await page.locator('.rail nav').getByRole('button', { name: '工作空间', exact: true }).click();
    await page.getByLabel('切换工作空间').selectOption(space);
    await nav.getByText('成员与角色').click();
    await main.getByText('添加成员').click();
    await dialog.locator('[name=username]').fill('review30');
    await dialog.locator('[name=role]').selectOption('admin');
    await submit(true);
    const invitation = await dialog.getByLabel('一次性显示').inputValue();
    await dialog.getByText('已保存并关闭').click();
    const reviewer = await browser.newPage({ viewport: { width: 390, height: 844 } });
    try {
      reviewer.on('pageerror', (e) => errors.push(e.message));
      const login = await reviewer.request.post(api + '/auth/login', {
        data: { username: 'review30', password: teamPassword },
      });
      expect(login.ok()).toBeTruthy();
      const requests: string[] = [];
      reviewer.on('request', (r) => {
        if (r.url().startsWith(api)) requests.push(r.url().slice(api.length));
      });
      await reviewer.goto(base);
      await reviewer.getByText('接受邀请', { exact: true }).click();
      const join = reviewer.getByRole('dialog');
      await join.getByLabel('邀请码').fill(invitation);
      await join.locator('button[type=submit]').click();
      await expect(reviewer.locator('.ws main')).toContainText('应用运行组');
      expect((await reviewer.request.get(api + '/hosts')).ok()).toBeFalsy();
      await nav.getByText('变更与审批').click();
      const workflowResponse = page.waitForResponse(
        (r) => r.url().endsWith('/workflows') && r.request().method() === 'GET',
      );
      await main.getByText('诊断工作流').click();
      await main.getByText('新建诊断工作流').click();
      await expect(dialog.getByText('触发条件', { exact: false })).toBeVisible();
      expect((await workflowResponse).ok()).toBeTruthy();
      await dialog.getByRole('button', { name: '取消' }).click();
      await main.getByText('诊断工作流', { exact: true }).click();
      await main.getByText('新建计划').click();
      await dialog.getByLabel('Relay API').check();
      await dialog.getByLabel('副本数').fill('3');
      await submit();
      await expect(main).toContainText('待审批');
      await expect(main.getByText('审核计划')).toHaveCount(0);
      await reviewer.locator('.ws nav').getByText('变更与审批').click();
      await reviewer.getByText('审核计划').click();
      const review = reviewer.getByRole('dialog');
      await review.getByRole('checkbox').check();
      await review.locator('button[type=submit]').click();
      await expect(review).toBeHidden();
      await expect
        .poll(async () => (await (await page.request.get(path + '/plans')).json()).items[0].status, {
          timeout: 12000,
        })
        .toEqual('success');
      await page.locator('.ws-embedded-bar').getByRole('button', { name: '刷新', exact: true }).click();
      await expect(main).toContainText('成功');
      await main.locator('article summary').first().click();
      await expect(main.locator('.ws-diff')).toContainText('Relay API');
      await expect(main.locator('.ws-delta')).toContainText('3');
      await shot(page, 'approval-local');
      await nav.getByText('审计记录').click();
      await expect(main).toContainText('resource.add');
      // Give the same account independent access to another team. Removing it
      // from the selected team must end its stream, but leave this access intact.
      const second = await page.request.post(api + '/workspaces', {
        data: { organization: '星云科技', name: '独立观察组' },
      });
      expect(second.ok()).toBeTruthy();
      const other = (await second.json()).id;
      const enroll = await page.request.post(api + '/workspaces/' + other + '/members', {
        data: { action: 'add', username: 'review30', role: 'viewer', group_ids: [] },
      });
      expect(enroll.ok()).toBeTruthy();
      await reviewer.locator('.ws nav').getByText('资源清单').click();
      await expect(reviewer.locator('.ws main')).toContainText('实时订阅中');
      await expect(reviewer.locator('.ws main')).toContainText('Relay API');
      await nav.getByText('成员与角色').click();
      await main.getByText('移除', { exact: true }).click();
      await submit();
      await expect(reviewer.locator('main')).not.toContainText('Relay API', { timeout: 10000 });
      expect((await reviewer.request.get(path + '/resources')).status()).toBe(403);
      const index = await reviewer.request.get(api + '/workspaces');
      expect(index.ok()).toBeTruthy();
      expect((await index.json()).spaces.map((x: { id: string }) => x.id)).toEqual([other]);
      await reviewer.locator('main').getByRole('button', { name: '刷新', exact: true }).click();
      await reviewer.getByLabel('切换工作空间').selectOption(other);
      await expect(reviewer.locator('main')).toContainText('独立观察组');
      await reviewer.locator('.ws nav').getByText('资源清单').click();
      await expect(reviewer.locator('main')).toContainText('没有匹配资源');
      await expect(reviewer.locator('main')).not.toContainText('Relay API');
      await expect(reviewer.locator('.ws nav')).not.toContainText('成员与角色');
      expect(requests.filter((x) => !x.startsWith('/workspaces') && x !== '/auth/status')).toEqual([]);
      expect(errors).toEqual([]);
    } finally {
      await reviewer.close();
    }
  });
});

test('3.0 · personal credentials allow dynamic monitoring, in-place changes, overlap and emergency disable', async ({
  page,
}) => {
  test.setTimeout(70000);
  await withServer(async (base) => {
    const api = base + '/api/v1';
    const password = randomBytes(24).toString('hex');
    expect(
      (await page.request.post(api + '/auth/setup', { data: { username: 'owner30', password } })).ok(),
    ).toBeTruthy();
    // The v1 API supports a stricter one-tool policy than the tag preset in
    // the editor. Opening and rotating it must preserve that exact policy.
    const response = await page.request.post(api + '/clients', {
      data: {
        name: 'edge-reader', host_tags: ['edge', 'gateway'], tools: ['fleet_status'],
        days: 1, password, scopes: ['monitor'],
      },
    });
    expect(response.ok()).toBeTruthy();
    const { id, token } = await response.json();
    const who = (value: string) =>
      fetch(api + '/client/whoami', { headers: { Authorization: 'Bearer ' + value } });
    const previous = await (await who(token)).json();
    expect(previous.host_tags).toEqual(['edge', 'gateway']);
    const patch = { priority: 2, version: previous.policy_version, password };
    expect((await page.request.patch(api + '/clients/' + id, { data: patch })).ok()).toBeTruthy();
    expect((await page.request.patch(api + '/clients/' + id, { data: patch })).ok()).toBeFalsy();
    const expected = { priority: 2, tools: ['fleet_status'], host_tags: ['edge', 'gateway'] };
    expect(await (await who(token)).json()).toMatchObject(expected);

    await page.goto(base);
    await page.locator('.rail nav').getByRole('button', { name: '授权中心' }).click();
    const area = page.locator('.ac-shell');
    const editor = area.locator('.ac-col--editor');
    const preview = area.locator('.ac-col--preview');
    const key = area.locator('.ac-key-row').filter({ hasText: 'edge-reader' });
    const click = (label: string) => editor.getByRole('button', { name: label, exact: true }).click();
    const confirm = (label: string) => page.getByRole('dialog').getByRole('button', { name: label }).click();
    await key.click();
    await editor.getByRole('tab', { name: '接入配置' }).click();
    await preview.getByLabel('测试密钥').fill(token);
    await preview.getByRole('button', { name: '测试连接' }).click();
    await expect(preview.locator('[data-ok]')).toContainText('已跳过主机查询');
    await editor.getByRole('tab', { name: '基本设置' }).click();
    await click('无感轮换');
    await confirm('确认签发新令牌');
    const next = await area.locator('.ac-issued-token span').innerText();
    expect(next !== token && next.startsWith('olk_')).toBeTruthy();
    await area.locator('.ac-issued-banner').getByRole('button', { name: '隐藏' }).click();
    for (const secret of [token, next]) {
      expect(await (await who(secret)).json()).toMatchObject(expected);
    }
    await click('立即结束并行');
    await expect.poll(async () => (await who(token)).status).toBe(401);
    expect((await who(next)).ok).toBeTruthy();
    await click('停用');
    await confirm('确认停用');
    await expect.poll(async () => (await who(next)).status).toBe(401);
    await expect(editor.getByRole('button', { name: '删除', exact: true })).toHaveCount(0);
    await click('撤销');
    await confirm('确认撤销');
    await expect(key).toContainText('已撤销');
    await click('删除');
    await confirm('确认删除');
    await expect(key).toHaveCount(0);
    expect((await who(next)).status).toBe(401);
  });
});

test('IAM · isolated organization invite, permission ceiling and independent review', async ({
  page,
  browser,
}, info) => {
  test.setTimeout(90000);
  await withServer(async (base) => {
    const api = base + '/api/v1';
    const password = randomBytes(24).toString('hex');
    const other = randomBytes(24).toString('hex');
    const viewerPassword = randomBytes(24).toString('hex');
    const viewerName = 'viewer38';
    const admin = 'owner38';
    const reviewerName = 'review38';
    expect(
      (await page.request.post(api + '/auth/setup', { data: { username: admin, password } })).ok(),
    ).toBeTruthy();
    for (const [username, password] of [[reviewerName, other], [viewerName, viewerPassword]]) {
      const account = await page.request.post(api + '/auth/users', {
        data: { username, password, workspace_only: true, role: 'viewer', action: 'create' },
      });
      expect(account.ok()).toBeTruthy();
    }
    await page.setViewportSize({ width: 1440, height: 960 });
    await page.goto(base);
    await page.locator('.rail nav').getByText('账号与安全').click();
    await page.locator('.identity-nav').getByText('组织与权限').click();
    const dialog = page.getByRole('dialog');
    const button = (name: string) => page.getByRole('button', { name, exact: true });
    const send = async (token = false) => {
      const result = page.waitForResponse(
        (r) => r.request().method() === 'POST' && /\/(iam|workspaces)(\/|$)/.test(new URL(r.url()).pathname),
      );
      await dialog.locator('button[type=submit]').click();
      const response = await result;
      expect(response.ok(), new URL(response.url()).pathname + ' ' + response.status()).toBeTruthy();
      if (!token) await expect(dialog).toBeHidden();
      return response.json();
    };
    await button('新建组织').click();
    await dialog.getByLabel('组织名称').fill('星云科技');
    const org = await send();
    await expect(page.getByLabel('切换组织')).toHaveValue(org.id);
    const tabs = page.locator('.iam-tabs');
    await tabs.getByText('空间绑定').click();
    await button('新建工作空间').click();
    await dialog.getByLabel('名称').fill('应用运行组');
    const space = await send();
    await expect(page.locator('.iam-record')).toContainText('应用运行组');
    await button('查看权限').click();
    await expect(page.locator('.iam-matrix')).toContainText('inventory.read');
    await expect(page.locator('.ui-toast-host > *')).toHaveCount(0);
    await page.screenshot({ path: info.outputPath('iam-permissions-local.png'), animations: 'disabled' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('.iam-matrix').scrollIntoViewIfNeeded();
    await expect
      .poll(() => page.locator('main.iam').evaluate((e) => e.scrollWidth - e.clientWidth))
      .toBeLessThanOrEqual(1);
    await page.screenshot({
      path: info.outputPath('iam-permissions-mobile-local.png'),
      animations: 'disabled',
    });
    await page.setViewportSize({ width: 1440, height: 960 });
    await tabs.getByText('组织成员').click();
    await button('添加组织成员').click();
    await dialog.getByLabel('已有平台账号').fill(viewerName);
    await dialog.getByLabel('组织角色').selectOption('viewer');
    await send();
    await expect(page.locator('.iam-stack')).toContainText(viewerName);
    await button('生成邀请').click();
    await dialog.getByLabel('已有平台账号').fill(reviewerName);
    await dialog.getByLabel('组织角色').selectOption('admin');
    await send(true);
    const invitation = await dialog.getByLabel('一次性显示').inputValue();
    await dialog.getByText('已保存并关闭').click();
    const reviewer = await browser.newPage({ viewport: { width: 390, height: 844 } });
    const viewer = await browser.newPage({ viewport: { width: 390, height: 844 } });
    const scope = api + '/workspaces/' + space.id;
    try {
      const login = await viewer.request.post(api + '/auth/login', {
        data: { username: viewerName, password: viewerPassword },
      });
      expect(login.ok()).toBeTruthy();
      expect((await viewer.request.get(scope)).status()).toBe(403);
      expect(
        (
          await reviewer.request.post(api + '/auth/login', {
            data: { username: reviewerName, password: other },
          })
        ).ok(),
      ).toBeTruthy();
      await reviewer.goto(base);
      await reviewer.getByRole('button', { name: '账号与安全' }).click();
      await reviewer.locator('.identity-nav').getByText('组织与权限').click();
      await reviewer.getByRole('button', { name: '加入组织' }).click();
      const modal = reviewer.getByRole('dialog');
      await modal.getByLabel('组织邀请码').fill(invitation);
      await modal.locator('button[type=submit]').click();
      await expect(modal).toBeHidden();
      await expect(reviewer.getByLabel('切换组织')).toHaveValue(org.id);
      expect(
        (await reviewer.request.post(api + '/iam/join', { data: { token: invitation } })).ok(),
      ).toBeFalsy();
      expect((await reviewer.request.get(api + '/workspaces/' + space.id)).ok()).toBeFalsy();
      await button('刷新组织').click();
      await expect(page.locator('.iam-stack')).toContainText(reviewerName);
      await tabs.getByText('团队', { exact: false }).click();
      await button('创建团队').click();
      await dialog.getByLabel('名称').fill('值班组');
      await dialog.getByLabel(viewerName).check();
      await expect(dialog.getByLabel(reviewerName)).not.toBeChecked();
      await dialog.getByLabel('inventory.read', { exact: true }).check();
      const pending = await send();
      expect(pending.pending).toBeTruthy();
      await tabs.getByText('审批').click();
      await expect(page.locator('.iam-record')).toContainText('等待其他管理员复核');
      await expect(button('批准')).toHaveCount(0);
      await reviewer.getByRole('button', { name: '刷新组织' }).click();
      await reviewer.locator('.iam-tabs').getByText('审批').click();
      await reviewer.getByRole('button', { name: '批准', exact: true }).click();
      await expect(modal).toContainText('值班组');
      await modal.getByRole('checkbox').check();
      await modal.locator('button[type=submit]').click();
      await expect(modal).toBeHidden();
      await reviewer.locator('.iam-tabs').getByText('团队').click();
      await expect(reviewer.locator('.iam-stack')).toContainText('值班组');
      await reviewer.locator('.iam-tabs').getByText('组织审计').click();
      await expect(reviewer.locator('.iam-stack')).toContainText('team.set');
      await button('刷新组织').click();
      await tabs.getByText('团队').click();
      await expect(page.locator('.iam-stack')).toContainText('值班组');
      await tabs.getByText('空间绑定').click();
      await button('绑定团队').click();
      await dialog.getByRole('combobox', { name: '工作空间', exact: true }).selectOption(space.id);
      await dialog.getByRole('combobox', { name: '团队', exact: true }).selectOption({ index: 1 });
      await dialog.getByLabel('工作空间角色').selectOption('viewer');
      await expect(dialog.getByLabel('工作空间角色').locator('option[value=admin]')).toHaveCount(0);
      expect((await send()).pending).toBeTruthy();
      expect((await viewer.request.get(scope)).status()).toBe(403);
      await reviewer.getByRole('button', { name: '刷新组织' }).click();
      await reviewer.locator('.iam-tabs').getByText('审批').click();
      await reviewer.getByRole('button', { name: '批准', exact: true }).click();
      await expect(modal).toContainText('viewer');
      await modal.getByRole('checkbox').check();
      await modal.locator('button[type=submit]').click();
      await expect(modal).toBeHidden();
      expect((await reviewer.request.get(scope)).status()).toBe(403);
      const rights = await viewer.request.get(scope);
      expect(rights.ok()).toBeTruthy();
      const effective = await rights.json();
      expect(effective.permissions).toContain('monitor.read');
      expect(effective.permissions).not.toContain('inventory.read');
      expect((await viewer.request.get(scope + '/monitor')).ok()).toBeTruthy();
      expect((await viewer.request.get(scope + '/resources')).status()).toBe(403);
      await viewer.goto(base);
      await expect(viewer.locator('.ws main')).toContainText('应用运行组');
      await expect(viewer.locator('.ws nav')).not.toContainText('资源清单');
      await expect(viewer.locator('.ws main')).toContainText('monitor.read');
      await button('刷新组织').click();
      await tabs.getByText('权限预览').click();
      await page.getByLabel('预览成员').selectOption(viewerName);
      const row = page.locator('.iam-matrix tr', { hasText: 'inventory.read' });
      await expect(row).toContainText('拒绝');
      await expect(row).toContainText('team/值班组/viewer');
      await expect(page.locator('.ui-toast-host > *')).toHaveCount(0);
      await page.getByLabel('查找权限或来源').fill('值班组');
      await expect(page.locator('.iam-table tbody tr')).toHaveCount(3);
      await page.locator('main.iam').evaluate((el) => (el.scrollTop = 0));
      await page.screenshot({ path: info.outputPath('iam-team-local.png'), animations: 'disabled' });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.locator('.workbar button[title="主题风格"]').click();
      await page.getByRole('button', { name: /晴空浅白/ }).click();
      await page.locator('.iam-stack').evaluate((el) => el.scrollIntoView({block: 'start'}));
      await page.screenshot({ path: info.outputPath('iam-team-mobile-local.png'), animations: 'disabled' });
    } finally {
      await viewer.close();
      await reviewer.close();
    }
  });
});
