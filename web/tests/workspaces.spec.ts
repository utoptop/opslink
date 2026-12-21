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
  for (const part of ['.ws-top', '.ws', '.ws main', '.ws-wrap']) {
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
  await main.getByRole('button', { name: '刷新' }).click();
  // The index may finish before the per-space 403 or vice versa. Both paths
  // must drop prior data immediately and remain empty on the next refresh.
  await expect(main).toContainText(/授权状态已变化|还没有可访问的空间/);
  await expect(main).not.toContainText('Orchard');
  await main.getByRole('button', { name: '刷新' }).click();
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
    await page.locator('.rail nav').getByText('工作空间').click();
    const nav = page.locator('.ws-aside nav'),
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
    await main.getByText('添加云账户').click();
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
    await nav.getByText('服务与密钥').click();
    await main.getByText('新建服务账户').click();
    await dialog.locator('[name=name]').fill('fleet-reader');
    await dialog.getByLabel('API 测试组').check();
    await submit();
    await main.getByText('签发密钥').click();
    await dialog.locator('[name=name]').fill('local-client');
    await submit(true);
    const token = await dialog.getByLabel('一次性显示').inputValue();
    expect(token.startsWith('ows_')).toBeTruthy();
    await dialog.getByText('已保存并关闭').click();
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
    await main.getByText('轮换', { exact: true }).click();
    await dialog.locator('[name=overlap]').selectOption('300');
    await submit(true);
    const replacement = await dialog.getByLabel('一次性显示').inputValue();
    await dialog.getByText('已保存并关闭').click();
    expect((await machine(token)).ok).toBeTruthy();
    expect((await machine(replacement)).ok).toBeTruthy();
    await main.getByText('撤销', { exact: true }).click();
    await submit();
    expect((await machine(token)).status).toBe(401);
    expect((await machine(replacement)).status).toBe(401);
    const retired = main.locator('.ws-line').filter({ hasText: 'local-client' });
    await retired.getByRole('button', { name: '删除' }).click();
    await expect(dialog).toContainText('审计与计划记录会保留');
    await submit();
    await expect(retired).toHaveCount(0);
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
      await main.getByText('刷新').click();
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
      await reviewer.locator('main').getByRole('button', { name: '刷新' }).click();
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
    await page.goto(base);
    await page.locator('.rail nav').getByText('账号与安全').click();
    await page.locator('.identity-nav').getByText('API 与客户端').click();
    const area = page.locator('.ca'),
      form = area.locator('form');
    await area.getByText('创建密钥').click();
    await form.locator('input[name=name]').fill('edge-reader');
    await form.locator('input[name=host_tags]').fill('edge, gateway');
    await form.locator('summary').click();
    await form.getByLabel('仅允许选中的工具').check();
    await form.getByLabel('fleet_status').check();
    await form.locator('input[name=pw]').fill(password);
    await form.getByText('签发密钥').click();
    const token = await area.locator('.ca-issued code').innerText();
    await area.getByRole('button', { name: '测试连接' }).click();
    await expect(area.locator('.ca-report')).toContainText('已跳过主机查询');
    await area.getByText('已保存，隐藏').click();
    await area.locator('nav').getByText('访问密钥').click();
    const key = area.locator('article').filter({ hasText: 'edge-reader' });
    await expect(key).toContainText('#edge');
    await expect(key).toContainText('fleet_status');
    const who = (value: string) =>
      fetch(api + '/client/whoami', { headers: { Authorization: 'Bearer ' + value } });
    for (const [mode, label] of [
      ['policy', '保存权限'],
      ['grace', '平滑轮换'],
    ]) {
      await key.getByText('轮换与权限').click();
      await form.getByLabel('操作方式').selectOption(mode);
      if (mode === 'policy') await form.locator('select[name=priority]').selectOption('2');
      await form.locator('input[name=pw]').fill(password);
      page.once('dialog', (d) => d.accept());
      await form.getByRole('button', { name: label }).click();
      if (mode === 'policy') {
        await expect(form).toHaveCount(0);
        const identity = await (await who(token)).json();
        expect(identity.priority).toEqual(2);
        expect(identity.tools).toEqual(['fleet_status']);
      }
    }
    const next = await area.locator('.ca-issued code').innerText();
    await area.getByText('已保存，隐藏').click();
    await area.locator('nav').getByText('访问密钥').click();
    expect((await who(token)).ok).toBeTruthy();
    expect((await who(next)).ok).toBeTruthy();
    page.once('dialog', (d) => d.accept());
    await key.getByText('结束并行').click();
    await expect.poll(async () => (await who(token)).status).toBe(401);
    expect((await who(next)).ok).toBeTruthy();
    page.once('dialog', (d) => d.accept());
    await key.getByText('停用', { exact: true }).click();
    await expect.poll(async () => (await who(next)).status).toBe(401);
    await expect(key.getByRole('button', { name: '删除' })).toHaveCount(0);
    page.once('dialog', (d) => d.accept());
    await key.getByText('撤销', { exact: true }).click();
    page.once('dialog', (d) => d.accept());
    await key.getByRole('button', { name: '删除' }).click();
    await expect(key).toHaveCount(0);
    expect((await who(next)).status).toBe(401);
  });
});
