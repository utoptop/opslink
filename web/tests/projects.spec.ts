import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });

test('Projects · GitHub App separation, environments, encrypted credentials and pinned releases', async ({
  page,
}, info) => {
  test.setTimeout(60000);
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
[github]
client_id = "test-project"
client_secret = "test-application-secret"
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
    expect((await page.request.get(api + '/projects')).status()).toBe(401);
    const connect = () => page.request.post(api + '/projects/github/connect', { data: {} });
    expect((await connect()).status()).toBe(401);
    await post('/auth/setup', { username: 'owner7', password: 'fixture-user-pass-918' });
    const host = await post('/hosts', {
      name: 'staging-01',
      hostname: '192.0.2.20',
      username: 'ops',
      port: 22,
      auth_type: 'password',
      password: 'fixture-only',
      tags: ['staging'],
    });
    const fixture = 'temporary-api-key-123';
    const cloudKey = await page.request.post(api + '/projects/keys', {
      data: { kind: 'cloudflare', label: 'Cloudflare · DNS', token: fixture },
    });
    expect(cloudKey.status()).toBe(400);
    expect((await cloudKey.json()).error).toContain('工作空间 → 云账户');
    await page.goto(base);
    await page.locator('.rail nav').getByRole('button', { name: /^项目/ }).click();
    const view = page.locator('.proj');
    const tab = (name: string) => view.locator('nav').getByRole('button', { name, exact: true });
    await expect(view.getByRole('button', { name: '新建项目' })).toBeVisible();
    await photo('project-home');
    await tab('部署凭据').click();
    const center = page.locator('.gh-shell');
    const projects = page.locator('.rail nav').getByRole('button', { name: /^项目/ });
    await expect(view.locator('input[name=token]')).toHaveCount(0);
    await view.getByRole('button', { name: '管理 GitHub 账号' }).click();
    const source = await (await page.request.get(api + '/projects')).json();
    // The fixture has a sign-in application only. It cannot grant repository access.
    expect(source.github_enabled).toBe(false);
    expect(source.github_app.installations).toEqual([]);
    expect((await connect()).ok()).toBe(false);
    await expect(center.getByText('还没有连接 GitHub 账号')).toBeVisible();
    await expect(view.getByRole('button', { name: '授权并获取安装列表' })).toHaveCount(0);
    await photo('github-connect');
    // No real GitHub navigation or access. Inspect the registration form before submission.
    await page.route('**/api/v1/projects/catalog', async (route) => {
      const res = await route.fetch();
      await route.fulfill({
        json: {
          ...(await res.json()),
          github: { can_create: true, source: 'none', origin: 'https://ops.example.org' },
        },
      });
    });
    const registration = 'https://github.com/organizations/acme/settings/apps/new?state=example';
    await page.route('**/api/v1/projects/github/manifest', async (route) => {
      expect(route.request().postDataJSON()).toEqual({ organization: 'acme' });
      await route.fulfill({ json: { url: registration, manifest: { name: 'ops-test', public: false } } });
    });
    await page.route('https://github.com/**', (route) => route.fulfill({ status: 204 }));
    await center.getByRole('button', { name: '连接账号', exact: true }).click();
    await view.getByRole('button', { name: '组织', exact: true }).click();
    await view.getByLabel('组织名称').fill('acme');
    await photo('github-create');
    const pendingSubmission = page.waitForRequest(registration);
    await view.getByRole('button', { name: '创建 GitHub App' }).click();
    const submission = await pendingSubmission;
    expect(submission.method()).toEqual('POST');
    expect(JSON.parse(new URLSearchParams(submission.postData() || '').get('manifest') || '{}')).toEqual({
      name: 'ops-test',
      public: false,
    });
    await page.unroute('**/api/v1/projects/catalog');
    await page.keyboard.press('Escape');
    await projects.click();
    await tab('项目').click();
    await view.getByRole('button', { name: '新建项目' }).click();
    await view.getByLabel('项目名称').fill('Acme');
    await view.getByLabel('描述').fill('Platform engineering');
    await view.getByRole('button', { name: '创建', exact: true }).click();
    await expect(view.getByLabel('环境', { exact: true })).toContainText('production');
    await view.getByRole('button', { name: '新建环境' }).click();
    await view.getByLabel('环境名称').fill('staging');
    await view.getByRole('button', { name: '创建', exact: true }).click();
    await expect(view.getByLabel('环境', { exact: true })).toContainText('staging');
    await view.getByRole('button', { name: '添加服务' }).click();
    await view.getByLabel('服务名称').fill('gateway');
    await view.getByPlaceholder('owner/repository').fill('https://github.com/acme/platform.git');
    await view.getByRole('button', { name: '保存服务' }).click();
    await expect(view.locator('.proj-tile')).toContainText('acme/platform');
    const inventory = await (await page.request.get(api + '/projects/catalog')).json();
    expect(inventory.services[0].environment_id).toBe(
      inventory.environments.find((e: { name: string }) => e.name === 'staging').id,
    );
    await photo('project-services');
    await view.getByRole('button', { name: '数据库', exact: true }).click();
    await view.getByRole('button', { name: '创建 PostgreSQL' }).click();
    await expect(view.getByRole('button', { name: '确认部署' })).toBeDisabled();
    await photo('project-db');
    await view.getByRole('button', { name: '服务 · 1' }).click();
    await view.getByRole('button', { name: '发布服务' }).click();
    await page.route('**/api/v1/projects/plan', async (route) => {
      expect(route.request().postDataJSON()).toMatchObject({
        service_id: inventory.services[0].id,
        repo: 'acme/platform',
        git_ref: 'main',
        key_id: null,
        host_id: host.id,
      });
      await route.fulfill({
        json: {
          id: 'draft',
          project: 'ol-service',
          fingerprint: 'SHA256:fixture-only',
          revision: 'b'.repeat(40),
        },
      });
    });
    await view.getByRole('button', { name: '预览版本' }).click();
    await expect(view.locator('.proj-plan')).toContainText('ol-service');
    await page.unroute('**/api/v1/projects/plan');
    await view.getByRole('button', { name: 'Acme / staging' }).click();
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await view.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
    await photo('project-services-mobile');
    await page.setViewportSize({ width: 1360, height: 880 });
    await view.getByRole('button', { name: '所有项目' }).click();
    await expect(view.locator('.proj-tile')).toContainText('Acme');
    await photo('project-list');
    const appKey = {
      id: 'app-123',
      kind: 'github',
      label: 'demo',
      version: 1,
      updated: 1,
      verified: 1,
      app: true,
    };
    let linked = false;
    await page.route('**/api/v1/projects', (route) =>
      route.fulfill({
        json: {
          github_enabled: true,
          github_app: {
            enabled: true,
            install_url: 'https://github.com/apps/example/installations/new',
            installations: [{ id: 123, login: 'demo', selection: 'selected' }],
          },
          keys: linked ? [appKey] : [],
          releases: [],
        },
      }),
    );
    await page.route('**/api/v1/github/accounts', (route) =>
      route.fulfill({
        json: {
          github_app: {
            enabled: true,
            install_url: 'https://github.com/apps/example/installations/new',
            installations: [{ id: 123, login: 'demo', selection: 'selected' }],
          },
          accounts: linked ? [{ ...appKey, account_id: appKey.id, auth_kind: 'github_app', status: 'verified' }] : [],
        },
      }),
    );
    await page.route('**/api/v1/projects/github/install', (route) => {
      expect(route.request().postDataJSON()).toEqual({ installation_id: 123 });
      linked = true;
      return route.fulfill({ json: { id: appKey.id } });
    });
    await page.route('**/api/v1/projects/github/branches?*', (route) =>
      route.fulfill({ json: { branches: ['production', 'canary'], more: false } }),
    );
    await page.route('**/api/v1/projects/github/repos?*', (route) => {
      const pageNo = new URL(route.request().url()).searchParams.get('page');
      return route.fulfill({
        json: {
          repos: [
            {
              repo: pageNo === '1' ? 'example/alpha' : 'example/beta',
              git_ref: 'production',
              private: true,
            },
          ],
          more: pageNo === '1',
        },
      });
    });
    await page.goto(base + '/#github=select');
    await page.reload();
    await expect(view.getByRole('link', { name: '安装 GitHub App' })).toHaveAttribute(
      'href',
      'https://github.com/apps/example/installations/new',
    );
    await expect(center.getByText('还没有连接 GitHub 账号')).toBeVisible();
    await photo('github-app-install');
    await view.locator('.proj-install-item').click();
    await expect(center.locator('.gh-account')).toContainText('demo');
    await page.unroute('**/api/v1/github/accounts');
    await projects.click();
    await tab('部署凭据').click();
    await view.locator('.proj-key').getByRole('button', { name: '用于项目' }).click();
    await expect(view.locator('.proj-repos')).toContainText('example/alpha');
    await view.getByRole('button', { name: '加载更多仓库' }).click();
    await view.getByRole('searchbox').fill('beta');
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(view.locator('.proj-repos')).not.toContainText('example/alpha');
    expect(await view.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
    await photo('github-repos-mobile');
    await page.setViewportSize({ width: 1360, height: 880 });
    await photo('github-repos');
    await view.getByRole('button', { name: /example\/beta/ }).click();
    await expect(view.getByLabel('分支、标签或 SHA')).toHaveValue('production');
    await view.getByLabel('分支、标签或 SHA').selectOption('canary');
    await expect(view.getByLabel('分支、标签或 SHA')).toHaveValue('canary');
    await expect(view.locator('input[name=token]')).toHaveCount(0);
    await view.getByLabel('关联环境').selectOption(inventory.environments[0].id);
    await expect(view.getByRole('button', { name: '保存服务' })).toBeVisible();
    await expect(view.getByLabel('分支、标签或 SHA')).toHaveValue('canary');
    await page.unroute('**/api/v1/projects');

    // Legacy creation remains available for offline deployments. The new UI
    // verifies credentials before saving; its provider traffic is mocked separately.
    await post('/projects/keys', {kind:'github',label:'GitHub · Staging',token:fixture});
    await page.reload();
    await tab('部署凭据').click();
    await expect(view.locator('.proj-key')).toHaveCount(1);
    await expect(view.locator('.proj-key')).not.toContainText('Cloudflare · DNS');
    await photo('project-keys');
    const key = view.locator('.proj-key').filter({ hasText: 'GitHub · Staging' });
    await expect(key).toContainText('v1');
    await expect(key.getByRole('button', { name: '轮换' })).toHaveCount(0);
    const result = await (await page.request.get(api + '/projects')).json();
    expect(JSON.stringify(result)).not.toContain(fixture);
    expect(JSON.stringify(result)).not.toContain('ciphertext');
    await key.getByRole('button', { name: '用于项目' }).click();
    await view.getByRole('button', { name: '仓库链接' }).click();
    await view.getByPlaceholder('owner/repository').fill('acme/platform');
    await expect(view.getByLabel('访问方式')).toHaveValue(
      result.keys.find((r: { kind: string }) => r.kind === 'github').id,
    );
    await photo('projects');
    let launches = 0;
    await page.route('**/api/v1/projects/plan', async (route) => {
      expect(route.request().postDataJSON()).toMatchObject({
        host_id: host.id,
        repo: 'acme/platform',
        manifest: 'compose.yaml',
        git_ref: 'main',
      });
      await route.fulfill({
        json: {
          id: 'preview',
          project: 'ol-platform-c0ffee',
          fingerprint: 'SHA256:fixture-only',
          revision: 'a'.repeat(40),
        },
      });
    });
    await page.route('**/api/v1/projects/preview/start', (route) => {
      expect(route.request().postDataJSON()).toEqual({ confirm: 'acme/platform' });
      launches++;
      return route.fulfill({ json: { job: 7 } });
    });
    await view.getByRole('button', { name: '预览版本' }).click();
    await expect(view.getByRole('button', { name: '确认部署' })).toBeDisabled();
    await expect(view.locator('.proj-plan')).toContainText('a'.repeat(40));
    await view.getByRole('checkbox').check();
    await expect(view.getByRole('button', { name: '确认部署' })).toBeEnabled();
    expect(launches).toBe(0);
    await page.setViewportSize({ width: 390, height: 844 });
    await photo('project-mobile');
    expect(await view.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
    await page.setViewportSize({ width: 1360, height: 880 });
    let complete = false;
    await page.route('**/api/v1/projects', async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      await route.fulfill({
        json: {
          ...result,
          releases: [
            {
              id: 'preview',
              project: 'ol-platform-c0ffee',
              host_id: host.id,
              key_id: result.keys.find((r: { kind: string }) => r.kind === 'github').id,
              action: 'compose',
              repo: 'acme/platform',
              git_ref: 'main',
              revision: 'a'.repeat(40),
              manifest: 'compose.yaml',
              actor: 'owner7',
              created: Math.floor(Date.now() / 1000),
              job: 7,
              status: complete ? 'success' : 'running',
              report: complete ? 'Compose 校验通过' : '正在传输',
            },
          ],
        },
      });
    });
    await view.getByRole('button', { name: '确认部署' }).click();
    await expect(view.locator('.proj-release')).toContainText('进行中');
    expect(launches).toBe(1);
    await page.locator('.rail nav').getByRole('button', { name: '主机库' }).click();
    await page.locator('.rail nav').getByRole('button', { name: /^项目/ }).click();
    await expect(view.locator('.proj-release')).toContainText('进行中');
    complete = true;
    await expect(view.locator('.proj-release')).toContainText('成功', { timeout: 7500 });
    await view.locator('.proj-expand').click();
    await expect(view.locator('.proj-detail')).toContainText('Compose 校验通过');
    await photo('project-history');
    await view.getByRole('button', { name: '复用此提交' }).click();
    await expect(view.getByLabel('分支、标签或 SHA')).toHaveValue('a'.repeat(40));
    expect(launches).toBe(1);
    await page.unroute('**/api/v1/projects');
    await tab('部署凭据').click();
    await view.getByRole('button', { name: '管理 GitHub 账号' }).click();
    await center.locator('.gh-account').filter({ hasText: 'GitHub · Staging' }).getByRole('button', { name: '权限与设置' }).click();
    await page.getByRole('button', { name: '断开连接' }).click();
    const remove = page.getByRole('dialog', { name: '断开 GitHub 账号' });
    await expect(remove.getByRole('button', { name: '确认断开' })).toBeDisabled();
    await remove.getByPlaceholder('GitHub · Staging').fill('GitHub · Staging');
    await remove.getByRole('button', { name: '确认断开' }).click();
    await expect(center.getByText('还没有连接 GitHub 账号')).toBeVisible();
    await projects.click();
    await tab('部署凭据').click();
    await expect(view.getByText('还没有服务密钥')).toBeVisible();
    await expect(key).toHaveCount(0);
    await post('/auth/lock', {});
    expect([401, 403, 423]).toContain((await connect()).status());
    expect([401, 403, 423]).toContain((await page.request.get(api + '/projects')).status());
  } finally {
    backend.kill();
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
