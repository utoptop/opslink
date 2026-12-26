import { randomBytes } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });

async function listen(server: Server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return '127.0.0.1:' + (server.address() as { port: number }).port;
}
test('Fleet filters, group search, GitHub project links and responsive theme', async ({ page }, info) => {
  test.setTimeout(150000);
  page.setDefaultTimeout(12000);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-fleet-'));
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const snapshot = async (name: string) => page.screenshot({ path: info.outputPath(name + '.png') });
  const socket = createServer();
  const bind = await listen(socket);
  socket.close();
  const base = 'http://' + bind;
  const config = join(dir, 'opslink.toml');
  writeFileSync(
    config,
    `
[server]
bind = ${JSON.stringify(bind)}
data_dir = ${JSON.stringify(dir)}
public_url = ${JSON.stringify(base)}
[auth]
secure_cookie = false
login_cache_secs = 360
[monitor]
background_secs = 300
[google]
client_id = "google-fixture"
client_secret = "fixture"
[github]
client_id = "github-fixture"
client_secret = "fixture"
[backup]
key = "${randomBytes(32).toString('hex')}"
`,
    { mode: 0o600 },
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], {
    cwd: dir,
    env: {
      ...process.env,
      AEGIS_BIND: '127.0.0.1:0',
      OPSLINK_REQUIRE_TOTP: 'true',
      OPSLINK_LOGIN_CACHE_SECS: '120',
    },
  });
  try {
    await expect
      .poll(async () => {
        try {
          return (await fetch(base + '/api/v1/health')).ok;
        } catch {
          return false;
        }
      })
      .toBeTruthy();
    const post = async (path: string, data: unknown) => {
      const r = await page.request.post(base + '/api/v1' + path, { data });
      expect(r.ok(), await r.text()).toBeTruthy();
      return r.json();
    };
    await post('/auth/setup', { username: 'owner7', password: 'fixture-user-pass-918' });
    const status = await (await page.request.get(base + '/api/v1/auth/status')).json();
    expect(status).toMatchObject({
      login_cache_secs: 360,
      require_totp: false,
      providers: { github: true, google: true },
    });
    const hosts = [];
    for (const [i, name] of [
      'api-prod-01',
      'cache-prod',
      'db-shanghai',
      'worker-test',
      'gateway',
      'grafana',
    ].entries()) {
      hosts.push(
        await post('/hosts', {
          name,
          username: 'ops',
          hostname: '192.0.2.' + (10 + i),
          port: 22,
          auth_type: 'password',
          password: 'example',
          tags: [i < 3 ? 'Production' : 'Staging', i % 2 === 0 ? 'Shanghai' : 'Singapore'],
        }),
      );
    }

    const nav = async (name: string) =>
      page.locator('.rail nav').getByRole('button', { name, exact: true }).click();
    const fits = async (selector: string) => {
      const width = await page
        .locator(selector)
        .first()
        .evaluate((el) => el.scrollWidth - el.clientWidth);
      expect(width, selector).toBeLessThanOrEqual(1);
    };
    await page.route('**/api/v1/ops/status', (route) =>
      route.fulfill({
        json: {
          hosts: hosts.map((host, i) => ({
            ...host,
            live: i !== 2,
            alerts: i === 4 ? 2 : 0,
            time: new Date().toISOString(),
            cpu: 15 + i * 5,
            ram: 30 + i * 8,
            disk: 42 + i * 4,
          })),
          interval: 20,
          scheduler: { active: 0, next_backup: null, next_inspection: null },
        },
      }),
    );
    let snippetReads = 0;
    page.on('request', (r) => {
      if (r.method() === 'GET' && new URL(r.url()).pathname === '/api/v1/snippets') snippetReads++;
    });
    const fleet = page.locator('.fleet-table tbody tr');
    const endpoint = '**/api/v1/monitor/fleet*';
    const now = Date.now();
    const readings = hosts.map((host, i) => ({
      host_id: host.id,
      name: host.name,
      hostname: host.hostname,
      port: host.port,
      tags: host.tags,
      connected: false,
      error: null,
      snapshot:
        i === 5
          ? null
          : {
              sampled_at: new Date(now - (i === 3 ? 180000 : 2000)).toISOString(),
              cpu_percent: 12 + i * 15,
              cpu_cores: 4,
              load1: 0.07 + i * 0.3,
              load5: 0.21 + i * 0.25,
              load15: 0.16 + i * 0.33,
              mem_used_percent: 21 + i * 13,
              mem_total_kb: 4000000,
              mem_used_kb: (4000000 * (21 + i * 13)) / 100,
              disks: [{ used_percent: 27 + i * 15 }],
              net_rx_bps: (i + 1) * 54000,
              net_tx_bps: (i + 1) * 27000,
              uptime_secs: 81500 * (i + 1),
              docker_available: true,
              containers: Array.from({ length: 6 + i }, (_, j) => ({
                id: 'svc-' + j,
                name: 'svc-' + j,
                state: j === 0 ? 'stopped' : 'running',
                mem_mib: (50 - j * 4) * (1 + i * 0.3),
                cpu_percent: 1 + j * 0.1,
              })),
            },
    }));
    let resume!: () => void;
    const barrier = new Promise<void>((resolve) => {
      resume = resolve;
    });
    let refresh = 0;
    let holdCache = false;
    let showCache!: () => void;
    const release = new Promise<void>((resolve) => {
      showCache = resolve;
    });
    await page.route(endpoint, async (route) => {
      const url = new URL(route.request().url());
      const cached = url.searchParams.has('cached');
      if (cached && holdCache) await release;
      if (!cached) await barrier;
      if (url.searchParams.has('refresh')) {
        refresh++;
        return route.fulfill({ status: 503, body: 'offline' });
      }
      const rows = readings.map((h, i) => ({
        ...h,
        error: !cached && i === 1 ? 'SSH timeout' : null,
        snapshot:
          !cached && i === 0
            ? { ...h.snapshot, cpu_percent: 18, sampled_at: new Date(now).toISOString() }
            : h.snapshot,
      }));
      return route.fulfill({
        json: {
          hosts: rows,
          sampled_at: new Date(now).toISOString(),
          stale_after_secs: 60,
          total_hosts: 6,
          online_hosts: cached ? 4 : 3,
          avg_cpu_percent: 44,
          max_cpu_percent: 72,
          used_mem_kb: 5640000,
          total_mem_kb: 12000000,
          mem_used_percent: 47,
          containers_total: 0,
          containers_running: 0,
          alerts: [
            { host_id: hosts[4].id, host_name: hosts[4].name, severity: 'warning', message: 'Disk / · 87%' },
          ],
        },
      });
    });
    await page.route('**/api/v1/monitor/fleet/history*', (route) =>
      route.fulfill({
        json: {
          range: '15m',
          generated_at: new Date(now).toISOString(),
          hosts: readings.map((h, i) => ({
            host_id: h.host_id,
            name: h.name,
            hostname: h.hostname,
            connected: false,
            points: h.snapshot
              ? Array.from({ length: 36 }, (_, j) => ({
                  ...h.snapshot,
                  containers: h.snapshot!.containers.map((c, k) => ({
                    ...c,
                    mem_mib: c.mem_mib * (1 + Math.sin((j + k) / 4) * 0.1 + (j > 11 && j < 27 ? 0.12 : 0)),
                  })),
                  cpu_percent: h.snapshot!.cpu_percent + 8 * Math.cos((i + 1) * j) + (j % 5),
                  mem_used_percent: h.snapshot!.mem_used_percent + 5 * Math.cos(i + j / 3),
                  disk_max_percent: h.snapshot!.disks[0].used_percent,
                  sampled_at: new Date(Date.parse(h.snapshot!.sampled_at) - (35 - j) * 15000).toISOString(),
                }))
              : [],
          })),
        },
      }),
    );
    await page.goto(base);
    await expect(page.locator('.rail nav [aria-current="page"]')).toHaveText('监控');
    await expect(fleet).toHaveCount(6);
    const first = fleet.filter({ hasText: 'api-prod-01' });
    await expect(first).toContainText('历史快照');
    await expect(first).toContainText('12.0%');
    await expect(first.locator('time')).toHaveAttribute('datetime', readings[0].snapshot!.sampled_at);
    resume();
    await expect(first).toContainText('在线');
    await expect(first).toContainText('18.0%');
    await expect(fleet.filter({ hasText: 'cache-prod' })).toContainText('采集失败');
    await expect(fleet.filter({ hasText: 'cache-prod' })).toContainText('27.0%');
    await expect(fleet.filter({ hasText: 'worker-test' })).toContainText('已过期');
    await expect(fleet.filter({ hasText: 'grafana' })).toContainText('未采样');
    await expect(fleet.filter({ hasText: 'gateway' })).toContainText('告警');
    await expect(first.locator('.liquid')).toHaveCount(3);
    await expect(page.locator('.mon-overview')).toHaveCount(0);
    await expect(first.locator('.fleet-cpu .liquid')).toHaveCSS('--fill', '18%');
    await expect(first.locator('.fleet-load')).toContainText('0.07');
    await expect(page.locator('.fleet-table')).toBeVisible();
    await fits('.mon-scroll');
    await page.mouse.move(3, 3);
    await snapshot('monitor-home');
    const cpuHeader = page.locator('.fleet-table thead .fleet-cpu');
    await cpuHeader.getByRole('button').click();
    await expect(cpuHeader).toHaveAttribute('aria-sort', 'descending');
    await expect(fleet.first()).toContainText('gateway');
    await cpuHeader.getByRole('button').click();
    await expect(cpuHeader).toHaveAttribute('aria-sort', 'ascending');
    await expect(fleet.first()).toContainText('api-prod-01');
    await expect(fleet.last()).toContainText('grafana');
    await cpuHeader.getByRole('button').click();
    const selectedChart = page.getByLabel('按主机筛选容器');
    await expect(selectedChart.locator('option')).toHaveCount(6);
    await expect(selectedChart).not.toContainText('全部服务器');
    const requested = page.waitForRequest(
      (req) =>
        req.url().includes('fleet/history') &&
        new URL(req.url()).searchParams.get('host_ids') === hosts[1].id,
    );
    await fleet.filter({ hasText: 'cache-prod' }).locator('button.fleet-container-link').click();
    await requested;
    await expect(selectedChart).toHaveValue(hosts[1].id);
    await expect(page.locator('[data-band]')).toHaveCount(7);
    await selectedChart.selectOption(hosts[0].id);
    await expect(page.locator('[data-band]')).toHaveCount(6);
    await page.locator('.mon-scroll').evaluate((el) => el.scrollTo({ top: 0, behavior: 'instant' }));
    const attention = page.locator('.mon-controls').getByRole('button', { name: '需关注 4' });
    await attention.click();
    await expect(fleet).toHaveCount(4);
    await attention.click();
    await page.getByLabel('主机、地址或标签').fill('Shanghai');
    await expect(fleet).toHaveCount(3);
    await page.mouse.move(3, 3);
    await page.getByLabel('主机、地址或标签').blur();
    await page.setViewportSize({ width: 1440, height: 990 });
    const times = await page.locator('.du-time span').allTextContents();
    expect(times.length).toBeGreaterThan(1);
    expect(new Set(times).size).toBe(times.length);
    await snapshot('fleet-three');
    await page.getByLabel('主机、地址或标签').fill('');
    await page.getByLabel('主机、地址或标签').blur();
    await page.mouse.move(3, 3);
    for (const width of [1024, 840, 768, 535, 320]) {
      await page.setViewportSize({ width, height: 844 });
      await fits('.mon-scroll');
      await fits('.mon-server');
      await fits('.fleet-table');
    }
    await page.setViewportSize({ width: 390, height: 844 });
    await fits('.mon-scroll');
    await fits('.mon-server');
    await snapshot('mobile-monitor-home');
    await page.setViewportSize({ width: 1360, height: 880 });
    await page.locator('.mon-rotate').click();
    await expect(page.locator('.mon-error')).toContainText('显示上次采样');
    await expect(first).toContainText('18.0%');
    expect(refresh).toBe(1);
    expect(await page.evaluate(() => JSON.stringify({ ...sessionStorage, ...localStorage }))).not.toContain(
      'api-prod-01',
    );
    await nav('主机库');
    holdCache = true;
    await nav('监控');
    // The in-memory preview renders even before the cache endpoint responds.
    await expect(first).toContainText('18.0%');
    await expect(first).toContainText('历史快照');
    showCache();
    await nav('主机库');
    const cards = page.locator('.host-tile');
    await expect(cards).toHaveCount(6);
    await expect(cards.first()).toContainText('15%');
    await snapshot('fleet');
    expect(snippetReads).toBe(0);
    await expect(page.locator('.rail nav')).not.toContainText('命令片段');
    await page.locator('.quick-switch').click();
    const jump = page.locator('dialog[data-picker=switch]');
    await jump.locator('input').fill('Gemini');
    await jump.locator('input').press('Enter');
    const clients = page.locator('.rail nav').getByRole('button', { name: '授权中心' });
    await expect(clients).toHaveAttribute('aria-current', 'page');
    await nav('主机库');
    const fullscreen = page.locator('.workbar .toggle-browser-full');
    await fullscreen.click();
    await expect(fullscreen).toHaveAttribute('aria-pressed', 'true');
    expect(await page.evaluate(() => document.fullscreenElement === document.documentElement)).toBeTruthy();
    await nav('终端');
    await expect(fullscreen).toHaveAttribute('aria-pressed', 'true');
    await page.locator('.snippet-launch').click();
    await expect(page.locator('.app-shell > aside:not(.rail)')).toContainText('常用命令片段');
    await expect.poll(() => snippetReads).toBe(1);
    await page.keyboard.press('Escape');
    await expect(page.locator('.snippet-launch')).toHaveAttribute('aria-expanded', 'false');
    const dialed: string[] = [];
    await page.routeWebSocket(/\/api\/v1\/ws\/terminal\//, (socket) => {
      dialed.push(new URL(socket.url()).pathname.split('/').pop()!);
      socket.send(JSON.stringify({ type: 'ready', active_channels: 1 }));
    });
    const button = page.locator('.term-open-tab');
    const picker = page.locator('dialog[data-picker=terminal]');
    await button.first().click();
    await expect(picker.locator('section button')).toHaveCount(6);
    await picker.locator('input').fill('192.0.2.11');
    await picker.locator('input').press('Enter');
    await expect(page.locator('.term-tab-list')).toContainText('cache-prod');
    await expect.poll(() => dialed).toEqual([hosts[1].id]);
    await button.first().click();
    await snapshot('terminal-picker');
    await page.keyboard.press('Escape');
    await expect(picker).toHaveCount(0);
    expect(dialed).toEqual([hosts[1].id]);
    await button.first().click();
    await picker.locator('input').fill('Shanghai');
    await expect(picker.locator('section button')).toHaveCount(3);
    await picker.getByRole('option', { name: /db-shanghai/ }).click();
    await expect.poll(() => dialed).toEqual([hosts[1].id, hosts[2].id]);
    await page.locator('button[title="左右分屏"]').click();
    await button.nth(1).click();
    await picker.getByRole('option', { name: /worker-test/ }).click();
    await expect(page.locator('.term-tab-list').nth(1)).toContainText('worker-test');
    await expect.poll(() => dialed.at(-1)).toBe(hosts[3].id);
    await fullscreen.click();
    await expect(fullscreen).toHaveAttribute('aria-pressed', 'false');
    await nav('主机库');

    const scope = (s: string) => page.locator('.inventory-filters button').filter({ hasText: s });
    await scope('有告警').click();
    await expect(cards).toHaveCount(1);
    await expect(cards).toContainText('gateway');
    await cards.locator('[aria-label="置顶"]').click();
    await scope('已置顶').click();
    await expect(cards).toHaveCount(1);
    await scope('监控在线').click();
    await expect(cards).toHaveCount(5);
    await page.getByLabel('主机分组').selectOption('Production');
    await expect(cards).toHaveCount(2);
    await page.keyboard.press('Escape');
    await expect(cards).toHaveCount(6);
    await page.getByLabel('列表视图', { exact: true }).click();
    await fits('.library');
    await snapshot('list');
    await page.getByLabel('网格视图', { exact: true }).click();
    await cards.first().locator('[aria-label="管理"]').click();
    await page.getByText('从 GitHub 部署', { exact: true }).click();
    await expect(page.locator('.proj')).toBeVisible();
    await expect(page.locator('.proj select').filter({ hasText: 'gateway' }).first()).toHaveValue(
      hosts[4].id,
    );
    await snapshot('projects');
    const projectTabs = page.locator('.proj-tabs nav');
    await projectTabs.getByRole('button', { name: '部署凭据', exact: true }).click();
    await expect(page.getByRole('heading', { name: '部署密钥库' })).toBeVisible();
    await snapshot('keys');
    const composeOps: string[] = [];
    await page.route('**/api/v1/hosts/*/compose', (r) => {
      const { action } = r.request().postDataJSON();
      composeOps.push(action);
      return r.fulfill({
        json:
          action === 'list'
            ? [{ Name: 'web', Status: 'running(2)', ConfigFiles: '/opt/app/compose.yaml' }]
            : { output: 'validated' },
      });
    });
    await projectTabs.getByRole('button', { name: 'Compose', exact: true }).click();
    await page.locator('.compose-controls').getByRole('button', { name: '发现项目', exact: true }).click();
    const extras = page.getByLabel('更多操作', { exact: true });
    await extras.selectOption('validate');
    await expect(page.locator('.compose-layout pre')).toHaveText('validated');
    await extras.selectOption('restore-images');
    await expect(page.locator('.ops-confirm')).toContainText('回退镜像');
    await expect(page.locator('#compose-target')).toBeDisabled();
    await expect(page.locator('.ops-confirm button').first()).toBeDisabled();
    await page.locator('.ops-confirm input').fill('web');
    await expect(page.locator('.ops-confirm button').first()).toBeEnabled();
    await page.locator('.ops-confirm button').last().click();
    expect(composeOps).toEqual(['list', 'validate']);
    await snapshot('compose-project');
    await page.setViewportSize({ width: 390, height: 844 });
    await fits('.proj-compose-pane');
    await fits('.compose-layout');
    await snapshot('mobile-compose');
    await page.setViewportSize({ width: 1360, height: 880 });
    await page.getByText('从 GitHub 部署', { exact: true }).click();
    await expect(page.locator('.proj')).toBeVisible();
    await nav('账号与安全');
    await expect(page.locator('.security-methods')).toBeVisible();
    await expect(page.locator('.security-method')).toHaveCount(3);
    await snapshot('security');
    await page.locator('.identity-nav').getByRole('button', { name: '团队成员' }).click();
    await expect(page.locator('.identity-team')).toContainText('owner7');
    await page.locator('.identity-nav').getByRole('button', { name: 'AI 权限' }).click();
    await expect(page.locator('.ops-inner')).toContainText('主机授权');
    await nav('主机库');
    await page.locator('.workbar').getByRole('button', { name: '主题风格' }).click();
    await page.locator('.workbar .surface-modal').getByRole('button', { name: /晴空浅白/ }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'daylight');
    await snapshot('light');
    await page.setViewportSize({ width: 390, height: 844 });
    await fits('.library');
    await fits('.workbar');
    await snapshot('mobile');
    await page.locator('.workbar button').first().click();
    await nav('账号与安全');
    await fits('.identity-nav');
    await expect(page.locator('.identity-nav [aria-current=page]')).toBeInViewport();
    await snapshot('mobile-security');
    await page.locator('.quick-switch').click();
    await jump.getByText('命令片段').click();
    await expect(page.locator('.app-shell > aside:not(.rail)')).toBeInViewport();
    await expect.poll(() => snippetReads).toBe(2);
    await page.keyboard.press('Escape');
    await fits('.workbar');
    await page.setViewportSize({ width: 1360, height: 880 });
    await post('/auth/logout', {});
    await page.evaluate(() => localStorage.setItem('aegis_theme', 'obsidian'));
    await page.reload();
    await expect(page.locator('.auth-card')).toBeVisible();
    await expect(page.locator('.security-providers')).toContainText('GitHub');
    await snapshot('signin');
    await page.setViewportSize({ width: 375, height: 812 });
    await fits('.auth-screen');
    await snapshot('signin-mobile');
    expect(errors).toEqual([]);
  } finally {
    backend.kill();
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
