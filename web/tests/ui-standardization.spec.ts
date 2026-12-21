import { test, expect, type Page, type Route } from '@playwright/test';

interface MockScenario {
  empty?: boolean;
  errorMode?: boolean;
  forbiddenCloud?: boolean;
  delayMs?: number;
}

const SAMPLE_HOSTS = [
  {
    id: 'h-prod-1',
    name: 'prod-eu-1',
    hostname: '10.0.1.10',
    port: 22,
    username: 'root',
    auth_type: 'private_key',
    has_password: false,
    has_private_key: true,
    has_passphrase: false,
    jump_host_id: null,
    tags: ['prod', 'docker'],
    notes: 'Primary EU node',
    connected: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    known_host: { algorithm: 'ssh-ed25519', fingerprint: 'SHA256:abc123456789' },
  },
  {
    id: 'h-edge-2',
    name: 'edge-us-2',
    hostname: '10.0.2.20',
    port: 22,
    username: 'ops',
    auth_type: 'password',
    has_password: true,
    has_private_key: false,
    has_passphrase: false,
    jump_host_id: null,
    tags: ['edge'],
    notes: '',
    connected: false,
    created_at: '2026-01-02T00:00:00Z',
    updated_at: '2026-01-02T00:00:00Z',
  },
];

async function installApiMocks(page: Page, scenario: MockScenario = {}) {
  const fulfillJson = async (route: Route, body: unknown, status = 200) => {
    if (scenario.delayMs) {
      await new Promise((r) => setTimeout(r, scenario.delayMs));
    }
    await route.fulfill({
      status,
      contentType: 'application/json',
      body: JSON.stringify(body),
    });
  };

  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname.replace(/^\/api\/v1/, '');

    if (p === '/auth/status') {
      return fulfillJson(route, {
        initialized: true,
        authenticated: true,
        vault_unlocked: true,
        username: 'kiran',
        role: 'admin',
        workspace_only: false,
        idle_timeout_secs: 1800,
        seconds_until_auto_lock: 1700,
      });
    }
    if (p === '/auth/activity') {
      return fulfillJson(route, { ok: true });
    }
    if (p === '/auth/methods') {
      return fulfillJson(route, { totp: false, linked: [], providers: { google: false, github: false } });
    }
    if (p === '/auth/recovery') {
      return fulfillJson(route, { remaining: 8 });
    }
    if (p === '/hosts') {
      if (scenario.errorMode) return fulfillJson(route, { code: 'INTERNAL_ERROR', error: 'Mock hosts failure' }, 500);
      return fulfillJson(route, scenario.empty ? [] : SAMPLE_HOSTS);
    }
    if (p === '/ops/status' || p === '/ops/live') {
      if (scenario.errorMode) return fulfillJson(route, { code: 'UPSTREAM_ERROR', error: 'Mock live failure' }, 502);
      return fulfillJson(route, {
        interval: 20,
        scheduler: { active: 1, next_inspection: 1800000000, next_backup: 1800003600 },
        hosts: scenario.empty
          ? []
          : [
              { id: 'h-prod-1', name: 'prod-eu-1', live: true, cpu: 28, ram: 54, disk: 41, alerts: 0, running: 3, total: 3, persistent: true, peak24: 45, agent: 1, agent_version: '3.0.6', cpu_baseline: 20, ram_baseline: 50, time: new Date().toISOString() },
              { id: 'h-edge-2', name: 'edge-us-2', live: true, cpu: 62, ram: 71, disk: 58, alerts: 1, running: 2, total: 2, persistent: false, peak24: 75, agent: null, agent_version: null, cpu_baseline: 40, ram_baseline: 60, time: new Date().toISOString() },
            ],
      });
    }
    if (p.startsWith('/ops/metrics/')) {
      return fulfillJson(route, []);
    }
    if (p === '/ops/history') {
      if (scenario.errorMode) return fulfillJson(route, { code: 'INTERNAL_ERROR', error: 'Mock history error' }, 500);
      return fulfillJson(
        route,
        scenario.empty
          ? []
          : [
              { id: 101, kind: 'client.container_action', actor: 'kiran', target: 'h-prod-1', report: 'restarted nginx', started: 1766000000, finished: 1766000003, status: 'success' },
              { id: 102, kind: 'inspection', actor: 'scheduler', target: 'fleet', report: 'Running check...', started: 1766000100, status: 'running' },
            ],
      );
    }
    if (p === '/ops/settings') {
      if (scenario.errorMode) return fulfillJson(route, { code: 'INTERNAL_ERROR', error: 'Mock settings error' }, 500);
      return fulfillJson(route, {
        policy: { cpu: 85, ram: 85, disk: 90, duration: 300, mute_until: 0, inspection: 30, backup: 360, dual: false },
        channels: ['webhook'],
        encrypted_backup: true,
        background_ai: false,
      });
    }
    if (p === '/ops/runbooks') {
      return fulfillJson(route, scenario.empty ? [] : [{ id: 'rb-1', title: 'Nginx 502 排查', body: 'Check upstream socket' }]);
    }
    if (p === '/ops/reviews' || p === '/snippets') {
      return fulfillJson(route, []);
    }
    if (p === '/auth/users' || p === '/users') {
      return fulfillJson(route, [{ username: 'kiran', role: 'admin', disabled: false, mfa: false }]);
    }
    if (p === '/projects') {
      if (scenario.errorMode) return fulfillJson(route, { code: 'INTERNAL_ERROR', error: 'Mock projects failure' }, 500);
      return fulfillJson(route, { keys: [], releases: [] });
    }
    if (p === '/projects/catalog') {
      if (scenario.errorMode) return fulfillJson(route, { code: 'INTERNAL_ERROR', error: 'Mock catalog failure' }, 500);
      return fulfillJson(route, {
        projects: scenario.empty
          ? []
          : [
              { id: 'p-1', name: 'OpsLink Web', description: 'Main console service', version: 1 },
              { id: 'p-2', name: 'Edge Gateway', description: 'Reverse proxy stack', version: 1 },
            ],
        environments: scenario.empty ? [] : [{ id: 'e-1', project_id: 'p-1', name: 'production', version: 1 }],
        services: scenario.empty
          ? []
          : [{ id: 's-1', environment_id: 'e-1', name: 'web', host_id: 'h-prod-1', repo: 'utoptop/opslink', git_ref: 'main', action: 'compose', version: 1 }],
        github: { configured: false, installations: [] },
      });
    }
    if (p === '/projects/releases' || p === '/projects/keys' || p === '/projects/installations') {
      return fulfillJson(route, []);
    }
    if (p.endsWith('/compose')) {
      if (scenario.errorMode) return fulfillJson(route, { code: 'SSH_ERROR', error: 'Mock compose SSH error' }, 502);
      const body = req.postDataJSON?.() || {};
      if (body.action === 'list') {
        return fulfillJson(
          route,
          scenario.empty
            ? []
            : [
                { Name: 'opslink', Status: 'running(2)', ConfigFiles: '/srv/opslink/docker-compose.yml' },
                { Name: 'metrics', Status: 'exited(1)', ConfigFiles: '/srv/metrics/compose.yml' },
              ],
        );
      }
      if (body.action === 'read') {
        return fulfillJson(route, { content: 'services:\n  web:\n    image: nginx:alpine\n', revision: 'rev-1' });
      }
      return fulfillJson(route, { output: 'ok' });
    }
    if (p.includes('/docker/')) {
      return fulfillJson(route, { available: true, containers: [] });
    }
    if (p === '/clients') {
      if (scenario.errorMode) return fulfillJson(route, { code: 'INTERNAL_ERROR', error: 'Mock clients error' }, 500);
      const now = Math.floor(Date.now() / 1000);
      return fulfillJson(route, {
        authenticated: true,
        vault_unlocked: true,
        origin: 'https://opslink.example',
        server_time: now,
        cloud_workspace: 'personal',
        cloud_accounts: scenario.empty
          ? []
          : [{ account_id: 'cf-1', provider: 'cloudflare', name: 'Primary CF', enabled: true, unattended: true, status: 'synced', resource_count: 14 }],
        keys: scenario.empty
          ? []
          : [
              {
                id: 'k-1',
                name: 'Grok Bot',
                hint: 'olk_1234567',
                host_ids: ['h-prod-1'],
                host_tags: [],
                scopes: ['monitor', 'cloud.read', 'logs'],
                tools: [],
                effective_tools: ['hosts_list', 'fleet_status', 'cloud_accounts_list', 'cloud_api_call', 'job_logs'],
                actions: {},
                priority: 1,
                disabled: false,
                version: 2,
                direct: false,
                created: now - 3600,
                expires: now + 86400 * 7,
                last_used: now - 30,
                revoked: null,
                turbo_until: null,
              },
            ],
        requests: [],
      });
    }
    if (p === '/workspaces') {
      return fulfillJson(route, {
        username: 'kiran',
        workspace_only: false,
        spaces: [
          {
            id: 'personal',
            name: '个人工作空间',
            kind: 'personal',
            organization: 'OpsLink',
            role: 'owner',
            permissions: ['inventory.read', 'monitor.read', 'cloud.read', 'cloud.write', 'cloud.sync', 'cloud.manage', 'keys.manage', 'team.manage', 'audit.read', 'events.read'],
          },
        ],
      });
    }
    if (p === '/workspaces/personal') {
      return fulfillJson(route, {
        id: 'personal',
        name: '个人工作空间',
        kind: 'personal',
        organization: 'OpsLink',
        role: 'owner',
        permissions: ['inventory.read', 'monitor.read', 'cloud.read', 'cloud.write', 'cloud.sync', 'cloud.manage', 'keys.manage', 'team.manage', 'audit.read', 'events.read'],
        members: [{ username: 'kiran', role: 'owner', disabled: false, group_ids: [] }],
        roles: [{ name: 'owner', permissions: ['cloud.manage', 'keys.manage'] }],
        groups: [{ id: 'default', name: '默认主机', environment: 'production', project: 'OpsLink' }],
        services: [{ id: 'svc-1', name: 'Cloud Bot', disabled: false, permissions: ['cloud.read', 'cloud.write'], group_ids: ['default'] }],
        keys: scenario.empty
          ? []
          : [
              {
                id: 'ws-k1',
                service_id: 'svc-1',
                name: 'CF Worker Key',
                hint: 'ows_abcdef1',
                disabled: false,
                permissions: ['cloud.read', 'cloud.write'],
                group_ids: ['default'],
                host_ids: [],
                expires: Math.floor(Date.now() / 1000) + 86400,
                version: 1,
              },
            ],
        policy: { approvals: 1, production_approvals: 1, max_batch: 5, window_start: 0, window_end: 24 },
      });
    }
    if (p === '/workspaces/personal/cloud') {
      if (scenario.forbiddenCloud) {
        return fulfillJson(route, { code: 'WORKSPACE_SCOPE', error: 'Missing cloud.read permission' }, 403);
      }
      if (scenario.errorMode) {
        return fulfillJson(route, { code: 'INTERNAL_ERROR', error: 'Mock cloud failure' }, 500);
      }
      return fulfillJson(route, {
        providers: [
          { provider: 'cloudflare', label: 'Cloudflare', fields: ['token'], capabilities: ['zones', 'dns', 'r2'], optional: ['r2'] },
          { provider: 'aliyun', label: 'Aliyun', fields: ['key', 'secret', 'token?'], capabilities: ['instances'], optional: ['disks'] },
        ],
        accounts: scenario.empty
          ? []
          : [
              {
                id: '11111111-2222-3333-4444-555555555555',
                name: 'Primary Cloudflare',
                provider: 'cloudflare',
                region: '',
                account_id: 'a'.repeat(32),
                group_id: 'default',
                extra: [],
                delegated: true,
                enabled: true,
                version: 1,
                status: 'synced',
                last_error: null,
                last_sync: Math.floor(Date.now() / 1000) - 60,
                next_sync: 0,
                expires: null,
                interval_secs: 0,
                count: 12,
                shared: false,
                shares: [],
              },
            ],
      });
    }
    if (p.startsWith('/workspaces/personal/')) {
      return fulfillJson(route, { items: [], next_cursor: null, total: 0, counts: {}, hosts: [], bindings: [], links: [], plans: [] });
    }
    if (p.includes('/sftp/list')) {
      if (scenario.errorMode) return fulfillJson(route, { code: 'SSH_ERROR', error: 'SFTP listing failed' }, 502);
      return fulfillJson(route, {
        cwd: '/srv/app',
        entries: scenario.empty
          ? []
          : [
              { name: 'config', path: '/srv/app/config', kind: 'dir', size: 4096, permissions: 0o755, permissions_octal: '0755', permissions_rwx: 'drwxr-xr-x' },
              { name: 'docker-compose.yml', path: '/srv/app/docker-compose.yml', kind: 'file', size: 1280, permissions: 0o644, permissions_octal: '0644', permissions_rwx: '-rw-r--r--' },
            ],
      });
    }
    if (p === '/ai/providers' || p === '/ai/sessions' || p === '/ai/proposals') {
      return fulfillJson(route, []);
    }
    if (p === '/ai/models') {
      return fulfillJson(route, { models: [] });
    }
    if (p === '/ai/assets') {
      return fulfillJson(route, { assets: [] });
    }
    if (p === '/ai/gateway/catalog') {
      return fulfillJson(route, { providers: [], models: [] });
    }
    if (p.startsWith('/ai/')) {
      return fulfillJson(route, { enabled: false, configured: false, permissions: [] });
    }
    if (p === '/monitor/incidents') {
      return fulfillJson(route, []);
    }
    if (p === '/monitor/fleet') {
      return fulfillJson(route, {
        generated_at: new Date().toISOString(),
        window_seconds: 60,
        hosts: [],
      });
    }
    if (p.startsWith('/monitor/fleet/history')) {
      return fulfillJson(route, { points: [], hosts: [] });
    }
    if (p.startsWith('/monitor/')) {
      return fulfillJson(route, []);
    }
    return fulfillJson(route, {});
  });
}

async function assertNoHorizontalOverflow(page: Page, context: string) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow, `Horizontal overflow on ${context}`).toBeLessThanOrEqual(4);
}

async function openSidebarIfMobile(page: Page) {
  const vw = page.viewportSize()?.width ?? 1280;
  if (vw < 900) {
    const rail = page.locator('aside.rail');
    if ((await rail.count()) === 0) {
      await page.locator('header.workbar button').first().click();
      await expect(rail).toBeVisible();
    }
  }
}

async function navTo(page: Page, label: string | RegExp) {
  await openSidebarIfMobile(page);
  await page.locator('aside.rail nav button').filter({ hasText: label }).first().click();
}

for (const vp of [
  { name: 'desktop-1280', width: 1280, height: 860 },
  { name: 'mobile-375', width: 375, height: 812 },
]) {
  test(`all 8 major pages render cleanly in normal state (${vp.name})`, async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => {
      pageErrors.push(String(err));
      console.error(`[${vp.name} pageerror]`, err);
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error') console.error(`[${vp.name} console.error]`, msg.text());
    });
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await installApiMocks(page);
    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();

    // 1. Hosts (主机库): normal, sort, batch select, modal Esc + dirty guard, delete ConfirmModal
    await navTo(page, /主机库|Hosts/);
    await expect(page.getByText('prod-eu-1')).toBeVisible();
    await expect(page.getByLabel(/排序方式|Sort hosts/)).toBeVisible();
    await assertNoHorizontalOverflow(page, `${vp.name} hosts`);

    // Open HostModal, type unsaved edit, press Esc -> dirty discard ConfirmModal appears!
    await page.getByRole('button', { name: /新增主机|添加主机|Add host/i }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.locator('input[placeholder="prod-eu-1"]').fill('unsaved-test-host');
    await expect(dialog.getByText(/有未保存更改|Unsaved changes/)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByText(/放弃未保存的更改|Discard unsaved changes/)).toBeVisible();
    await page.getByRole('button', { name: /放弃并关闭|Discard & close/ }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);

    // 2. Projects (项目与部署)
    await navTo(page, /项目与部署|Projects/);
    await expect(page.getByText('OpsLink Web')).toBeVisible();
    await expect(page.getByLabel(/项目排序|Sort projects/)).toBeVisible();
    await assertNoHorizontalOverflow(page, `${vp.name} projects`);

    // 3. Compose
    await navTo(page, /Compose/);
    await page.getByRole('button', { name: /发现项目|Find projects/ }).first().click();
    await expect(page.getByText('opslink').first()).toBeVisible();
    await assertNoHorizontalOverflow(page, `${vp.name} compose`);

    // 4. Operations (运维中心)
    await navTo(page, /运维中心|Operations/);
    await page.getByRole('button', { name: /任务历史|History/ }).click();
    await expect(page.getByText('client.container_action')).toBeVisible();
    await expect(page.getByRole('progressbar').first()).toBeVisible();
    await assertNoHorizontalOverflow(page, `${vp.name} operations`);

    // 5. API & Clients (via Identity / 账号与安全)
    await navTo(page, /账号与安全|Identity/);
    await page.getByRole('button', { name: /API|客户端|Clients/i }).first().click();
    await expect(page.getByText('Grok Bot')).toBeVisible();
    await expect(page.getByLabel(/按状态筛选密钥|Filter keys/)).toBeVisible();
    // Click Revoke -> ConfirmModal with impact scope!
    await page.getByRole('button', { name: /撤销|Revoke/ }).first().click();
    await expect(page.getByText(/影响范围|Impact scope/)).toBeVisible();
    await page.keyboard.press('Escape');
    await assertNoHorizontalOverflow(page, `${vp.name} client-access`);

    // 6. Terminal
    await navTo(page, /终端|Terminal/);
    await expect(page.locator('.ui-empty')).toBeVisible();
    await assertNoHorizontalOverflow(page, `${vp.name} terminal`);

    // 7. SFTP
    await navTo(page, /SFTP/);
    await expect(page.getByText('docker-compose.yml')).toBeVisible();
    await expect(page.getByLabel(/文件排序|Sort files/)).toBeVisible();
    await assertNoHorizontalOverflow(page, `${vp.name} sftp`);

    // 8. Workspaces & Cloud Service Center (工作空间 & 云服务中心)
    await openSidebarIfMobile(page);
    await page.locator('aside.rail button').filter({ hasText: /工作空间|Workspaces/ }).first().click();
    await expect(page.locator('.ws')).toBeVisible();
    await page.locator('.ws nav button').filter({ hasText: /云账户|Cloud/ }).first().click();
    await expect(page.getByText('Primary Cloudflare')).toBeVisible();
    await expect(page.getByLabel(/按云厂商筛选|Filter by provider/)).toBeVisible();
    await assertNoHorizontalOverflow(page, `${vp.name} workspaces-cloud`);
    expect(pageErrors, `Unexpected runtime errors on ${vp.name}`).toEqual([]);
  });
}

test('empty, loading, error, permission-denied states and dark/light theme WCAG contrast', async ({ page }) => {
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => {
    pageErrors.push(String(err));
    console.error('[edge-states pageerror]', err);
  });
  await page.setViewportSize({ width: 1280, height: 860 });

  // A. Empty states across Hosts, Projects, Clients, Compose, SFTP, Workspaces/Clouds
  await installApiMocks(page, { empty: true });
  await page.goto('/');
  await navTo(page, /主机库|Hosts/);
  await expect(page.locator('.ui-empty')).toBeVisible();
  await navTo(page, /项目与部署|Projects/);
  await expect(page.getByText(/创建第一个项目|Create your first project/)).toBeVisible();
  await navTo(page, /Compose/);
  await expect(page.locator('.ui-empty')).toBeVisible();
  await navTo(page, /运维中心|Operations/);
  await page.getByRole('button', { name: /任务历史|History/ }).click();
  await expect(page.locator('.ui-empty')).toBeVisible();
  await navTo(page, /账号与安全|Identity/);
  await page.getByRole('button', { name: /API|客户端|Clients/i }).first().click();
  await expect(page.locator('.ui-empty')).toBeVisible();
  await page.locator('aside.rail button').filter({ hasText: /工作空间|Workspaces/ }).first().click();
  await expect(page.locator('.ws')).toBeVisible();
  await page.locator('.ws nav button').filter({ hasText: /云账户|Cloud/ }).first().click();
  await expect(page.locator('.ui-empty')).toBeVisible();

  // B. Error states with Retry button + 403 PermissionBanner
  await page.unrouteAll();
  await installApiMocks(page, { errorMode: true, forbiddenCloud: true });
  await page.goto('/');
  await navTo(page, /主机库|Hosts/);
  await expect(page.locator('.ui-banner[role="alert"]').first()).toBeVisible();
  await expect(page.getByRole('button', { name: /重试|Retry/ }).first()).toBeVisible();
  await navTo(page, /项目与部署|Projects/);
  await expect(page.locator('.ui-banner[role="alert"]').first()).toBeVisible();
  await navTo(page, /账号与安全|Identity/);
  await page.getByRole('button', { name: /API|客户端|Clients/i }).first().click();
  await expect(page.locator('.ui-banner[role="alert"]').first()).toBeVisible();
  // 403 PermissionBanner in Workspaces -> Cloud Service Center
  await page.locator('aside.rail button').filter({ hasText: /工作空间|Workspaces/ }).first().click();
  await expect(page.locator('.ws')).toBeVisible();
  await page.locator('.ws nav button').filter({ hasText: /云账户|Cloud/ }).first().click();
  await expect(page.locator('.ui-banner--warning[role="alert"]').first()).toBeVisible();

  // C. Loading skeleton check (delayed API)
  await page.unrouteAll();
  await installApiMocks(page, { delayMs: 450 });
  await page.goto('/');
  await navTo(page, /项目与部署|Projects/);
  await expect(page.locator('.ui-skeleton-stack').first()).toBeVisible();

  // D. Theme switching (UI switcher + dark obsidian <-> light daylight) + WCAG contrast check (>= 4.5:1)
  await expect(page.locator('.theme-trigger, header.workbar button').last()).toBeVisible();
  const checkContrast = async (themeId: string) => {
    await page.evaluate((id) => {
      document.documentElement.setAttribute('data-theme', id);
    }, themeId);
    const ratios = await page.evaluate(() => {
      const cs = getComputedStyle(document.documentElement);
      const parseColor = (raw: string): [number, number, number] => {
        const ctx = document.createElement('canvas').getContext('2d')!;
        ctx.fillStyle = raw.trim();
        const hex = ctx.fillStyle;
        return [
          parseInt(hex.slice(1, 3), 16),
          parseInt(hex.slice(3, 5), 16),
          parseInt(hex.slice(5, 7), 16),
        ];
      };
      const lum = ([r, g, b]: [number, number, number]) => {
        const f = (v: number) => {
          const s = v / 255;
          return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      };
      const ratio = (fg: string, bg: string) => {
        const l1 = lum(parseColor(fg));
        const l2 = lum(parseColor(bg));
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      };
      const card = cs.getPropertyValue('--bg-card');
      return {
        primary: ratio(cs.getPropertyValue('--text-primary'), card),
        secondary: ratio(cs.getPropertyValue('--text-secondary'), card),
        muted: ratio(cs.getPropertyValue('--text-muted'), card),
        success: ratio(cs.getPropertyValue('--color-success'), card),
        warning: ratio(cs.getPropertyValue('--color-warning'), card),
        danger: ratio(cs.getPropertyValue('--color-danger'), card),
      };
    });
    expect(ratios.primary, `${themeId} primary contrast`).toBeGreaterThanOrEqual(7);
    expect(ratios.secondary, `${themeId} secondary contrast`).toBeGreaterThanOrEqual(5);
    expect(ratios.muted, `${themeId} muted contrast`).toBeGreaterThanOrEqual(4.5);
    expect(ratios.success, `${themeId} success contrast`).toBeGreaterThanOrEqual(4.5);
    expect(ratios.warning, `${themeId} warning contrast`).toBeGreaterThanOrEqual(4.5);
    expect(ratios.danger, `${themeId} danger contrast`).toBeGreaterThanOrEqual(4.5);
  };

  for (const theme of ['obsidian', 'nord', 'emerald', 'sunset', 'daylight']) {
    await checkContrast(theme);
  }
});
