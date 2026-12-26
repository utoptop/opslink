import { buildOverview } from './overviewFixture';
import { test, expect, type Page, type Route } from '@playwright/test';

interface MockOpts {
  empty?: boolean;
  errorMode?: boolean;
  unattendedReady?: boolean;
  onSave?: (method: string, url: string, body: Record<string, unknown>) => void;
  onDryRun?: (body: Record<string, unknown>) => void;
}

const NOW = Math.floor(Date.now() / 1000);

const MOCK_HOSTS = [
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
    active_channels: 1,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    known_host: {
      hostname: '10.0.1.10',
      port: 22,
      algorithm: 'ssh-ed25519',
      fingerprint: 'SHA256:prodEu1VerifiedFingerprint',
      first_seen_at: '2026-01-01T00:00:00Z',
      last_seen_at: '2026-01-01T00:00:00Z',
    },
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
    notes: 'Unverified edge node',
    connected: false,
    active_channels: 0,
    created_at: '2026-01-02T00:00:00Z',
    updated_at: '2026-01-02T00:00:00Z',
    known_host: null,
  },
];

async function installMocks(page: Page, opts: MockOpts = {}) {
  const fulfillJson = (route: Route, body: unknown, status = 200) =>
    route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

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
    if (p === '/auth/activity') return fulfillJson(route, { ok: true });
    if (p === '/hosts') return fulfillJson(route, MOCK_HOSTS);
    if (p === '/ops/status' || p === '/ops/live') {
      return fulfillJson(route, { interval: 20, hosts: [] });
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
    if (p === '/access-center/overview') {
      if (opts.errorMode) {
        return fulfillJson(
          route,
          { code: 'INTERNAL_ERROR', error: 'Mock overview failure', request_id: 'req-mock-err-500' },
          500,
        );
      }
      return fulfillJson(route, buildOverview(opts));
    }
    if (p === '/access-center/hosts/probe-fingerprints' && req.method() === 'POST') {
      return fulfillJson(route, {
        hosts: [
          {
            host_id: 'h-edge-2',
            name: 'edge-us-2',
            hostname: '10.0.2.20',
            port: 22,
            status: 'unverified',
            known_algorithm: null,
            known_fingerprint: null,
            presented_algorithm: 'ssh-ed25519',
            presented_fingerprint: 'SHA256:edgeUs2ProbedKey123456',
            error: null,
          },
        ],
      });
    }
    if (p.startsWith('/access-center/keys') && (req.method() === 'PUT' || req.method() === 'POST')) {
      const body = req.postDataJSON() as Record<string, unknown>;
      opts.onSave?.(req.method(), p, body);
      return fulfillJson(route, {
        ok: true,
        id: 'ck-ai-bot',
        kind: 'client',
        run_mode: body.run_mode ?? 'unattended',
        hosts_sealed: 2,
        clouds_sealed: 1,
      });
    }
    if (p === '/access-center/dry-run' && req.method() === 'POST') {
      const body = req.postDataJSON() as Record<string, unknown>;
      opts.onDryRun?.(body);
      const args = (body.arguments || {}) as Record<string, unknown>;
      const isDanger = body.tool === 'server_exec' && String(args.command || '').includes('rm -rf');
      return fulfillJson(route, {
        decision: isDanger ? 'deny' : 'allow',
        reason_code: isDanger ? 'GUARDRAIL_DENY' : 'ALLOWED',
        reason: isDanger ? '触发安全护栏：危险 Shell 命令策略为禁止' : '当前配置与锁库状态下允许直接执行',
        missing_scope: null,
        guardrail: isDanger ? 'dangerous_shell' : null,
        vault_locked_simulated: Boolean(body.simulate_vault_locked),
        run_mode: 'unattended',
        effective_mode: isDanger ? 'deny' : 'direct',
        checks: [
          { step: 'key_status', ok: true, detail: '密钥有效' },
          { step: 'guardrail', ok: !isDanger, detail: isDanger ? 'dangerous_shell=deny' : '通过' },
        ],
      });
    }
    if (p === '/workspaces') {
      return fulfillJson(route, {
        username: 'kiran',
        workspace_only: false,
        spaces: [
          {
            id: 'ws-team-a',
            name: '团队空间 A',
            kind: 'team',
            organization: 'OpsOrg',
            role: 'owner',
            permissions: ['inventory.read', 'cloud.read', 'cloud.manage', 'cloud.sync', 'keys.manage', 'team.manage'],
          },
        ],
      });
    }
    if (p === '/workspaces/ws-team-a') {
      return fulfillJson(route, {
        id: 'ws-team-a',
        name: '团队空间 A',
        kind: 'team',
        organization: 'OpsOrg',
        role: 'owner',
        permissions: ['inventory.read', 'cloud.read', 'cloud.manage', 'cloud.sync', 'keys.manage', 'team.manage'],
        members: [{ username: 'kiran', role: 'owner', disabled: false, group_ids: [] }],
        roles: [{ name: 'owner', permissions: ['inventory.read', 'cloud.read', 'cloud.manage', 'keys.manage'] }],
        groups: [{ id: 'g-team-a', name: '生产组', environment: 'prod', project: 'core' }],
        services: [{ id: 'svc-a', name: 'Default Service', disabled: false, group_ids: ['g-team-a'], permissions: ['cloud.read'] }],
        keys: [
          {
            id: 'wk-team-1',
            service_id: 'svc-a',
            name: 'Team A CI Key',
            hint: 'ows_98765432',
            disabled: false,
            expires: NOW + 86400 * 14,
            last_used: NOW - 300,
            host_ids: ['h-prod-1'],
            group_ids: ['g-team-a'],
            permissions: ['inventory.read', 'cloud.read'],
          },
        ],
        policy: { approvals: 1, production_approvals: 1, max_batch: 10, window_start: 0, window_end: 24 },
      });
    }
    if (p === '/workspaces/ws-team-a/cloud') {
      return fulfillJson(route, {
        providers: [
          { provider: 'cloudflare', label: 'Cloudflare', fields: ['token'], capabilities: ['zones', 'dns'], optional: ['r2'] },
        ],
        accounts: [
          {
            id: 'cf-team-1',
            name: 'Team Cloudflare',
            provider: 'cloudflare',
            region: '',
            account_id: '0123456789abcdef0123456789abcdef',
            group_id: 'g-team-a',
            extra: [],
            delegated: false,
            enabled: true,
            version: 1,
            status: 'ok',
            last_sync: NOW - 60,
            next_sync: NOW - 10,
            expires: null,
            interval_secs: 0,
            count: 9,
            shares: [],
          },
        ],
      });
    }
    return fulfillJson(route, {});
  });
}

test.describe('OpsLink 3.1.0 Access Center & Entry Convergence', () => {
  test('desktop 1280px+ three-column layout, batch TOFU save, Dry-Run, and light/dark themes', async ({ page }) => {
    const savedCalls: Array<{ method: string; url: string; body: Record<string, unknown> }> = [];
    const dryRunCalls: Array<Record<string, unknown>> = [];
    await page.setViewportSize({ width: 1366, height: 860 });
    await page.addInitScript(() => {
      localStorage.setItem('aegis_locale', 'zh');
      localStorage.setItem('aegis_theme', 'obsidian');
    });
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    await installMocks(page, {
      onSave: (method, url, body) => savedCalls.push({ method, url, body }),
      onDryRun: (body) => dryRunCalls.push(body),
    });

    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();
    // Navigate via Sidebar -> 授权中心
    await page.locator('aside.rail nav button', { hasText: '授权中心' }).click();
    await expect(page.locator('.ac-shell')).toBeVisible();

    // Verify 3-column layout side-by-side & zero horizontal overflow
    const listBox = await page.locator('.ac-col--list').boundingBox();
    const editorBox = await page.locator('.ac-col--editor').boundingBox();
    const previewBox = await page.locator('.ac-col--preview').boundingBox();
    expect(listBox && editorBox && previewBox).toBeTruthy();
    expect(listBox!.x).toBeLessThan(editorBox!.x);
    expect(editorBox!.x).toBeLessThan(previewBox!.x);
    expect(listBox!.x + listBox!.width).toBeLessThanOrEqual(editorBox!.x + 2);
    expect(editorBox!.x + editorBox!.width).toBeLessThanOrEqual(previewBox!.x + 2);

    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(1);

    // Verify both olk_ and ows_ keys appear in unified list with run-mode badges & resource summaries
    await expect(page.locator('.ac-col--list')).toContainText('Claude Automation');
    await expect(page.locator('.ac-col--list')).toContainText('Team A CI Key');
    await expect(page.locator('.ac-col--list')).toContainText('后台独立');
    await expect(page.locator('.ac-col--list')).toContainText('仅解锁');
    await expect(page.locator('.ac-col--list')).toContainText('1 主机 · 1 云账户');

    // Verify all 4 sequential cards in center column
    const cards = page.locator('.ac-col--editor .ac-card');
    await expect(cards).toHaveCount(4);
    await expect(page.locator('.ac-col--editor')).toContainText('身份与作用域');
    await expect(page.locator('.ac-col--editor')).toContainText('运行模式');
    await expect(page.locator('.ac-col--editor')).toContainText('资源授权矩阵');
    await expect(page.locator('.ac-col--editor')).toContainText('安全护栏与审批策略');

    // Verify Hosts & Clouds tabs in Card 3
    await expect(page.locator('.ac-col--editor')).toContainText('已确认');
    await expect(page.locator('.ac-col--editor')).toContainText('需确认');

    // Check unverified host h-edge-2 -> triggers dirty badge + batch TOFU confirmation before atomic save
    const edgeRow = page.locator('.ac-resource-row', { hasText: 'edge-us-2' });
    await edgeRow.locator('input[type="checkbox"]').check();
    await expect(page.locator('.ac-editor-bar')).toContainText('未保存');

    // Switch to Clouds tab & verify Cloudflare Main is shown
    await page.locator('.ac-col--editor').getByRole('tab', { name: /云账户/ }).click();
    await expect(page.locator('.ac-col--editor')).toContainText('Cloudflare Main');

    // Click Save -> should open batch TOFU modal for edge-us-2
    await page.getByRole('button', { name: /原子保存并生效/ }).click();
    await expect(page.getByText('批量确认 SSH 主机指纹 (TOFU)')).toBeVisible();
    await expect(page.getByRole('dialog').locator('input').nth(1)).toHaveValue('SHA256:edgeUs2ProbedKey123456');

    // Confirm TOFU & save
    await page.getByRole('button', { name: /确认全部指纹并原子保存/ }).click();
    await expect.poll(() => savedCalls.length).toBe(1);
    expect(savedCalls[0].method).toBe('PUT');
    expect(savedCalls[0].body.confirm_fingerprints).toBeTruthy();

    // Run Dry-Run in right column
    const preview = page.locator('.ac-col--preview');
    await expect(preview).toContainText('实时生效预览');
    await preview.getByRole('button', { name: 'rm -rf /tmp/x' }).click();
    await preview.getByRole('button', { name: /执行|运行|开始测试|模拟测试/ }).click();
    await expect.poll(() => dryRunCalls.length).toBe(1);
    await expect(preview).toContainText('触发安全护栏');

    // Toggle theme from obsidian (dark) to daylight (light) and verify contrast tokens change
    const darkBg = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--bg-canvas').trim());
    await page.locator('.workbar button[title="主题风格"]').click();
    await page.getByRole('button', { name: /晴空浅白/ }).click();
    const lightTheme = await page.evaluate(() => document.documentElement.dataset.theme);
    const lightBg = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--bg-canvas').trim());
    expect(lightTheme).toBe('daylight');
    expect(lightBg).not.toBe(darkBg);
    expect(pageErrors).toEqual([]);
  });

  test('mobile 375px list -> detail switch without horizontal overflow', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    await page.setViewportSize({ width: 375, height: 812 });
    await page.addInitScript(() => {
      localStorage.setItem('aegis_locale', 'zh');
      localStorage.setItem('aegis_theme', 'daylight');
    });
    await installMocks(page);

    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();
    // Open mobile sidebar & navigate to 授权中心
    await page.locator('header.workbar button').first().click();
    await expect(page.locator('aside.rail')).toBeVisible();
    await page.locator('aside.rail nav button', { hasText: '授权中心' }).click();
    await expect(page.locator('.ac-grid')).toHaveAttribute('data-mobile-view', 'list');

    const listOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(listOverflow).toBeLessThanOrEqual(1);

    // Click a key to enter detail view
    await page.locator('.ac-key-row', { hasText: 'Claude Automation' }).click();
    await expect(page.locator('.ac-grid')).toHaveAttribute('data-mobile-view', 'detail');

    const detailOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(detailOverflow).toBeLessThanOrEqual(1);

    // Switch to preview pane on mobile
    await page.locator('.ac-mobile-subtabs').getByRole('button', { name: /预览与模拟/ }).click();
    await expect(page.locator('.ac-grid')).toHaveAttribute('data-mobile-pane', 'preview');
    await expect(page.locator('.ac-col--preview')).toBeVisible();
    expect(pageErrors).toEqual([]);
  });

  test('empty state, error state, and Workspaces entry convergence', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.addInitScript(() => {
      localStorage.setItem('opslink.locale', 'zh');
    });

    // 1. Empty state
    await installMocks(page, { empty: true, unattendedReady: false });
    await page.goto('/');
    await page.getByRole('button', { name: '授权中心' }).click();
    await expect(page.locator('.ac-col--list')).toContainText('暂无客户端密钥');

    // 2. Workspaces -> 服务与密钥 (guidance jump) & 云账户 (no unattended toggle)
    await page.getByRole('button', { name: '工作空间' }).click();
    await expect(page.locator('.ws')).toBeVisible();

    // Check 云账户: must NOT have 开启独立调用 / 关闭独立调用 / 独立调用已开启
    await page.getByRole('button', { name: '云账户' }).click();
    await expect(page.locator('.ws-wrap')).toContainText('Team Cloudflare');
    await expect(page.locator('.ws-wrap')).not.toContainText('开启独立调用');
    await expect(page.locator('.ws-wrap')).not.toContainText('关闭独立调用');
    await expect(page.locator('.ws-wrap')).not.toContainText('独立调用（脱锁运行）');
    await expect(page.locator('.ws-wrap')).toContainText('跨空间共享');

    // Check 客户端密钥: must NOT have 签发密钥 form, MUST jump to Access Center filtered to ws-team-a
    await page.getByRole('button', { name: '客户端密钥' }).click();
    await expect(page.locator('.ws-wrap')).toContainText('客户端密钥已统一收口至「授权中心」');
    await expect(page.getByRole('button', { name: '签发密钥' })).toHaveCount(0);
    await page.getByRole('button', { name: /前往授权中心（按此空间筛选）/ }).click();
    await expect(page.locator('.ac-shell')).toBeVisible();
    await expect(page.locator('.ac-col--list select').first()).toHaveValue('ws-team-a');

    // 3. Error state
    await page.unroute('**/api/v1/**');
    await installMocks(page, { errorMode: true });
    await page.reload();
    await page.getByRole('button', { name: '授权中心' }).click();
    await expect(page.locator('.ac-shell')).toContainText('Mock overview failure');
  });
});
