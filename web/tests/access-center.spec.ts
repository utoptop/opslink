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

test.describe('OpsLink Access Center', () => {
  test('desktop key directory and dedicated details, batch TOFU save, Dry-Run, and light/dark themes', async ({ page }) => {
    const actions = { container_action: ['restart'] };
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

    const restricted = buildOverview();
    restricted.keys[0].actions = actions;
    await page.route('**/api/v1/access-center/overview', route => route.fulfill({ json: restricted }));
    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();
    // Navigate via Sidebar -> 授权中心
    await page.locator('aside.rail nav button', { hasText: '授权中心' }).click();
    await expect(page.locator('.ac-shell')).toBeVisible();

    const directory = page.locator('.ac-col--list');
    const editor = page.locator('.ac-col--editor');
    const pane = (name: string) => editor.getByRole('tab', { name: new RegExp(name) }).click();
    await expect(directory).toBeVisible();
    await expect(editor).toHaveCount(0);
    await expect(directory).toContainText('Claude Automation');
    await expect(directory).toContainText('Team A CI Key');
    await expect(directory).toContainText('后台独立');
    await expect(directory).toContainText('仅解锁');
    await expect(directory.locator('.ac-key-row').first()).toContainText('1 主机');
    await expect(directory.locator('.ac-key-row').first()).toContainText('1 云账户');
    await directory.getByRole('button', { name: /Claude Automation/ }).click();
    await expect(directory).toBeHidden();
    await expect(editor).toContainText('密钥信息');
    await expect(editor).toContainText('运行模式');
    await expect(editor.getByRole('tab', { name: '基本设置' })).toHaveAttribute('aria-selected', 'true');
    await pane('安全策略');
    await expect(editor).toContainText('操作审批策略');
    await pane('资源权限');
    await expect(editor).toContainText('选择授权资源');
    await expect(editor).toContainText('已确认');
    await expect(editor).toContainText('需确认');
    await expect(editor.locator('.ac-mode-grid')).toHaveCount(0);
    expect(await editor.evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);

    // Check unverified host h-edge-2 -> triggers dirty badge + batch TOFU confirmation before atomic save
    const edgeRow = page.locator('.ac-resource-row', { hasText: 'edge-us-2' });
    await edgeRow.locator('input[type="checkbox"]').check();
    await expect(page.locator('.ac-editor-bar')).toContainText('未保存');

    // Switch to Clouds tab & verify Cloudflare Main is shown
    await page.locator('.ac-col--editor').getByRole('tab', { name: /云账户/ }).click();
    await expect(page.locator('.ac-col--editor')).toContainText('Cloudflare Main');

    // Click Save -> should open batch TOFU modal for edge-us-2
    await page.getByRole('button', { name: '保存更改' }).click();
    await expect(page.getByText('批量确认 SSH 主机指纹 (TOFU)')).toBeVisible();
    await expect(page.getByRole('dialog').locator('input').nth(1)).toHaveValue('SHA256:edgeUs2ProbedKey123456');

    // Confirm TOFU & save
    await page.getByRole('button', { name: /确认全部指纹并原子保存/ }).click();
    await expect.poll(() => savedCalls.length).toBe(1);
    expect(savedCalls[0].method).toBe('PUT');
    expect(savedCalls[0].body.actions).toEqual(actions);
    expect(savedCalls[0].body.confirm_fingerprints).toBeTruthy();

    await expect(page.getByRole('dialog')).toHaveCount(0);
    await pane('预览与模拟');
    const preview = page.locator('.ac-col--preview');
    await expect(preview).toContainText('已保存的授权');
    await preview.getByRole('button', { name: 'rm -rf /tmp/x' }).click();
    await preview.getByRole('button', { name: /执行|运行|开始测试|模拟测试/ }).click();
    await expect.poll(() => dryRunCalls.length).toBe(1);
    expect(dryRunCalls[0].draft).toMatchObject({ actions });
    await expect(preview).toContainText('操作限制');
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
    await expect(page.locator('.ac-col--list')).toBeVisible();

    const listOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(listOverflow).toBeLessThanOrEqual(1);

    // Click a key to enter detail view
    await page.locator('.ac-key-row', { hasText: 'Claude Automation' }).click();
    await expect(page.locator('.ac-col--editor')).toBeVisible();

    const detailOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(detailOverflow).toBeLessThanOrEqual(1);

    // Switch to preview pane on mobile
    await page.getByRole('tab', { name: /预览与模拟/ }).click();
    await expect(page.locator('.ac-col--preview')).toBeVisible();
    for (const width of [320, 375, 768, 1024]) {
      await page.setViewportSize({ width, height: 812 });
      for (const name of ['基本设置', '资源权限', '安全策略', '预览与模拟', '接入配置']) {
        await page.getByRole('tab', { name: new RegExp(name) }).click();
        const editor = page.locator('.ac-col--editor');
        expect(await editor.evaluate(el => el.scrollWidth - el.clientWidth), name + ' ' + width).toBeLessThanOrEqual(1);
      }
    }
    await page.getByRole('button', { name: '返回列表' }).click();
    await expect(page.locator('.ac-key-row').first()).toBeFocused();
    expect(pageErrors).toEqual([]);
  });

  test('filter reset, keyboard navigation and discarding a draft never issue a grant', async ({ page }) => {
    const writes: unknown[] = [];
    await installMocks(page, { onSave: (...args) => writes.push(args) });
    await page.goto('/');
    await page.locator('.rail nav').getByRole('button', { name: '授权中心' }).click();
    const directory = page.locator('.ac-col--list');
    const first = page.getByRole('tab', { name: /客户端授权/ });
    await first.press('ArrowRight');
    await expect(page.getByRole('tab', { name: /OAuth 应用/ })).toBeFocused();
    await page.keyboard.press('Home');
    await expect(first).toHaveAttribute('aria-selected', 'true');
    await directory.getByLabel('按连接方式筛选').selectOption('oauth');
    await expect(directory).toContainText('无匹配密钥');
    await directory.getByRole('button', { name: '重置筛选' }).click();
    await expect(directory.locator('.ac-key-row')).toHaveCount(2);
    await directory.getByLabel('按工作空间筛选').selectOption('ws-team-a');
    await expect(directory.locator('.ac-key-row')).toHaveCount(1);
    await page.getByRole('button', { name: '新建密钥', exact: true }).click();
    await expect(page.getByLabel('绑定工作空间')).toHaveValue('ws-team-a');
    await page.getByLabel('密钥名称').fill('review-only');
    await page.getByRole('tab', { name: /资源权限/ }).click();
    await expect(page.getByText('edge-us-2')).toHaveCount(0);
    await page.getByRole('tab', { name: '预览与模拟' }).click();
    await expect(page.getByLabel('目标主机').locator('option')).toHaveCount(1);
    await expect(page.locator('.ac-col--preview')).toContainText('草稿权限预览');
    await page.getByRole('button', { name: '返回列表' }).click();
    await page.getByRole('dialog').getByRole('button', { name: '放弃并切换' }).click();
    await expect(directory.getByLabel('按工作空间筛选')).toHaveValue('ws-team-a');
    await expect(directory.locator('.ac-key-row')).toContainText('Team A CI Key');
    expect(writes).toHaveLength(0);
  });

  test('filtered bulk edits and workspace changes keep permissions explicit', async ({ page }) => {
    const runs: Record<string, unknown>[] = [];
    await installMocks(page, { onDryRun: body => runs.push(body) });
    const base = buildOverview();
    await page.route('**/api/v1/access-center/overview', route => route.fulfill({ json: {
      ...base,
      github_accounts: [{ id: 'gh', account_id: 'gh', label: 'Ops QA', auth_kind: 'pat', scopes: [], orgs: [], status: 'verified' }],
    }}));
    await page.goto('/');
    await page.locator('.rail nav').getByRole('button', { name: '授权中心' }).click();
    await page.getByRole('button', { name: '新建密钥', exact: true }).click();
    const editor = page.locator('.ac-col--editor');
    await editor.getByLabel('密钥名称').fill('scoped');
    await editor.getByRole('tab', { name: /资源权限/ }).click();
    await expect(editor.getByLabel('批量设置角色预设')).toBeDisabled();
    await editor.getByPlaceholder('搜索资源…').fill('prod');
    await editor.getByRole('button', { name: /全选/ }).click();
    await editor.getByLabel('批量设置角色预设').selectOption('full');
    await editor.getByPlaceholder('搜索资源…').clear();
    await expect(editor.getByLabel('主机 prod-eu-1 角色预设')).toHaveValue('full');
    await expect(editor.getByLabel(/edge-us-2/)).not.toBeChecked();
    await editor.getByLabel(/edge-us-2/).check();
    await expect(editor.getByLabel('主机 edge-us-2 角色预设')).toHaveValue('readonly');
    await editor.getByRole('tab', { name: /云账户/ }).click();
    await editor.getByRole('checkbox', { name: /Cloudflare Main/ }).check();
    const cloud = editor.getByLabel('云账户 Cloudflare Main 权限预设');
    await expect(cloud).toHaveValue('read');
    await cloud.selectOption('custom');
    await editor.getByLabel(/允许读取/).uncheck();
    await editor.getByLabel(/允许写入/).check();
    await expect(editor.getByLabel(/允许读取/)).toBeChecked();
    await expect(editor.getByLabel(/允许读取/)).toBeDisabled();
    await editor.getByRole('tab', { name: /GitHub/ }).click();
    await editor.getByRole('checkbox', { name: /Ops QA/ }).check();
    await expect(editor.getByLabel('GitHub 账户 Ops QA 权限预设')).toHaveValue('read');
    await editor.getByRole('tab', { name: '基本设置' }).click();
    await editor.getByLabel('绑定工作空间').selectOption('ws-team-a');
    await editor.getByRole('tab', { name: /预览与模拟/ }).click();
    await editor.getByRole('button', { name: '运行权限模拟' }).click();
    await expect.poll(() => runs.length).toBe(1);
    expect(runs[0].draft).toMatchObject({
      workspace_id: 'ws-team-a', host_ids: [], host_roles: {}, host_tags: [], github_grants: [], cloud_grants: [],
    });
  });

  test('service identities link to scoped keys and GitHub grants honor binding ceilings', async ({ page }) => {
    await installMocks(page);
    const github = { auth_kind: 'pat', scopes: [], orgs: [], status: 'verified' };
    await page.route('**/api/v1/access-center/overview', route => route.fulfill({ json: {
      ...buildOverview(),
      github_accounts: [
        { ...github, id: 'hidden', account_id: 'hidden', label: 'Other tenant', visible_in_workspaces: [] },
        { ...github, id: 'bound', account_id: 'bound', label: 'Team A Reader',
          visible_in_workspaces: [{ workspace_id: 'ws-team-a', allow_write: false, allow_delete: false }] },
      ],
    }}));
    await page.goto('/');
    await page.locator('.rail nav').getByRole('button', { name: '授权中心' }).click();
    await page.getByRole('tab', { name: '服务账户' }).click();
    await page.getByLabel('服务账户工作空间').selectOption('ws-team-a');
    await expect(page.locator('.iam-services')).toContainText('Default Service');
    await page.locator('.iam-services').getByRole('button', { name: /Team A CI Key/ }).click();
    const editor = page.locator('.ac-col--editor');
    await expect(editor.getByLabel('密钥名称')).toHaveValue('Team A CI Key');
    await editor.getByRole('tab', { name: /资源权限/ }).click();
    await editor.getByRole('tab', { name: /GitHub/ }).click();
    await expect(editor).not.toContainText('Other tenant');
    await editor.getByRole('checkbox', { name: /Team A Reader/ }).check();
    const preset = editor.getByLabel('GitHub 账户 Team A Reader 权限预设');
    await expect(preset.locator('option[value=read_write]')).toBeDisabled();
    await expect(preset.locator('option[value=delete_approval]')).toBeDisabled();
    await preset.selectOption('custom');
    await expect(editor.getByLabel(/允许写入/)).toBeDisabled();
    await expect(editor.getByLabel(/DELETE 策略/)).toBeDisabled();
  });

  test('a successful issuance followed by a failed refresh retries only the overview', async ({ page }) => {
    const methods: string[] = [];
    const opts: MockOpts = { empty: true, onSave: method => { methods.push(method); opts.errorMode = true; } };
    await installMocks(page, opts);
    await page.goto('/');
    await page.locator('.rail nav').getByRole('button', { name: '授权中心' }).click();
    await page.getByRole('button', { name: '新建密钥', exact: true }).click();
    await page.getByLabel('密钥名称').fill('Claude Automation');
    await expect(page.getByRole('button', { name: '创建并签发密钥' })).toBeDisabled();
    await expect(page.getByRole('radio', { name: /仅手动解锁时运行/ })).toHaveAttribute('aria-checked', 'true');
    await page.getByRole('button', { name: '选择资源', exact: true }).click();
    await page.getByLabel(/prod-eu-1/).check();
    await page.getByRole('button', { name: '创建并签发密钥' }).click();
    const detail = page.locator('.ac-col--editor');
    await expect(detail.getByRole('alert')).toContainText('Mock overview failure');
    await expect(detail.getByRole('button', { name: '创建并签发密钥' })).toHaveCount(0);
    await expect(detail.getByRole('button', { name: '保存更改' })).toBeDisabled();
    opts.empty = false;
    opts.errorMode = false;
    await detail.getByRole('button', { name: /重试/ }).click();
    await expect(detail.locator('.ac-key-status')).toHaveText('有效');
    expect(methods).toEqual(['POST']);
  });

  test('long English names, pagination and filter reset on a narrow viewport', async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('aegis_locale', 'en'));
    await installMocks(page);
    const sample = buildOverview();
    const keys = Array.from({ length: 25 }, (_, i) => ({
      ...sample.keys[0], id: 'test-' + i, name: 'Client' + i + '-'+ 'x'.repeat(80), workspace_name: 'project-'.repeat(10),
    }));
    await page.route('**/api/v1/access-center/overview', route => route.fulfill({ json: { ...sample, keys }}));
    await page.goto('/');
    await page.locator('.rail nav').getByRole('button', { name: 'Access Center' }).click();
    const rows = page.locator('.ac-key-row');
    await expect(rows).toHaveCount(12);
    await page.setViewportSize({width: 320, height: 844});
    await page.getByRole('button', { name: 'Next page' }).click();
    await expect(rows.first()).toContainText('Client12-');
    const directory = page.locator('.ac-col--list');
    await directory.getByPlaceholder(/Search keys/).fill('Client0-');
    await expect(rows).toHaveCount(1);
    expect(await directory.evaluate(node => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1);
    await rows.first().click();
    const editor = page.locator('.ac-col--editor');
    await expect(editor.getByRole('heading', { name: /Client0-/ })).toBeVisible();
    expect(await editor.evaluate(node => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1);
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
