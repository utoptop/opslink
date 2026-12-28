import { test, expect, type Page, type Route } from '@playwright/test';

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
    notes: 'Secondary edge node',
    connected: false,
    active_channels: 0,
    created_at: '2026-01-02T00:00:00Z',
    updated_at: '2026-01-02T00:00:00Z',
    known_host: null,
  },
];

interface MockTracker {
  resealCalls: Array<Record<string, unknown>>;
  approvalCalls: Array<{ method: string; path: string }>;
  mkdirCalls: Array<Record<string, unknown>>;
  nativeDialogs: string[];
}

async function installFullMocks(page: Page, tracker: MockTracker) {
  page.on('dialog', (d) => {
    tracker.nativeDialogs.push(`${d.type()}: ${d.message()}`);
    void d.dismiss();
  });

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
    if (p === '/auth/users') {
      return fulfillJson(route, [
        { username: 'kiran', role: 'admin', mfa: true, disabled: false },
      ]);
    }
    if (p === '/auth/methods') {
      return fulfillJson(route, { totp: true, linked: [], providers: { google: false, github: false } });
    }
    if (p === '/auth/recovery') {
      return fulfillJson(route, { remaining: 8 });
    }
    if (p === '/auth/passkeys') return fulfillJson(route, []);
    if (p === '/auth/sessions') return fulfillJson(route, []);
    if (p === '/hosts') return fulfillJson(route, MOCK_HOSTS);
    if (p === '/snippets') return fulfillJson(route, []);

    // Monitor endpoints
    if (p === '/monitor/incidents') return fulfillJson(route, []);
    if (p === '/monitor/fleet') {
      return fulfillJson(route, {
        generated_at: new Date().toISOString(),
        window_seconds: 60,
        hosts: [
          {
            host_id: 'h-prod-1',
            host_name: 'prod-eu-1',
            hostname: '10.0.1.10',
            tags: ['prod'],
            connected: true,
            status: 'online',
            snapshot: {
              collected_at: new Date().toISOString(),
              cpu_percent: 24.5,
              load_1m: 0.42,
              load_5m: 0.35,
              load_15m: 0.28,
              mem_total_kb: 16777216,
              mem_used_kb: 6291456,
              mem_used_percent: 37.5,
              swap_total_kb: 0,
              swap_used_kb: 0,
              uptime_secs: 864000,
              rx_bytes_per_sec: 12400,
              tx_bytes_per_sec: 8300,
              disks: [{ mount: '/', used_percent: 42, used_gb: 42, total_gb: 100 }],
              containers: [],
            },
          },
        ],
      });
    }
    if (p.startsWith('/monitor/fleet/history')) {
      return fulfillJson(route, { points: [], hosts: [] });
    }
    if (p.startsWith('/monitor/')) return fulfillJson(route, []);

    // Access Center + client requests
    if (p === '/access-center/overview') {
      return fulfillJson(route, {
        version: '3.2.0',
        origin: 'http://127.0.0.1:4173',
        server_time: NOW,
        vault_unlocked: true,
        unattended: { configured: true, ready: true, reason: null },
        workspaces: [
          { id: 'personal', name: '个人空间', kind: 'personal', organization: 'Personal', groups: [] },
          { id: 'ws-team-a', name: '团队空间 A', kind: 'team', organization: 'OpsOrg', groups: [{ id: 'g-team-a', name: '生产组', project: 'core', environment: 'prod' }] },
        ],
        hosts: [
          {
            id: 'h-prod-1',
            name: 'prod-eu-1',
            hostname: '10.0.1.10',
            port: 22,
            username: 'root',
            tags: ['prod'],
            jump_host_id: null,
            workspace_ids: ['personal', 'ws-team-a'],
            workspace_groups: { personal: 'g-personal', 'ws-team-a': 'g-team-a' },
            known_host_algorithm: 'ssh-ed25519',
            known_host_fingerprint: 'SHA256:prodEu1VerifiedFingerprint',
            fingerprint_status: 'verified',
          },
        ],
        cloud_accounts: [
          {
            account_id: 'cf-team-1',
            name: 'Team Cloudflare',
            provider: 'cloudflare',
            region: '',
            provider_account_id: '0123456789abcdef0123456789abcdef',
            owner_ws: 'ws-team-a',
            owner_ws_name: '团队空间 A',
            visible_in_workspaces: [{ workspace_id: 'ws-team-a', shared: false, allow_write: true, group_id: 'g-team-a' }],
            enabled: true,
            status: 'ok',
            last_sync: NOW - 60,
            resource_count: 9,
          },
        ],
        tool_catalog: [
          { name: 'fleet_status', scope: 'read', category: 'status', uses_ssh: false, mutating: false, description: 'Fleet status' },
          { name: 'server_metrics', scope: 'read', category: 'host', uses_ssh: false, mutating: false, description: 'Host metrics' },
          { name: 'server_exec', scope: 'execute', category: 'host', uses_ssh: true, mutating: true, description: 'Run SSH command' },
        ],
        host_presets: {
          readonly: { label_zh: '只读监控', label_en: 'Read-only', tools: ['server_metrics'] },
          standard: { label_zh: '标准运维', label_en: 'Standard Ops', tools: ['server_metrics'] },
          full: { label_zh: '完整执行', label_en: 'Full Exec', tools: ['server_metrics', 'server_exec'] },
        },
        keys: [
          {
            kind: 'client',
            id: 'ck-ai-bot',
            name: 'Claude Automation',
            note: 'Unattended ops key',
            hint: 'olk_abcd1234',
            workspace_id: 'ws-team-a',
            workspace_name: '团队空间 A',
            service_id: null,
            service_name: null,
            run_mode: 'unattended',
            has_profile: true,
            status: 'active',
            disabled: false,
            revoked: null,
            created: NOW - 86400,
            expires: NOW + 86400 * 30,
            last_used: NOW - 60,
            version: 1,
            previous_until: null,
            previous_hint: null,
            turbo_until: null,
            direct: true,
            priority: 1,
            scopes: ['read', 'execute', 'cloud.read', 'cloud.write'],
            host_ids: ['h-prod-1'],
            host_tags: [],
            tools: [],
            actions: {},
            effective_tools: ['fleet_status', 'server_metrics', 'server_exec'],
            host_preset: 'full',
            host_roles: { 'h-prod-1': { preset: 'full', tools: [] } },
            host_grants: { 'h-prod-1': { ssh_status: 'active', result_status: 'active', fingerprint: 'SHA256:prodEu1VerifiedFingerprint', fingerprint_status: 'verified' } },
            cloud_scope_mode: 'explicit',
            cloud_grants: [{ account_id: 'cf-team-1', owner_ws: 'ws-team-a', permission_preset: 'write', allow_read: true, allow_write: true, allow_delete: 'approval', unattended_ready: true }],
            guardrails: { delete_cloud: 'approval', force_container: 'approval', dangerous_shell: 'deny' },
            workspace_permissions: [],
            workspace_group_ids: [],
            authorized_host_count: 1,
            authorized_cloud_count: 1,
          },
        ],
        requests: [
          {
            id: 'req-client-1',
            key_id: 'ck-ai-bot',
            key_name: 'Claude Automation',
            request_id: 'rq-1',
            host_id: 'h-prod-1',
            tool: 'server_container_action',
            mode: 'approval',
            svc: true,
            status: 'pending_approval',
            created: NOW - 120,
            arguments: { host_id: 'h-prod-1', container: 'nginx', action: 'restart' },
          },
        ],
      });
    }
    if (p === '/access-center/cloud-reseal' && req.method() === 'POST') {
      tracker.resealCalls.push(req.postDataJSON() as Record<string, unknown>);
      return fulfillJson(route, { ok: true, owner_ws: 'ws-team-a', account_id: 'cf-team-1', resealed: 1, skipped: [] });
    }
    if (p.startsWith('/clients/requests/') && req.method() === 'POST') {
      tracker.approvalCalls.push({ method: req.method(), path: p });
      return fulfillJson(route, { ok: true, status: 'approved' });
    }

    // Workspaces + plans + cloud rotate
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
            permissions: ['inventory.read', 'cloud.read', 'cloud.manage', 'cloud.sync', 'keys.manage', 'team.manage', 'plan.read', 'plan.approve'],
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
        permissions: ['inventory.read', 'cloud.read', 'cloud.manage', 'cloud.sync', 'keys.manage', 'team.manage', 'plan.read', 'plan.approve'],
        members: [{ username: 'kiran', role: 'owner', disabled: false, group_ids: [] }],
        roles: [{ name: 'owner', permissions: ['inventory.read', 'cloud.read', 'cloud.manage', 'keys.manage', 'changes.approve'] }],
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
    if (p === '/workspaces/ws-team-a/plans') {
      return fulfillJson(route, {
        items: [
          {
            id: 'plan-ws-1',
            version: '1',
            actor: 'kiran',
            action: 'dns.update',
            status: 'pending_approval',
            approvals: 0,
            required: 1,
            summary: 'Update A record for api.aosn.de',
            target: 'cf-team-1',
            created: NOW - 90,
          },
        ],
      });
    }
    if (p.startsWith('/workspaces/ws-team-a/plans/') && req.method() === 'POST') {
      tracker.approvalCalls.push({ method: req.method(), path: p });
      return fulfillJson(route, { ok: true, status: 'approved' });
    }
    if (p.startsWith('/workspaces/ws-team-a/cloud')) {
      if (req.method() === 'POST') {
        const body = req.postDataJSON() as Record<string, unknown>;
        if (body.action === 'rotate') {
          return fulfillJson(route, {
            id: 'cf-team-1',
            version: 2,
            affected_unattended_keys: [
              { key_kind: 'client', key_id: 'ck-ai-bot', name: 'Claude Automation', hint: 'olk_abcd', workspace_id: 'ws-team-a' },
            ],
          });
        }
        return fulfillJson(route, { ok: true });
      }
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

    // AI Admin & AI Copilot
    if (p === '/ai/providers') {
      return fulfillJson(route, [
        {
          id: 'prov-1',
          name: 'OpenAI Primary',
          provider_type: 'openai',
          base_url: 'https://api.openai.com/v1',
          model: 'gpt-4o',
          enabled: true,
          has_api_key: true,
          api_key_masked: 'sk-***1234',
          has_proxy: false,
          proxy_masked: null,
          max_tokens: 4096,
          temperature: 0.2,
          is_default: true,
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        },
      ]);
    }
    if (p === '/ai/settings') {
      return fulfillJson(route, { has_global_proxy: false, global_proxy_masked: null, updated_at: null });
    }
    if (p === '/ai/models') {
      return fulfillJson(route, {
        models: [
          {
            id: 'rm-1',
            provider_id: 'prov-1',
            model_id: 'gpt-4o',
            display_name: 'GPT-4o',
            description: 'Default chat model',
            context_window: 128000,
            max_output_tokens: 4096,
            capabilities: { vision: { state: 'supported', source: 'catalog' }, function_calling: { state: 'supported', source: 'catalog' } },
            enabled: true,
            priority: 1,
            is_default: true,
            starred: true,
            source: 'discovered',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ],
      });
    }
    if (p === '/ai/gateway/catalog') {
      return fulfillJson(route, {
        providers: [
          {
            id: 'openai',
            name: 'OpenAI',
            name_zh: 'OpenAI',
            tier: 1,
            protocol: 'openai',
            status: 'ga',
            default_base_url: 'https://api.openai.com/v1',
            requires_api_key: true,
            requires_lan_allowlist: false,
            supports_image_generation: true,
            supports_custom_headers: true,
            icon: 'openai',
            sample_models: ['gpt-4o'],
          },
        ],
        capabilities: ['vision', 'function_calling', 'reasoning'],
        scenarios: [{ id: 'default', zh: '默认对话', en: 'Default Chat' }],
        strategies: ['priority', 'round_robin', 'cost'],
      });
    }
    if (p.startsWith('/ai/usage')) {
      return fulfillJson(route, {
        total_requests: 12,
        total_input_tokens: 10000,
        total_output_tokens: 4200,
        total_cost_usd: 0.42,
        by_provider: [],
        by_model: [],
        by_day: [],
      });
    }
    if (p === '/ai/admin/overview') {
      return fulfillJson(route, {
        version: '3.2.0',
        providers: [
          {
            id: 'prov-1',
            name: 'OpenAI Primary',
            provider_type: 'openai',
            base_url: 'https://api.openai.com/v1',
            model: 'gpt-4o',
            enabled: true,
            is_default: true,
            has_api_key: true,
            api_key_masked: 'sk-***1234',
            models: [{ id: 'gpt-4o', name: 'gpt-4o', enabled: true }],
          },
        ],
        routing: { strategy: 'priority', providers: ['prov-1'], inspection: true },
        budget: { daily_usd: 10, monthly_usd: 200, spent_today_usd: 1.2, spent_month_usd: 15.4 },
        usage: { total_requests: 12, total_input_tokens: 10000, total_output_tokens: 4200, total_cost_usd: 0.42, by_provider: [], by_day: [] },
      });
    }
    if (p === '/ai/sessions') return fulfillJson(route, []);
    if (p === '/ai/proposals') {
      return fulfillJson(route, [
        {
          id: 'prop-ai-1',
          session_id: 'sess-1',
          host_id: 'h-prod-1',
          title: 'Reload nginx configuration',
          action_kind: 'exec',
          command: 'systemctl reload nginx',
          reason: 'Reload nginx after TLS renewal',
          risk_level: 'medium',
          status: 'pending',
          created_at: new Date((NOW - 60) * 1000).toISOString(),
        },
      ]);
    }
    if (p.startsWith('/ai/proposals/') && req.method() === 'POST') {
      tracker.approvalCalls.push({ method: req.method(), path: p });
      return route.fulfill({ status: 200, contentType: 'text/event-stream', body: 'data: {"type":"done","ok":true}\n\n' });
    }
    if (p === '/ai/audit') return fulfillJson(route, []);
    if (p === '/ai/copilot/status') {
      return fulfillJson(route, {
        authorized_tools_count: 10,
        hosts: [{ host_id: 'h-prod-1', host_name: 'prod-eu-1', ssh_connected: true, permission_mode: 'l1' }],
      });
    }
    if (p === '/ai/routing' || p === '/ai/routes') {
      return fulfillJson(route, { policy: { strategy: 'priority', providers: ['prov-1'], inspection: true }, stats: [] });
    }
    if (p === '/ai/runs') {
      return fulfillJson(route, { sessions: [] });
    }
    if (p.startsWith('/ai/fleet')) {
      return fulfillJson(route, {
        generated_at: new Date().toISOString(),
        total_hosts: 1,
        online_hosts: 1,
        avg_cpu_percent: 24.5,
        max_cpu_percent: 24.5,
        mem_used_percent: 37.5,
        used_mem_kb: 6291456,
        total_mem_kb: 16777216,
        max_disk_percent: 42,
        containers_running: 3,
        containers_total: 3,
        alerts: [],
        hosts: [],
      });
    }
    if (p === '/ai/tasks') return fulfillJson(route, []);

    // Ops & reviews
    if (p === '/ops/status' || p === '/ops/live') {
      return fulfillJson(route, { interval: 20, hosts: [] });
    }
    if (p === '/ops/reviews') {
      return fulfillJson(route, [
        {
          id: 'rev-ops-1',
          title: 'Prune dangling docker images on prod-eu-1',
          host: 'prod-eu-1',
          kind: 'maintenance',
          risk: 'medium',
          details: 'Frees 4.2 GiB disk space',
          decision: '',
        },
      ]);
    }
    if (p === '/ops/reviews' && req.method() === 'POST') {
      tracker.approvalCalls.push({ method: req.method(), path: p });
      return fulfillJson(route, { ok: true });
    }
    if (p === '/ops/history') return fulfillJson(route, []);
    if (p === '/ops/schedules') return fulfillJson(route, []);

    // Projects & Compose
    if (p === '/projects') return fulfillJson(route, { keys: [], releases: [] });
    if (p === '/projects/catalog') return fulfillJson(route, { projects: [], environments: [], services: [] });
    if (p === '/projects/sources') return fulfillJson(route, []);
    if (p === '/projects/credentials') return fulfillJson(route, []);
    if (p === '/projects/deployments') return fulfillJson(route, []);
    if (p.startsWith('/compose')) return fulfillJson(route, { projects: [], items: [] });

    // SFTP
    if (p.includes('/sftp/list')) {
      return fulfillJson(route, {
        cwd: '/srv/app',
        entries: [
          {
            name: 'docker-compose.yml',
            path: '/srv/app/docker-compose.yml',
            kind: 'file',
            size: 1240,
            permissions: '-rw-r--r--',
            permissions_octal: '0644',
            modified_at: new Date((NOW - 100) * 1000).toISOString(),
          },
          {
            name: 'logs',
            path: '/srv/app/logs',
            kind: 'directory',
            size: 4096,
            permissions: 'drwxr-xr-x',
            permissions_octal: '0755',
            modified_at: new Date((NOW - 200) * 1000).toISOString(),
          },
        ],
      });
    }
    if (p.includes('/sftp/mkdir') && req.method() === 'POST') {
      tracker.mkdirCalls.push(req.postDataJSON() as Record<string, unknown>);
      return fulfillJson(route, { ok: true });
    }

    return fulfillJson(route, {});
  });
}

test.describe('OpsLink 3.2.0 Comprehensive Verification', () => {
  test('1) CSS collision stress test: AI Admin <-> Access Center alternating navigation', async ({ page }) => {
    const tracker: MockTracker = { resealCalls: [], approvalCalls: [], mkdirCalls: [], nativeDialogs: [] };
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(String(e)));

    await page.setViewportSize({ width: 1366, height: 860 });
    await page.addInitScript(() => {
      localStorage.setItem('aegis_locale', 'zh');
      localStorage.setItem('aegis_theme', 'obsidian');
    });
    await installFullMocks(page, tracker);

    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();

    // Open AI Admin -> open Add Provider modal & expand details to verify .aia-grid 2-column form layout & zero .ac-* leakage
    await page.locator('aside.rail nav button', { hasText: 'AI 管理中心' }).click();
    await expect(page.locator('.ai-center')).toBeVisible();
    const aiAcCount = await page.locator('.ai-center [class*="ac-"]').count();
    expect(aiAcCount).toBe(0);
    await page.locator('.ai-center').getByRole('button', { name: /添加服务/ }).click();
    await expect(page.locator('.ui-modal')).toBeVisible();
    // Pick OpenAI vendor if vendor picker is shown first, then expand details for .aia-grid
    const openaiPick = page.locator('.ui-modal button', { hasText: 'OpenAI' }).first();
    if (await openaiPick.isVisible()) await openaiPick.click();
    await page.locator('.ui-modal summary', { hasText: '请求头与连接限制' }).click();
    await expect(page.locator('.ui-modal .aia-grid').first()).toBeVisible();
    const aiaGridCols = await page.locator('.ui-modal .aia-grid').first().evaluate((el) => getComputedStyle(el).gridTemplateColumns.trim().split(/\s+/).length);
    expect(aiaGridCols).toBe(2);
    await page.keyboard.press('Escape');
    await expect(page.locator('.ui-modal')).toHaveCount(0);

    // Access Center loads only the directory until a key is selected.
    await page.locator('aside.rail nav button', { hasText: '授权中心' }).click();
    const checkDirectory = async () => {
      const view = page.locator('.ac-shell');
      await expect(view.getByRole('heading', { name: '授权中心', exact: true })).toHaveCount(1);
      await expect(view.locator('.ac-col--list')).toBeVisible();
      await expect(view.locator('.ac-col--editor')).toHaveCount(0);
      await expect(view.locator('.ac-col--preview')).toHaveCount(0);
      await expect(view.locator('.aia-grid')).toHaveCount(0);
      const list = view.locator('.ac-key-table');
      await expect(list).toBeVisible();
      expect(await list.evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
      await view.locator('.ac-key-row').first().click();
      await expect(view.locator('.ac-col--list')).toBeHidden();
      await expect(view.locator('.ac-col--editor .ac-form-grid').first()).toBeVisible();
      expect(await view.locator('.ac-form-grid').first().evaluate(el => getComputedStyle(el).gridTemplateColumns.split(' ').length)).toBe(2);
    };
    await checkDirectory();

    // Return to AI Admin -> verify .aia-grid is STILL 2-column after Access Center CSS loaded
    await page.locator('aside.rail nav button', { hasText: 'AI 管理中心' }).click();
    await expect(page.locator('.ai-center')).toBeVisible();
    await page.locator('.ai-center').getByRole('button', { name: /添加服务/ }).click();
    await expect(page.locator('.ui-modal')).toBeVisible();
    const openaiPick2 = page.locator('.ui-modal button', { hasText: 'OpenAI' }).first();
    if (await openaiPick2.isVisible()) await openaiPick2.click();
    await page.locator('.ui-modal summary', { hasText: '请求头与连接限制' }).click();
    await expect(page.locator('.ui-modal .aia-grid').first()).toBeVisible();
    const aiaGridColsAfter = await page.locator('.ui-modal .aia-grid').first().evaluate((el) => getComputedStyle(el).gridTemplateColumns.trim().split(/\s+/).length);
    expect(aiaGridColsAfter).toBe(2);
    await page.keyboard.press('Escape');
    const aiOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(aiOverflow).toBeLessThanOrEqual(1);

    // Back to Access Center once more -> verify the directory and editor layout again
    await page.locator('aside.rail nav button', { hasText: '授权中心' }).click();
    await expect(page.locator('.ac-shell')).toBeVisible();
    await checkDirectory();

    expect(tracker.nativeDialogs).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('2) Navigation unification, Projects+Compose merge, Terminal <-> Workspaces session continuity, and Cloud rotation one-click reseal', async ({ page }) => {
    const tracker: MockTracker = { resealCalls: [], approvalCalls: [], mkdirCalls: [], nativeDialogs: [] };
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(String(e)));

    await page.setViewportSize({ width: 1366, height: 860 });
    await page.addInitScript(() => {
      localStorage.setItem('aegis_locale', 'zh');
      localStorage.setItem('aegis_theme', 'obsidian');
    });
    await installFullMocks(page, tracker);

    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();

    // Sidebar has NO top-level Compose button, HAS 审批中心 & 工作空间 & 项目与部署
    const rail = page.locator('aside.rail');
    await expect(rail.locator('nav button', { hasText: /^Compose$/ })).toHaveCount(0);
    await expect(rail.locator('nav button', { hasText: '项目与部署' })).toBeVisible();
    await expect(rail.locator('nav button', { hasText: '工作空间' })).toBeVisible();
    await expect(rail.locator('nav button', { hasText: '审批中心' })).toBeVisible();
    await expect(rail.locator('nav button', { hasText: '授权中心' })).toBeVisible();

    // GitHub account management is independent of project deployment.
    await rail.locator('nav button', { hasText: '项目与部署' }).click();
    const projNav = page.locator('.proj-tabs nav');
    await expect(projNav.getByRole('button', { name: '项目', exact: true })).toBeVisible();
    await expect(projNav.getByRole('button', { name: 'Compose', exact: true })).toBeVisible();
    await expect(projNav.getByRole('button', { name: 'Git 来源', exact: true })).toHaveCount(0);
    await expect(rail.getByRole('button', { name: 'GitHub', exact: true })).toBeVisible();
    await expect(projNav.getByRole('button', { name: '发布历史', exact: true })).toBeVisible();
    await expect(projNav.getByRole('button', { name: '部署凭据', exact: true })).toBeVisible();

    // Verify 账号与安全 has NO clients/授权中心 tab
    await rail.locator('nav button', { hasText: '账号与安全' }).click();
    const idNav = page.locator('nav.identity-nav');
    await expect(idNav).toBeVisible();
    await expect(idNav).toContainText('登录与恢复');
    await expect(idNav).toContainText('团队成员');
    await expect(idNav).toContainText('AI 权限');
    await expect(idNav).not.toContainText('授权中心');

    // Open QuickSwitch (Ctrl+K / Meta+J) -> verify only 1 授权中心 entry
    await page.keyboard.press('Control+j');
    const switchDialog = page.locator('.switch-dialog');
    await expect(switchDialog).toBeVisible();
    await switchDialog.locator('input').fill('授权中心');
    await expect(switchDialog.locator('button', { hasText: '授权中心' })).toHaveCount(1);
    await page.keyboard.press('Escape');

    // Open a real SSH terminal tab via Sidebar's connected host quick entry, then switch to Workspaces & back
    await rail.locator('button', { hasText: 'prod-eu-1' }).click();
    await expect(page.locator('.term-tab-list')).toBeVisible();
    await expect(page.locator('.term-tab-list')).toContainText('prod-eu-1');
    const initialTabCount = await page.locator('.term-tab-list > *').count();
    expect(initialTabCount).toBeGreaterThanOrEqual(1);

    // Switch to Workspaces: MUST NOT prompt, MUST remain embedded with main rail & workbar, zero duplicate H1
    await rail.locator('nav button', { hasText: '工作空间' }).click();
    await expect(page.locator('.ws.ws-embedded')).toBeVisible();
    await expect(page.locator('aside.rail')).toBeVisible();
    await expect(page.locator('header.workbar')).toBeVisible();
    await expect(page.locator('.ws.ws-embedded h1')).toHaveCount(0);
    await expect(page.locator('.ws-embedded-bar select')).toBeVisible();

    // Switch back to Terminal: terminal tab MUST still be mounted!
    await rail.locator('nav button', { hasText: '终端' }).click();
    await expect(page.locator('.term-tab-list > *')).toHaveCount(initialTabCount);

    // Cloud credential rotation -> one-click unattended reseal flow
    await rail.locator('nav button', { hasText: '工作空间' }).click();
    await page.locator('.ws-embedded-nav button', { hasText: '云账户' }).click();
    await expect(page.locator('.ws-wrap')).toContainText('Team Cloudflare');
    await page.getByRole('button', { name: '更新凭据' }).click();
    const rotateModal = page.locator('.ui-modal');
    await expect(rotateModal).toBeVisible();
    await rotateModal.locator('input[name="token"]').fill('cf-new-secret-token-320');
    await rotateModal.getByRole('button', { name: '确认' }).click();

    // Reseal banner MUST appear with both action buttons
    const banner = page.locator('.ws-reseal-banner');
    await expect(banner).toBeVisible();
    await expect(banner).toContainText('Claude Automation');
    await expect(banner.getByRole('button', { name: '前往授权中心复核' })).toBeVisible();
    await banner.getByRole('button', { name: '一键重新签发后台托付' }).click();
    await expect.poll(() => tracker.resealCalls.length).toBe(1);
    expect(tracker.resealCalls[0]).toEqual({ owner_ws: 'ws-team-a', account_id: 'cf-team-1' });

    expect(tracker.nativeDialogs).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('3) Unified Approval Center aggregates all 4 sources with badge & ConfirmModal', async ({ page }) => {
    const tracker: MockTracker = { resealCalls: [], approvalCalls: [], mkdirCalls: [], nativeDialogs: [] };
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(String(e)));

    await page.setViewportSize({ width: 1366, height: 860 });
    await page.addInitScript(() => {
      localStorage.setItem('aegis_locale', 'zh');
      localStorage.setItem('aegis_theme', 'obsidian');
    });
    await installFullMocks(page, tracker);

    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();

    // Pending badge count on Sidebar should show 4 (1 client + 1 workspace plan + 1 AI proposal + 1 ops review)
    const approvalNav = page.locator('aside.rail nav button', { hasText: '审批中心' });
    await expect(approvalNav).toContainText('4');
    await approvalNav.click();

    const shell = page.locator('.appr-shell');
    await expect(shell).toBeVisible();
    await expect(shell).toContainText('Claude Automation · server_container_action');
    await expect(shell).toContainText('Update A record for api.aosn.de');
    await expect(shell).toContainText('Reload nginx configuration');
    await expect(shell).toContainText('Prune dangling docker images on prod-eu-1');
    await expect(shell).not.toContainText('undefined');

    // Approve first item -> ConfirmModal opens with impact scope -> confirm triggers POST
    await shell.getByRole('button', { name: /批准/ }).first().click();
    const modal = page.locator('.ui-modal');
    await expect(modal).toBeVisible();
    await modal.getByRole('button', { name: /确认|批准/ }).click();
    await expect.poll(() => tracker.approvalCalls.length).toBe(1);

    expect(tracker.nativeDialogs).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('4) Mobile 375px & Desktop 1280px+ across core pages (SFTP, Access Center, Workspaces, AI Copilot, Monitor) in obsidian & daylight themes', async ({ page }) => {
    const tracker: MockTracker = { resealCalls: [], approvalCalls: [], mkdirCalls: [], nativeDialogs: [] };
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(String(e)));

    await page.addInitScript(() => {
      localStorage.setItem('aegis_locale', 'zh');
      localStorage.setItem('aegis_theme', 'daylight');
    });
    await installFullMocks(page, tracker);

    // --- Mobile 375px in daylight theme ---
    await page.setViewportSize({ width: 375, height: 812 });
    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();

    // Verify daylight semantic contrast tokens are active
    const daylightCheck = await page.evaluate(() => {
      const cs = getComputedStyle(document.documentElement);
      return {
        theme: document.documentElement.dataset.theme,
        canvas: cs.getPropertyValue('--bg-canvas').trim(),
        text: cs.getPropertyValue('--text-primary').trim(),
        warningSoft: cs.getPropertyValue('--color-warning-soft').trim(),
        successSoft: cs.getPropertyValue('--color-success-soft').trim(),
        dangerSoft: cs.getPropertyValue('--color-danger-soft').trim(),
        bgCode: cs.getPropertyValue('--bg-code').trim(),
        textCode: cs.getPropertyValue('--text-code').trim(),
      };
    });
    expect(daylightCheck.theme).toBe('daylight');
    expect(daylightCheck.canvas).not.toBe('');
    expect(daylightCheck.text).not.toBe('');
    expect(daylightCheck.warningSoft).not.toBe('');
    expect(daylightCheck.successSoft).not.toBe('');
    expect(daylightCheck.dangerSoft).not.toBe('');
    expect(daylightCheck.bgCode).not.toBe('');
    expect(daylightCheck.textCode).not.toBe('');

    const navMobile = async (label: string) => {
      await page.locator('header.workbar button').first().click();
      await expect(page.locator('aside.rail')).toBeVisible();
      await page.locator('aside.rail nav button', { hasText: label }).click();
      await page.waitForTimeout(250);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `Mobile 375px horizontal overflow on "${label}"`).toBeLessThanOrEqual(1);
    };

    // Check SFTP at 375px: single-pane switcher visible, zero overflow, New Folder opens ui-modal (not native prompt!)
    await navMobile('文件');
    await expect(page.locator('[role="tablist"][aria-label="SFTP 窗格切换"]')).toBeVisible();
    const newDirBtn = page.locator('button[title="新建文件夹"], button[aria-label="新建文件夹"]').first();
    if (await newDirBtn.isVisible()) {
      await newDirBtn.click();
      await expect(page.locator('.ui-modal')).toBeVisible();
      await page.locator('.ui-modal input').fill('release-320');
      await page.locator('.ui-modal button[type="submit"], .ui-modal .ui-btn--primary').first().click();
      await expect.poll(() => tracker.mkdirCalls.length).toBe(1);
    }

    await navMobile('监控');
    await navMobile('AI Copilot');
    await navMobile('工作空间');
    await navMobile('审批中心');
    await navMobile('授权中心');

    // --- Desktop 1280px+ in both daylight and obsidian ---
    await page.setViewportSize({ width: 1366, height: 860 });
    await page.waitForTimeout(200);
    for (const label of ['监控', '文件', 'AI Copilot', '工作空间', '审批中心', '授权中心', 'AI 管理中心']) {
      await page.locator('aside.rail nav button', { hasText: label }).click();
      await page.waitForTimeout(200);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `Desktop 1366px horizontal overflow on "${label}"`).toBeLessThanOrEqual(1);
    }

    // Switch to obsidian and verify theme tokens switch cleanly
    await page.locator('.workbar button[title="主题风格"]').click();
    await page.getByRole('button', { name: /石墨薄荷/ }).click();
    const obsidianCheck = await page.evaluate(() => ({
      theme: document.documentElement.dataset.theme,
      canvas: getComputedStyle(document.documentElement).getPropertyValue('--bg-canvas').trim(),
    }));
    expect(obsidianCheck.theme).toBe('obsidian');
    expect(obsidianCheck.canvas).not.toBe(daylightCheck.canvas);

    expect(tracker.nativeDialogs).toEqual([]);
    expect(pageErrors).toEqual([]);
  });
});

test('Control navigation · account favorites, bilingual commands, recent pages and mobile focus', async ({ page }, info) => {
  const tracker: MockTracker = { resealCalls: [], approvalCalls: [], mkdirCalls: [], nativeDialogs: [] };
  await installFullMocks(page, tracker);
  await page.setViewportSize({ width: 1366, height: 860 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.addInitScript(() => localStorage.setItem('aegis_locale', 'en'));
  await page.goto('/');
  const nav = page.getByRole('navigation', { name: 'Main navigation' });
  await expect(nav.getByRole('group')).toHaveCount(7);
  const groups = ['Overview', 'Infrastructure', 'Integrations', 'AI & MCP', 'Operations', 'Security', 'Settings'];
  for (const name of groups) await expect(nav.getByRole('group', { name, exact: true })).toHaveCount(1);
  await nav.getByRole('button', { name: 'Hosts', exact: true }).click();
  await expect(page.locator('.workbar-trail')).toContainText('Infrastructure');
  await expect(page.locator('.library')).toBeVisible();
  await page.getByRole('button', { name: 'Add page to favorites' }).click();
  await expect(page.locator('.page-favorite')).toHaveAttribute('aria-pressed', 'true');
  await page.screenshot({ path: info.outputPath('infrastructure.png'), animations: 'disabled' });
  await nav.getByRole('button', { name: 'Monitoring', exact: true }).click();
  await page.reload();
  await expect(nav).toBeVisible();
  await nav.getByRole('button', { name: 'Identity', exact: true }).click();
  await page.keyboard.press('Control+j');
  const dialog = page.getByRole('dialog', { name: 'Quick switch' });
  const results = dialog.getByRole('option');
  await expect(results.first()).toContainText('Hosts');
  await expect(results.nth(1)).toContainText('Monitoring');
  await dialog.getByRole('combobox').fill('授权中心');
  await expect(results).toHaveCount(1);
  await expect(results).toContainText('Access Center');
  await page.keyboard.press('Enter');
  await expect(page.locator('.ac-shell')).toBeVisible();
  await expect(nav.locator('[aria-current=page]')).toHaveAccessibleName('Access Center');
  await page.setViewportSize({ width: 375, height: 812 });
  const toggle = page.locator('header.workbar button[aria-keyshortcuts="Alt+B"]');
  await toggle.click();
  await expect(nav.locator('[aria-current=page]')).toBeFocused();
  await expect(nav.getByRole('button', { name: 'AI Admin', exact: true })).toBeInViewport();
  await page.screenshot({ path: info.outputPath('mobile-navigation.png'), animations: 'disabled' });
  await page.keyboard.press('Escape');
  await expect(nav).toHaveCount(0);
  await expect(toggle).toBeFocused();
  expect(await page.locator('header.workbar').evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
  expect(tracker.nativeDialogs).toEqual([]);
});
