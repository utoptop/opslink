import { test, expect, type Page } from '@playwright/test';

const NOW = Math.floor(Date.now() / 1000);

async function installCommonMocks(page: Page) {
  await page.addInitScript(() => {
    localStorage.setItem('aegis.locale', 'zh');
    localStorage.setItem('aegis.theme', 'obsidian');
  });

  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();

    if (path === '/api/v1/auth/status') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          initialized: true,
          managed: true,
          authenticated: true,
          vault_unlocked: true,
          username: 'admin',
          role: 'admin',
          seconds_until_auto_lock: 1800,
        }),
      });
    }
    if (path === '/api/v1/hosts') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'h-1',
            name: 'prod-node-1',
            hostname: '10.0.0.10',
            port: 22,
            username: 'ops',
            auth_type: 'private_key',
            has_password: false,
            has_private_key: true,
            has_passphrase: false,
            jump_host_id: null,
            tags: ['prod'],
            notes: '',
            connected: false,
            active_channels: 0,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ]),
      });
    }
    if (path === '/api/v1/snippets' || path === '/api/v1/monitor/incidents' || path === '/api/v1/ai/proposals') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: '[]' });
    }
    if (path === '/api/v1/monitor/fleet') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ hosts: [] }) });
    }
    if (path === '/api/v1/auth/users') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([{ username: 'admin', role: 'admin', mfa: true, disabled: false }]),
      });
    }
    if (path === '/api/v1/auth/methods') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ totp: true, linked: [], providers: { google: false, github: false } }),
      });
    }
    if (path === '/api/v1/ops/reviews') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [] }) });
    }
    if (path === '/api/v1/workspaces/plans') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [] }) });
    }
    if (path === '/api/v1/access-center/overview') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          version: '3.4.0',
          origin: 'https://ops.example.com',
          server_time: NOW,
          vault_unlocked: true,
          unattended: { configured: true, ready: true, reason: null },
          oauth: {
            issuer: 'https://ops.example.com',
            public_url_configured: true,
            public_url_is_https: true,
            mcp_path: '/mcp',
            legacy_mcp_path: '/api/v1/client/mcp',
            authorization_path: '/oauth/authorize',
            token_path: '/oauth/token',
            registration_path: '/oauth/register',
            revocation_path: '/oauth/revoke',
            protected_resource_metadata_path: '/.well-known/oauth-protected-resource/mcp',
            authorization_server_metadata_path: '/.well-known/oauth-authorization-server',
            active_sessions_count: 1,
            clients: [
              {
                client_id: 'omc_antigravity_001',
                client_name: 'Antigravity IDE',
                brand: 'antigravity',
                redirect_uris: ['antigravity://oauth/callback'],
                token_endpoint_auth_method: 'none',
                registration_source: 'dcr',
                client_uri: '',
                scope: 'mcp:tools',
                created_at: NOW - 3600,
                last_used_at: NOW - 30,
                active_sessions: 1,
                linked_keys: 1,
              },
            ],
          },
          workspaces: [{ id: 'personal', name: 'Personal', kind: 'personal', organization: '', groups: [] }],
          hosts: [
            {
              id: 'h-1',
              name: 'prod-node-1',
              hostname: '10.0.0.10',
              port: 22,
              username: 'ops',
              tags: ['prod'],
              jump_host_id: null,
              workspace_ids: ['personal'],
              workspace_groups: { personal: 'default' },
              known_host_algorithm: 'ssh-ed25519',
              known_host_fingerprint: 'SHA256:verifiedFp12345678',
              fingerprint_status: 'verified',
            },
          ],
          cloud_accounts: [],
          github_accounts: [],
          tool_catalog: [
            { name: 'hosts_list', scope: '', category: 'host', uses_ssh: false, mutating: false, description: 'List hosts' },
          ],
          host_presets: {
            readonly: { label_zh: '只读监控', label_en: 'Read-only', tools: ['hosts_list'] },
            standard: { label_zh: '标准运维', label_en: 'Standard Ops', tools: ['hosts_list'] },
            full: { label_zh: '完整执行', label_en: 'Full Execution', tools: ['hosts_list'] },
          },
          keys: [
            {
              kind: 'client',
              id: 'k-oauth-1',
              name: 'Antigravity IDE · MCP',
              note: 'OAuth 2.1',
              hint: 'olk_ag12',
              oauth: {
                client_id: 'omc_antigravity_001',
                client_name: 'Antigravity IDE',
                brand: 'antigravity',
                active_sessions: 1,
                last_used_at: NOW - 30,
              },
              workspace_id: 'personal',
              workspace_name: 'Personal',
              service_id: null,
              service_name: null,
              run_mode: 'unattended',
              has_profile: true,
              status: 'active',
              disabled: false,
              revoked: null,
              created: NOW - 3600,
              expires: NOW + 86400 * 90,
              last_used: NOW - 30,
              version: 1,
              previous_until: null,
              previous_hint: null,
              turbo_until: null,
              direct: true,
              priority: 1,
              scopes: ['monitor'],
              host_ids: ['h-1'],
              host_tags: [],
              tools: [],
              actions: {},
              effective_tools: ['hosts_list'],
              host_preset: 'readonly',
              host_roles: { 'h-1': { preset: 'readonly', tools: [] } },
              host_grants: {},
              cloud_scope_mode: 'explicit',
              cloud_grants: [],
              github_grants: [],
              guardrails: { delete_cloud: 'approval', force_container: 'approval', dangerous_shell: 'approval' },
              workspace_permissions: [],
              workspace_group_ids: [],
              authorized_host_count: 1,
              authorized_cloud_count: 0,
              authorized_github_count: 0,
            },
          ],
          requests: [],
        }),
      });
    }
    if (path === '/api/v1/access-center/oauth/clients' && method === 'POST') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          client_id: 'omc_manual_999',
          client_secret: 'oms_secret_xyz',
          client_name: 'ChatGPT Custom',
          redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'],
          token_endpoint_auth_method: 'client_secret_post',
          registration_source: 'manual',
          created_at: NOW,
        }),
      });
    }
    if (path === '/api/v1/oauth/authorize/inspect' && method === 'POST') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          client: {
            client_id: 'omc_chatgpt_1',
            client_name: 'ChatGPT',
            brand: 'chatgpt',
            registration_source: 'dcr',
            token_endpoint_auth_method: 'none',
            redirect_uri: 'https://chatgpt.com/connector_platform_oauth_redirect',
            client_uri: '',
            logo_uri: '',
            requested_scope: req.postDataJSON().scope || 'mcp:tools',
            resource: 'https://ops.example.com/mcp',
            pkce_enabled: true,
          },
          overview: {
            unattended: { configured: true, ready: true, reason: null },
            workspaces: [
              { id: 'personal', name: 'Personal', kind: 'personal', organization: '' },
              { id: 'testing', name: 'Testing', kind: 'team', organization: 'QA' },
            ],
            host_presets: {
              readonly: { tools: ['hosts_list', 'host_metrics'] },
              standard: { tools: ['hosts_list', 'container_action'] },
              full: { tools: ['hosts_list', 'server_exec'] },
            },
            hosts: [
              {
                id: 'h-1',
                name: 'prod-node-1',
                hostname: '10.0.0.10',
                port: 22,
                workspace_ids: ['personal'],
                fingerprint_status: 'verified',
              },
            ],
            cloud_accounts: [{
              account_id: 'cloud-1', name: 'Cloud A', provider: 'test', owner_ws: 'personal',
              visible_in_workspaces: [{ workspace_id: 'personal', allow_write: true }],
            }, {
              account_id: 'cloud-2', name: 'Cloud B', provider: 'test', owner_ws: 'personal',
              visible_in_workspaces: [{ workspace_id: 'personal', allow_write: false }],
            }],
            github_accounts: [
              { account_id: 'git-1', label: 'Git A', github_login: 'example' },
              { account_id: 'git-2', label: 'Git B', github_login: 'other' },
            ],
            keys: [{
              id: 'k-1', name: 'Selected key', kind: 'client', status: 'active',
              version: 4, workspace_id: 'personal', workspace_name: 'Personal',
              host_ids: ['h-1'], host_tags: [], scopes: ['monitor'], authorized_host_count: 1,
              authorized_cloud_count: 0, authorized_github_count: 0,
              cloud_grants: [], github_grants: [], run_mode: 'manual', hint: 'example',
            }, {
              id: 'k-2', name: 'Account key', kind: 'client', status: 'active',
              version: 5, workspace_id: 'personal', workspace_name: 'Personal',
              host_ids: [], host_tags: [], authorized_host_count: 0, run_mode: 'manual', hint: 'accounts',
              scopes: ['cloud.read', 'cloud.write', 'github.read', 'github.write'],
              authorized_cloud_count: 2, authorized_github_count: 2, cloud_scope_mode: 'explicit',
              cloud_grants: [
                { account_id: 'cloud-1', allow_read: true, allow_write: true, allow_delete: 'deny' },
                { account_id: 'cloud-2', allow_read: true, allow_write: false, allow_delete: 'deny' },
              ],
              github_grants: [
                { account_id: 'git-1', allow_read: true, allow_write: true, allow_delete: 'approval', repo_allowlist: ['example/app'] },
                { account_id: 'git-2', allow_read: true, allow_write: false, allow_delete: 'deny', repo_allowlist: [] },
              ],
            }],
          },
        }),
      });
    }
    if (path === '/api/v1/oauth/authorize/decision' && method === 'POST') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          approved: true,
          key_id: 'k-new-1',
          redirect_to: '#authorized-ok',
        }),
      });
    }
    if (path === '/api/v1/settings/proxy' && method === 'GET') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          mode: 'env',
          effective_mode: 'direct',
          has_proxy: false,
          proxy_masked: null,
          env_proxy_masked: null,
          config_source: 'direct',
          no_proxy: 'localhost,127.0.0.1,::1',
          apply_to: {
            github: true,
            cloud: true,
            sso_auth: true,
            notifications: true,
            ai_fallback: true,
            mcp_external: true,
          },
          updated_at: null,
        }),
      });
    }
    if (path === '/api/v1/settings/proxy' && method === 'PUT') {
      const body = req.postDataJSON() as Record<string, unknown>;
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          mode: body.mode || 'custom',
          effective_mode: body.mode === 'direct' ? 'direct' : 'custom',
          has_proxy: body.mode !== 'direct',
          proxy_masked: body.mode === 'direct' ? null : 'socks5h://127.0.0.1:1080',
          env_proxy_masked: null,
          config_source: body.mode === 'direct' ? 'panel_direct' : 'panel',
          no_proxy: (body.no_proxy as string) || 'localhost,127.0.0.1,::1',
          apply_to: body.apply_to,
          updated_at: new Date().toISOString(),
        }),
      });
    }
    if (path === '/api/v1/settings/proxy/test' && method === 'POST') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          latency_ms: 42,
          status_code: 200,
          target_url: 'https://api.github.com/zen',
          masked_proxy: 'socks5h://127.0.0.1:1080',
          bypassed_by_no_proxy: false,
          message: 'Connected (HTTP 200)',
        }),
      });
    }
    return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
  });
}

test('Access Center displays standard MCP quick-connect bar, OAuth apps tab, and manual registration', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await installCommonMocks(page);

  await page.setViewportSize({ width: 1360, height: 860 });
  await page.goto('/');
  await page.getByRole('navigation', { name: '主导航' }).getByRole('button', { name: '授权中心' }).click();

  const endpoint = page.locator('.ac-endpoint');
  await expect(endpoint.getByRole('heading', { name: 'MCP 连接地址' })).toBeVisible();
  await expect(endpoint.getByText('https://ops.example.com/mcp', { exact: true })).toBeVisible();
  await expect(endpoint.getByText('OAuth 2.1', { exact: true })).toBeVisible();
  await expect(page.getByText('OAuth · Antigravity IDE')).toBeVisible();

  // Quick-Connect Guide modal opens cleanly
  await endpoint.getByRole('button', { name: /直连指南/ }).click();
  await expect(page.getByText('ChatGPT (Connectors / Apps)')).toBeVisible();
  await page.keyboard.press('Escape');

  // Switch to OAuth Apps tab & register a manual OAuth client
  const apps = page.getByRole('tab', { name: /OAuth 应用/ });
  await apps.click();
  await expect(apps).toHaveAttribute('aria-selected', 'true');
  const panel = page.getByRole('tabpanel', { name: /OAuth 应用/ });
  const metadata = panel.getByText('RFC 9728 Protected Resource Metadata');
  await expect(metadata).toBeHidden();
  await panel.getByText('OAuth 2.1 发现端点').click();
  await expect(metadata).toBeVisible();
  await expect(panel.getByText('Antigravity IDE', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: '手动注册 OAuth 客户端' }).click();
  await page.getByPlaceholder('e.g. Custom GPT / Internal Plugin').fill('ChatGPT Custom');
  await page.getByPlaceholder('https://chatgpt.com/connector_platform_oauth_redirect').fill(
    'https://chatgpt.com/connector_platform_oauth_redirect',
  );
  await page.getByRole('button', { name: '创建客户端' }).click();
  await expect(page.getByText(/omc_manual_999/)).toBeVisible();
  expect(errors).toEqual([]);
});

test('OAuth 2.1 consent page inspects ChatGPT client and submits authorization', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await installCommonMocks(page);

  await page.setViewportSize({ width: 1280, height: 840 });
  await page.goto(
    '/oauth/authorize?client_id=omc_chatgpt_1&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector_platform_oauth_redirect&response_type=code&state=st123&code_challenge=abc12345678901234567890123456789012345678901&code_challenge_method=S256',
  );

  await expect(page.getByText(/授权「ChatGPT」访问 OpsLink MCP/)).toBeVisible();
  await expect(page.getByText('PKCE S256')).toBeVisible();
  await expect(page.getByText('https://chatgpt.com/connector_platform_oauth_redirect', { exact: true })).toBeVisible();
  await expect(page.getByText('mcp:tools', { exact: true })).toBeVisible();
  await expect(page.getByText('prod-node-1')).toBeVisible();

  const approve = page.getByRole('button', { name: '批准并授权连接' });
  await expect(approve).toBeDisabled();
  await expect(page.getByLabel('主机权限预设')).toHaveValue('readonly');
  await page.getByText(/此预设允许的工具/).click();
  await expect(page.getByText('hosts_list, host_metrics')).toBeVisible();
  await page.getByLabel('Git A').check();
  await page.getByLabel('Cloud A').check();
  await page.getByLabel('作用域空间').selectOption('testing');
  await expect(approve).toBeDisabled();
  await page.getByLabel('作用域空间').selectOption('personal');
  await expect(page.getByLabel('Git A')).not.toBeChecked();
  await expect(page.getByLabel('Cloud A')).not.toBeChecked();
  await page.getByRole('checkbox', { name: /prod-node-1/ }).check();
  await page.getByRole('spinbutton', { name: '授权有效期（天）' }).fill('366');
  await expect(approve).toBeDisabled();
  await page.getByRole('spinbutton', { name: '授权有效期（天）' }).fill('30');
  await expect(approve).toBeEnabled();
  await page.getByLabel('Cloud A').check();
  const grant = page.getByRole('combobox', { name: '账户权限', exact: true });
  await expect(grant).toHaveValue('read');
  await grant.selectOption('read_write');
  const request = page.waitForRequest((req) => req.url().endsWith('/oauth/authorize/decision'));
  await approve.click();
  expect((await request).postDataJSON().new_key).toMatchObject({
    host_ids: ['h-1'], host_roles: { 'h-1': { preset: 'readonly', tools: [] } },
    workspace_id: 'personal', days: 30, run_mode: 'manual', direct: false,
    cloud_grants: [{ account_id: 'cloud-1', permission_preset: 'custom', allow_read: true, allow_write: true, allow_delete: 'deny' }],
    github_grants: [],
  });
  await expect(page).toHaveURL(/#authorized-ok$/);
  expect(errors).toEqual([]);
});

test('Panel Outbound Proxy settings save custom proxy and run connectivity test on desktop & mobile', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await installCommonMocks(page);

  await page.setViewportSize({ width: 1280, height: 860 });
  await page.goto('/');
  await page.getByRole('navigation', { name: '主导航' }).getByRole('button', { name: '账号与安全' }).click();
  await page.getByRole('button', { name: '网络代理' }).click();

  await expect(page.getByText(/面板出站代理/)).toBeVisible();
  await page.getByRole('button', { name: /自定义代理/ }).click();
  await page.getByPlaceholder(/socks5h/).fill('socks5h://127.0.0.1:1080');
  await page.getByRole('button', { name: '保存并立即生效' }).click();
  await expect(page.getByText('socks5h://127.0.0.1:1080', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'GitHub API' }).click();
  await expect(page.getByText('Connected (HTTP 200)')).toBeVisible();
  await expect(page.getByText('42 ms')).toBeVisible();

  // Check mobile viewport (375px) has no console errors
  await page.setViewportSize({ width: 375, height: 812 });
  await expect(page.getByText(/面板出站代理/)).toBeVisible();
  expect(errors).toEqual([]);
});


test('OAuth reuse requires an explicit versioned key selection', async ({ page }) => {
  await installCommonMocks(page);
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto('/oauth/authorize?client_id=omc_chatgpt_1&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector_platform_oauth_redirect&response_type=code&state=st123&code_challenge=abc12345678901234567890123456789012345678901&code_challenge_method=S256');
  const reuse = page.getByRole('button', { name: /复用已有密钥/ });
  await reuse.click();
  const approve = page.getByRole('button', { name: '批准并授权连接' });
  await expect(approve).toBeDisabled();
  const key = page.getByLabel('选择已有客户端密钥');
  await key.selectOption('k-1');
  await expect(approve).toBeEnabled();
  await page.getByRole('button', { name: '新建专属授权' }).click();
  await reuse.click();
  await expect(key).toHaveValue('');
  await expect(approve).toBeDisabled();
  await key.selectOption('k-1');
  await expect(page.getByText('prod-node-1')).toBeVisible();
  await expect(page.getByText('monitor', { exact: true })).toBeVisible();
  expect(await page.locator('.oc-page').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  const request = page.waitForRequest((req) => req.url().endsWith('/oauth/authorize/decision'));
  await approve.click();
  const payload = (await request).postDataJSON();
  expect(payload).toMatchObject({ approved: true, existing_key_id: 'k-1', existing_key_version: 4 });
  expect(payload).not.toHaveProperty('new_key');
});

test('OAuth dedicated GitHub access defaults to read and denies DELETE even for writes', async ({ page }) => {
  await installCommonMocks(page);
  await page.goto('/oauth/authorize?client_id=omc_chatgpt_1&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector_platform_oauth_redirect&code_challenge=abc12345678901234567890123456789012345678901&code_challenge_method=S256');
  await page.getByLabel('Git A').check();
  const grant = page.getByRole('combobox', { name: '账户权限', exact: true });
  await expect(grant).toHaveValue('read');
  await expect(grant.locator('option')).toHaveCount(2);
  await expect(grant.locator('option[value="delete_approval"]')).toHaveCount(0);
  await grant.selectOption('read_write');
  await expect(page.getByText(/GitHub 写入可直接执行/)).toBeVisible();
  await page.getByLabel('高危云资源删除').selectOption('allow');
  const request = page.waitForRequest(req => req.url().endsWith('/oauth/authorize/decision'));
  await page.getByRole('button', { name: '批准并授权连接' }).click();
  expect((await request).postDataJSON().new_key.github_grants).toEqual([{
    account_id: 'git-1', permission_preset: 'custom', allow_read: true, allow_write: true,
    allow_delete: 'deny', repo_allowlist: [],
  }]);
});

test('OAuth reuse intersects write-only scopes with each cloud and GitHub account', async ({ page }) => {
  await installCommonMocks(page);
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto('/oauth/authorize?client_id=omc_chatgpt_1&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector_platform_oauth_redirect&code_challenge=abc12345678901234567890123456789012345678901&code_challenge_method=S256&scope=cloud.write%20github.write');
  await page.getByRole('button', { name: /复用已有密钥/ }).click();
  await page.getByLabel('选择已有客户端密钥').selectOption('k-2');
  const preview = page.locator('.oc-key');
  await expect(preview.getByText('cloud.write, github.write')).toBeVisible();
  await expect(preview.getByText(/Cloud A · 仅写入/)).toBeVisible();
  await expect(preview.getByText(/Git A · 仅写入/)).toBeVisible();
  await expect(preview.getByText('example/app')).toBeVisible();
  await expect(preview.getByText(/仅拦截高危 DELETE/)).toBeVisible();
  await expect(preview).not.toContainText('Cloud B');
  await expect(preview).not.toContainText('Git B');
  await expect(page.getByText(/GitHub 写入可直接执行/)).toBeVisible();
  const request = page.waitForRequest(req => req.url().endsWith('/oauth/authorize/decision'));
  await page.getByRole('button', { name: '批准并授权连接' }).click();
  expect((await request).postDataJSON()).toMatchObject({
    scope: 'cloud.write github.write', existing_key_id: 'k-2', existing_key_version: 5,
  });
});
