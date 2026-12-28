import { test, expect, type Page } from '@playwright/test';

async function setup(page: Page, isolated = false) {
  const calls: { path: string; body: Record<string, unknown> }[] = [];
  const permissions = [
    'inventory.read',
    'inventory.manage',
    'monitor.read',
    'cloud.read',
    'github.read',
    'github.write',
    'plan.approve',
    'audit.read',
    'team.manage',
  ];
  const member = (username: string, role: string) => ({
    user_id: 'id-' + username,
    username,
    role,
    disabled: false,
    denies: [],
    expires_at: null,
  });
  const org = {
    id: 'org-a',
    name: 'Northwind',
    role: 'owner',
    legacy: false,
    revision: 8,
    can_manage: true,
    members: [member('owner', 'owner'), member('admin', 'admin'), member('engineer', 'operator')],
    spaces: [{ id: 'ws-a', name: 'Payments', paused: false, denies: ['github.write'] }],
    teams: [{ id: 'team-1', name: 'Production', user_ids: ['id-engineer'], denies: ['audit.read'] }],
    roles: ['admin', 'operator', 'viewer'].map((name) => ({ name, builtin: true, permissions })),
    bindings: [{ workspace_id: 'ws-a', team_id: 'team-1', role: 'operator' }],
    approvals: [
      {
        id: 'p-1',
        actor: 'owner',
        action: 'team.set',
        change: { name: 'Production' },
        expires_at: Date.now() / 1000 + 600,
      },
      {
        id: 'p-2',
        actor: 'admin',
        action: 'member.set',
        change: { username: 'engineer' },
        expires_at: Date.now() / 1000 + 600,
      },
    ],
  };
  const other = {
    ...org,
    id: 'org-b',
    name: 'Harbor',
    legacy: true,
    spaces: [],
    members: [member('owner', 'owner')],
    teams: [],
    bindings: [],
    approvals: [],
  };
  const username = isolated ? 'engineer' : 'owner';
  const ws = {
    id: 'ws-a',
    name: 'Payments',
    organization: org.name,
    organization_id: org.id,
    kind: 'team',
    role: isolated ? 'viewer' : 'owner',
    permissions: isolated ? ['inventory.read'] : permissions,
    groups: [{ id: 'g-a', name: 'Production', environment: 'production' }],
    members: [],
    services: [],
    keys: [],
    roles: [],
  };
  const current = {
    current: true,
    id: 'current',
    device: 'Chrome',
    created_at: '2026-01-01T00:00:00Z',
    expires_at: '2026-01-04T00:00:00Z',
  };
  let sessions = [current, { ...current, current: false, id: 'other', device: 'Firefox' }];
  await page.addInitScript(() => localStorage.setItem('aegis_locale', 'en'));
  await page.route('**/api/v1/**', (route) => {
    const req = route.request(),
      url = new URL(req.url()),
      path = url.pathname.slice('/api/v1'.length);
    const answer = (json: unknown) => route.fulfill({ json });
    if (path === '/auth/status')
      return answer({
        initialized: true,
        managed: true,
        authenticated: true,
        vault_unlocked: true,
        role: isolated ? 'viewer' : 'admin',
        username,
        workspace_only: isolated,
        seconds_until_auto_lock: 900,
      });
    if (path === '/monitor/fleet') return answer({ hosts: [], generated_at: new Date().toISOString() });
    if (path === '/auth/methods')
      return answer({ totp: true, linked: [], providers: { github: false, google: false } });
    if (path === '/auth/users')
      return answer(
        org.members.map((m) => ({
          ...m,
          role: m.username === 'owner' ? 'admin' : 'viewer',
          workspace_only: m.username !== 'owner',
          mfa: true,
        })),
      );
    if (path === '/access-center/overview') return answer({ requests: [] });
    if (path === '/workspaces') return answer({ username, workspace_only: isolated, spaces: [ws] });
    if (path === '/workspaces/ws-a') return answer(ws);
    if (path === '/workspaces/ws-a/monitor') return answer({ hosts: [] });
    if (req.method() === 'POST' && (path.startsWith('/iam') || path.endsWith('/integrations'))) {
      const body = req.postDataJSON();
      calls.push({ path, body });
      if (path === '/iam/sessions') sessions = [current];
      return answer({ ok: true });
    }
    if (path === '/workspaces/ws-a/integrations')
      return answer({
        workspace_id: 'ws-a',
        accounts: [
          {
            kind: 'github',
            account_id: 'gh-1',
            provider: 'github',
            name: 'Gateway',
            enabled: true,
            bound: false,
            group_id: null,
            allow_write: false,
            allow_delete: false,
            version: 4,
            can_manage: true,
          },
        ],
      });
    if (path === '/iam/sessions') return answer({ sessions });
    if (path === '/iam')
      return answer({ user_id: 'id-' + username, username, organizations: [org, other], permissions });
    if (path === '/iam/organizations/org-a') return answer(org);
    if (path === '/iam/organizations/org-b') return answer(other);
    if (path === '/iam/organizations/org-a/effective')
      return answer({
        username: url.searchParams.get('username'),
        workspace_id: 'ws-a',
        organization_id: 'org-a',
        groups: ['Production'],
        role: 'operator',
        permissions: ['inventory.read', 'monitor.read', 'github.read'],
        denied: ['github.write', 'audit.read', 'plan.approve'],
        sources: [
          {
            name: 'organization/operator',
            permissions: ['inventory.read', 'monitor.read', 'github.read', 'github.write', 'audit.read'],
            denies: [],
          },
          { name: 'workspace', permissions: [], denies: ['github.write'] },
          {
            name: 'direct/operator',
            permissions: ['inventory.read', 'monitor.read', 'github.read', 'github.write', 'plan.approve'],
            denies: [],
          },
          { name: 'team/Production/operator', permissions: ['audit.read'], denies: ['audit.read'] },
        ],
      });
    return answer([]);
  });
  await page.goto('/');
  if (!isolated) await page.locator('.rail nav').getByRole('button', { name: 'Identity' }).click();
  return calls;
}
test('IAM · sessions, permission sources, organization isolation and mobile', async ({ page }, info) => {
  const calls = await setup(page);
  const modal = page.getByRole('dialog');
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  await button('Revoke').click();
  await expect(modal).toContainText('Firefox');
  await modal.locator('button[type=submit]').click();
  await expect(page.locator('.iam-sessions')).not.toContainText('Firefox');
  expect(calls).toEqual([{ path: '/iam/sessions', body: { id: 'other' } }]);
  await button('Organizations').click();
  await page
    .locator('.iam-record')
    .filter({ hasText: 'engineer' })
    .getByRole('button', { name: 'Inspect access' })
    .click();
  const matrix = page.locator('.iam-matrix');
  await expect(matrix).toContainText('engineer');
  await expect(matrix.locator('tr', { hasText: 'github.write' })).toContainText('Denied');
  await expect(matrix.locator('tr', { hasText: 'plan.approve' })).toContainText('Organization ceiling');
  await expect(matrix.locator('tr', { hasText: 'audit.read' })).toContainText('team/Production/operator');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.screenshot({ path: info.outputPath('iam-effective.png'), animations: 'disabled' });
  await page.setViewportSize({ width: 375, height: 812 });
  await expect
    .poll(() => page.locator('main.iam').evaluate((e) => e.scrollWidth - e.clientWidth))
    .toBeLessThanOrEqual(1);
  await page.screenshot({ path: info.outputPath('iam-mobile.png'), animations: 'disabled' });
  await page.getByLabel('Switch organization').selectOption('org-b');
  await expect(page.locator('.iam-stack')).toContainText('Legacy organization');
  await expect(matrix).toHaveCount(0);
  await expect(page.locator('.iam-stack')).not.toContainText('engineer');
  await expect(button('Add member')).toHaveCount(0);
  await button('Adopt legacy organization').click();
  await modal.locator('button[type=submit]').click();
  expect(calls).toHaveLength(1);
  await modal.getByRole('checkbox').check();
  await modal.locator('button[type=submit]').click();
  await expect.poll(() => calls.at(-1)?.body).toEqual({ action: 'adopt', revision: 8 });
});
test('IAM · scoped changes, independent review and least-privilege bindings', async ({ page }) => {
  const calls = await setup(page);
  const modal = page.getByRole('dialog');
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  await button('Organizations').click();
  await page
    .locator('.iam-record')
    .filter({ hasText: 'engineer' })
    .getByRole('button', { name: 'Edit' })
    .click();
  await expect(modal.getByLabel('Organization role').locator('option[value=owner]')).toHaveCount(0);
  await modal.getByLabel('github.write').check();
  await modal.locator('button[type=submit]').click();
  await expect(modal).toBeHidden();
  expect(calls.at(-1)).toEqual({
    path: '/iam/organizations/org-a',
    body: {
      action: 'member.set',
      revision: 8,
      denies: ['github.write'],
      username: 'engineer',
      role: 'operator',
      disabled: false,
      expires_at: null,
    },
  });
  await page
    .locator('.iam-tabs')
    .getByRole('button', { name: /Reviews/ })
    .click();
  await expect(page.locator('.iam-record', { hasText: 'team.set' }).getByRole('button')).toHaveCount(0);
  await button('Approve').click();
  await modal.getByRole('checkbox').check();
  await modal.locator('button[type=submit]').click();
  await expect(modal).toBeHidden();
  expect(calls.at(-1)?.body).toEqual({ action: 'review', id: 'p-2', revision: 8, approve: true });
  await page
    .locator('.iam-tabs')
    .getByRole('button', { name: /Workspaces/ })
    .click();
  await button('Open workspace').click();
  await expect(page.getByLabel('Switch workspace')).toHaveValue('ws-a');
  await button('Integrations').click();
  await button('Bind account').click();
  await expect(modal.getByLabel('Allow deletion')).toBeDisabled();
  await modal.getByLabel('Resource group').selectOption('g-a');
  await modal.getByLabel('Allow writes').check();
  await modal.getByLabel('Allow deletion').check();
  await modal.getByLabel('Allow writes').uncheck();
  await expect(modal.getByLabel('Allow deletion')).not.toBeChecked();
  await modal.locator('button[type=submit]').click();
  await expect
    .poll(() => calls.at(-1)?.body)
    .toEqual({
      kind: 'github',
      account_id: 'gh-1',
      version: 4,
      action: 'bind',
      group_id: 'g-a',
      allow_write: false,
      allow_delete: false,
    });
});
