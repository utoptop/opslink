import { test, expect, type Page } from '@playwright/test';

const target = '/repos/{owner}/{repo}';
const specs = [
  ['repos.list', '/user/repos'],
  ['repos.get', target],
  ['branches.list', target + '/branches'],
  ['contents.get', target + '/contents/{path}'],
  ['contents.put', target + '/contents/{path}', 'PUT'],
  ['issues.list', target + '/issues'],
  ['issues.create', target + '/issues', 'POST'],
  ['pulls.list', target + '/pulls'],
  ['pulls.merge', target + '/pulls/{number}/merge', 'PUT'],
  ['runs.list', target + '/actions/runs'],
  ['workflows.list', target + '/actions/workflows'],
  ['releases.list', target + '/releases'],
  ['packages.list', '/user/packages'],
  ['orgs.list', '/user/orgs'],
].map(([name, path, method]) => ({
  name,
  path,
  method: method || 'GET',
  risk: method ? 'write' : 'read',
  description: name,
}));
const accounts = [
  {
    id: 'gh-a',
    label: 'Platform',
    github_login: 'platform',
    github_id: 41,
    auth_kind: 'pat',
    private_repos_access: true,
    orgs: ['acme'],
    scopes: ['repo'],
    verified_at: 1768201200,
    status: 'verified',
    version: 1,
    rate_limit_remaining: 4980,
    rate_limit_limit: 5000,
  },
  {
    id: 'gh-b',
    label: 'Build team',
    github_login: 'builder',
    auth_kind: 'github_app',
    verified_at: 1768201200,
    status: 'verified',
    version: 2,
    repository_selection: 'selected',
  },
];
const rows = [
  {
    id: 100,
    full_name: 'acme/gateway',
    private: true,
    default_branch: 'main',
    description: 'Infrastructure gateway',
    language: 'Rust',
    updated_at: '2026-01-12T12:00:00Z',
    stargazers_count: 12,
  },
  {
    id: 200,
    full_name: 'acme/dashboard',
    private: false,
    default_branch: 'main',
    description: 'Operations dashboard',
    language: 'TypeScript',
    updated_at: '2026-01-10T12:00:00Z',
    stargazers_count: 7,
  },
];

async function setup(page: Page, zh = false, role = 'admin') {
  await page.addInitScript((zh) => localStorage.setItem('aegis_locale', zh ? 'zh' : 'en'), zh);
  const actions: { url: string; method: string; data: Record<string, unknown> }[] = [];
  let status = 'pending';
  let version = 1;
  let hooks = {
    configured: true,
    enabled: true,
    events: ['push'],
    supported_events: ['push', 'release'],
    version: 7,
    url: '/api/v1/github/webhooks/gh-a',
    unattended: false,
    unattended_ready: true,
  };
  let retry = false;
  let policy = { revision: 4, branches: ['feature/example'], operations: ['issues.create'], paused: false };
  let planned: Record<string, unknown> | null = null;
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname.slice('/api/v1'.length);
    const method = req.method();
    const data = req.postData() ? req.postDataJSON() : {};
    const answer = (json: unknown) => route.fulfill({ json });
    if (path === '/auth/status')
      return answer({
        initialized: true,
        authenticated: true,
        vault_unlocked: true,
        username: 'tester',
        role,
        seconds_until_auto_lock: 900,
      });
    if (path === '/auth/activity') return answer({});
    if (path === '/monitor/fleet') return answer({ hosts: [], generated_at: new Date().toISOString() });
    if (path === '/access-center/overview') return answer({ requests: [] });
    if (path === '/workspaces') return answer({ spaces: [] });
    if (path === '/projects/catalog')
      return answer({
        projects: [],
        environments: [],
        services: [],
        github: { can_create: false, source: 'none' },
      });
    if (path === '/projects')
      return answer({ releases: [], keys: accounts.map((a) => ({ ...a, kind: 'github' })) });
    if (path.startsWith('/github/')) actions.push({ url: path, method, data });
    if (path === '/github/oauth') {
      if (method === 'GET') return answer({ enabled: true });
      return answer({ url: 'https://not-github.example/login/oauth/authorize?state=invalid' });
    }
    if (path === '/github/accounts') {
      if (method === 'POST') {
        version++;
        return answer({ id: 'gh-a', version });
      }
      return answer({
        accounts: accounts.map((a, i) => (i ? a : { ...a, version })),
        github_app: { enabled: false, installations: [] },
      });
    }
    if (path.endsWith('/policy')) {
      if (method === 'PUT') policy = data;
      return answer(policy);
    }
    if (path.endsWith('/webhook')) {
      if (method === 'PUT') hooks = { ...hooks, ...data };
      return answer(hooks);
    }
    if (path.endsWith('/events'))
      return answer({
        events: [
          {
            id: 3,
            delivery_id: 'delivery',
            event: 'push',
            status: retry ? 'processed' : 'failed',
            received_at: 1768201200,
            repository: 'acme/gateway',
            attempts: 1,
            matched_services: 2,
          },
        ],
      });
    if (path.endsWith('/events/3/retry')) {
      retry = true;
      return answer({ ok: true });
    }
    if (path.endsWith('/repositories'))
      return answer({
        repositories: rows.filter((r) => r.full_name.includes(url.searchParams.get('q') || '')),
        synced_at: 1768201200,
        automatic: false,
        has_more: false,
        total: rows.length,
      });
    if (path.endsWith('/sync')) return answer({ ok: true });
    if (path === '/github/audit') {
      expect(url.searchParams.get('account_id')).toBe('gh-a');
      return answer({
        items: ['gh-a', 'gh-b'].map((id) => ({
          id,
          action: 'repos.list',
          summary: id + '/repos',
          timestamp: '2026-01-12T12:00:00Z',
          status: 'success',
          details_json: JSON.stringify({ account_id: id, actor: 'tester', trace_id: 'abc' }),
        })),
      });
    }
    if (path === '/github/plans') return answer({ plans: planned ? [{ ...planned, status }] : [] });
    if (path.endsWith('/decision')) {
      status = 'success';
      return answer({ status });
    }
    if (path === '/github/operations' && method === 'GET') return answer({ operations: specs });
    if (path === '/github/operations') {
      const meta = { status: 200, trace_id: 'trace-01', has_more: false, rate_limit_remaining: 4979 };
      const values: Record<string, unknown> = {
        'repos.list':
          data.account_id === 'gh-a'
            ? rows
            : { repositories: [{ ...rows[1], full_name: 'builder/preview' }] },
        'branches.list': [{ name: 'main', protected: true }, { name: 'work' }],
        'contents.get': data.params?.path
          ? {
              type: 'file',
              name: 'README.md',
              content: Buffer.from(
                data.params.ref === 'work'
                  ? '# Gateway\n\nThe gateway routes incoming requests to registered services.\n\n## Local development\n\nRun the test suite with `cargo test`.\n'
                  : '## Repository\n<script>window.bad=1</script>',
              ).toString('base64'),
              encoding: 'base64',
              sha: 'a'.repeat(40),
              size: 42,
            }
          : [
              { type: 'dir', path: 'src', name: 'src' },
              { type: 'file', name: 'README.md', path: 'README.md', sha: 'a'.repeat(40), size: 42 },
            ],
        'issues.list': [
          {
            id: 8,
            state: 'open',
            number: 8,
            title: 'New issue title',
            body: '<img src=x onerror=alert(1)>',
            html_url: 'https://other.example/fake',
          },
        ],
        'pulls.list': [
          { id: 9, number: 9, title: 'Test pull', state: 'open', head: { sha: 'b'.repeat(40) } },
        ],
        'runs.list': {
          workflow_runs: [
            {
              id: 71,
              name: 'Integration tests',
              status: 'completed',
              conclusion: 'success',
              head_branch: 'main',
            },
          ],
        },
        'workflows.list': { workflows: [{ id: 1, name: 'CI' }] },
        'releases.list': [{ id: 7, tag_name: 'v3.6.0' }],
        'orgs.list': [{ login: 'acme' }],
        'packages.list': [{ id: 6, name: 'gateway-image', package_type: 'container' }],
      };
      if (data.operation in values) return answer({ data: values[data.operation], meta });
      if (!specs.some((op) => op.name === data.operation && op.risk === 'write'))
        return route.fulfill({ status: 400, json: { error: 'Unsupported operation' } });
      planned = {
        ...data,
        id: 'plan-1',
        status,
        actor: 'tester',
        method: 'POST',
        path: '/repos/acme/gateway/issues',
        risk: 'write',
        digest: 'bound-to-operation',
        expires_at: Math.floor(Date.now() / 1000) + 600,
        preview: { before: null, after: data.body },
      };
      return answer({ plan: planned });
    }
    return answer([]);
  });
  await page.goto('/');
  const entry = page.locator('.rail nav').getByRole('button', { name: 'GitHub', exact: true });
  if (role === 'admin') await entry.click();
  return { actions, entry };
}

test('GitHub · browse and approve a bound change with no premature write', async ({ page }, info) => {
  const { actions } = await setup(page);
  const view = page.locator('.gh-shell');
  const button = (name: string) => view.getByRole('button', { name, exact: true });
  await expect(view.locator('.gh-account')).toHaveCount(2);
  await expect(view.getByRole('button', { name: 'Connect account' })).toBeEnabled();
  await page.screenshot({ animations: 'disabled', path: info.outputPath('github-accounts.png') });
  await view.getByRole('searchbox').fill('plat');
  await expect(view.locator('.gh-account')).toHaveCount(1);
  await view.locator('.gh-account').getByRole('button', { name: 'Repositories' }).click();
  await expect(view.locator('.gh-repo')).toHaveCount(2);
  await view.getByRole('checkbox', { name: 'Select acme/gateway' }).check();
  await button('Add favorites').click();
  await button('Favorites').click();
  await expect(view.locator('.gh-repo')).toHaveCount(1);
  await view.getByRole('button', { name: /^acme\/gateway/ }).click();
  await view.getByRole('button', { name: /README.md/ }).click();
  await expect(view.locator('pre.gh-code')).toContainText('<script>');
  await expect(view.locator('pre.gh-code script')).toHaveCount(0);
  await expect(button('Edit file')).toHaveCount(0);
  await view.getByLabel('Branch', { exact: true }).selectOption('work');
  await view.getByRole('button', { name: /README.md/ }).click();
  await expect(button('Edit file')).toBeVisible();
  await page.screenshot({ animations: 'disabled', path: info.outputPath('github-repository.png') });
  await button('Edit file').click();
  await expect(page.getByRole('dialog').locator('textarea[name="body.content"]')).toHaveValue(/^# Gateway/);
  await page.keyboard.press('Escape');
  await button('Pull requests').click();
  await expect(view.locator('.gh-record')).toContainText('Test pull');
  await button('Actions').click();
  await expect(view.locator('.gh-record')).toContainText('Integration tests');
  await button('Releases').click();
  await expect(view.locator('.gh-record')).toContainText('v3.6.0');
  await button('Issues').click();
  await view.getByRole('button', { name: /New issue title/ }).click();
  await expect(view.locator('.gh-record img,.gh-record a')).toHaveCount(0);
  await page.setViewportSize({ width: 1366, height: 960 });
  await button('New issue').click();
  await page.getByRole('dialog').getByLabel('title', { exact: true }).fill('Update docs');
  await button('Preview changes').click();
  const approve = button('Approve & execute');
  await expect(approve).toBeDisabled();
  expect(actions.filter((x) => x.url.endsWith('decision'))).toHaveLength(0);
  const plans = actions.filter((x) => x.data.operation === 'issues.create');
  expect(plans).toHaveLength(1);
  expect(plans[0].data).toMatchObject({
    account_id: 'gh-a',
    owner: 'acme',
    repo: 'gateway',
    body: { title: 'Update docs' },
    idempotency_key: expect.any(String),
  });
  await page.screenshot({ animations: 'disabled', path: info.outputPath('github-review.png') });
  await page.getByRole('dialog').getByRole('checkbox').check();
  await approve.click();
  await expect(view.locator('.gh-list')).toContainText('success');
  expect(actions.filter((x) => x.url.endsWith('decision'))).toEqual([
    {
      url: '/github/plans/plan-1/decision',
      method: 'POST',
      data: { digest: 'bound-to-operation', decision: 'approve' },
    },
  ]);
  await button('Audit log').click();
  await expect(view.locator('.gh-list')).toContainText('gh-a/repos');
  await expect(view.locator('.gh-list')).not.toContainText('gh-b/repos');
  await button('Packages').click();
  await expect(view.locator('.gh-list')).toContainText('gateway-image');
  await view.getByLabel('Switch GitHub account').selectOption('gh-b');
  await view.locator('nav').first().getByRole('button', { name: 'Repositories' }).click();
  await expect(view.locator('.gh-list')).toContainText('builder/preview');
  await expect(view.locator('.gh-list')).not.toContainText('acme/gateway');
});

test('GitHub · distinct PAT, policy and webhook settings, retries and mobile', async ({ page }, info) => {
  const { actions } = await setup(page, true);
  const view = page.locator('.gh-shell');
  const first = view.locator('.gh-account').first();
  await first.getByRole('button', { name: '权限与设置' }).click();
  await page.getByRole('button', { name: '轮换令牌' }).click();
  const token = page.locator('input[name=token]');
  await expect(token).toHaveValue('');
  await token.fill('fixture-only-pat');
  await page.getByRole('button', { name: '验证并加密保存' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(actions.find((x) => x.url.endsWith('accounts') && x.method === 'POST')?.data).toEqual({
    id: 'gh-a',
    version: 1,
    verify: true,
    label: 'Platform',
    token: 'fixture-only-pat',
  });
  expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain(
    'fixture-only-pat',
  );
  await first.getByRole('button', { name: '查看仓库' }).click();
  await view.getByRole('button', { name: '同步清单' }).click();
  await view.getByRole('button', { name: '立即同步' }).click();
  await expect.poll(() => actions.some((x) => x.url.endsWith('/sync') && x.method === 'POST')).toBeTruthy();
  await view.getByRole('searchbox').fill('gateway');
  await expect(view.locator('.gh-repo')).toHaveCount(1);
  await view.getByRole('button', { name: '智能体策略' }).click();
  await page.getByLabel('暂停此账号的所有智能体写入').check();
  await page.getByRole('dialog').getByRole('checkbox').last().check();
  await page.getByRole('button', { name: '保存策略' }).click();
  await expect
    .poll(() => actions.find((x) => x.url.endsWith('/policy') && x.method === 'PUT')?.data)
    .toEqual({
      revision: 4,
      paused: true,
      operations: ['issues.create'],
      branches: ['feature/example'],
    });
  await view.getByRole('button', { name: 'Webhook 事件' }).click();
  await view.getByRole('button', { name: '配置 Webhook' }).click();
  await page.getByRole('dialog').getByLabel('release').check();
  await page.getByRole('button', { name: '保存 Webhook' }).click();
  await expect
    .poll(() => actions.find((x) => x.url.endsWith('/webhook') && x.method === 'PUT')?.data)
    .toEqual({
      version: 7,
      enabled: true,
      events: ['push', 'release'],
      unattended: false,
    });
  await view.getByRole('button', { name: '重试处理' }).click();
  await expect(view.locator('.gh-event')).toContainText('processed');
  await view.locator('nav').first().getByRole('button', { name: '账号' }).click();
  await page.setViewportSize({ width: 375, height: 812 });
  await expect(page.locator('.ui-toast-host > *')).toHaveCount(0);
  await page.locator('.workbar button[title="主题风格"]').click();
  await page.getByRole('button', { name: /晴空浅白/ }).click();
  await page.screenshot({ animations: 'disabled', path: info.outputPath('github-mobile.png') });
  for (const width of [320, 375, 768]) {
    await page.setViewportSize({ width, height: 812 });
    await expect
      .poll(() => view.locator('.gh-page').evaluate((el) => el.scrollWidth - el.clientWidth))
      .toBeLessThanOrEqual(1);
  }
});
test('GitHub · no admin management for a regular signed-in user', async ({ page }) => {
  const { entry, actions } = await setup(page, false, 'user');
  await expect(page.locator('.rail nav')).toBeVisible();
  await expect(entry).toHaveCount(0);
  expect(actions).toEqual([]);
});

test('GitHub · verify before creating a PAT, rotate by version and reject mismatched previews', async ({
  page,
}) => {
  const { actions } = await setup(page);
  const shell = page.locator('.gh-shell');
  const modal = page.getByRole('dialog');
  await shell.getByRole('button', { name: 'Connect account' }).click();
  await modal.getByRole('button', { name: 'OAuth', exact: true }).click();
  await expect(modal.getByRole('checkbox')).not.toBeChecked();
  await modal.getByRole('button', { name: 'Authorize on GitHub' }).click();
  await expect(modal).toContainText('Invalid GitHub destination');
  expect(actions.find((a) => a.method === 'POST' && a.url === '/github/oauth')?.data).toEqual({
    private_repos: false,
  });
  await modal.getByRole('button', { name: 'Personal access token' }).click();
  await modal.getByLabel('Credential name').fill('Example');
  const secret = modal.locator('[name=token]');
  await secret.fill('fixture-new-pat');
  await modal.getByRole('button', { name: 'Verify & save' }).click();
  await expect
    .poll(() => actions.find((a) => a.method === 'POST' && a.url === '/github/accounts')?.data)
    .toEqual({ verify: true, label: 'Example', token: 'fixture-new-pat' });
  await shell.locator('.gh-account').first().getByRole('button', { name: 'Permissions & settings' }).click();
  await expect(modal).toContainText('v2');
  await modal.getByRole('button', { name: 'Rotate token' }).click();
  await expect(secret).toHaveValue('');
  await page.keyboard.press('Escape');
  await shell.locator('.gh-account').first().getByRole('button', { name: 'Repositories' }).click();
  await shell.getByRole('button', { name: 'All operations' }).click();
  await modal.getByLabel('Operation', { exact: true }).selectOption('issues.create');
  await modal.getByLabel('owner', { exact: true }).fill('acme');
  await modal.getByLabel('repo', { exact: true }).fill('gateway');
  await modal.getByLabel('title', { exact: true }).fill('Example');
  await page.route('**/api/v1/github/operations', (route) =>
    route.fulfill({
      json: { plan: { id: 'invalid', digest: 'wrong', operation: 'issues.create', account_id: 'gh-b' } },
    }),
  );
  await modal.getByRole('button', { name: 'Preview changes' }).click();
  await expect(modal).toContainText('No matching preview');
  await expect(modal.getByRole('button', { name: 'Approve & execute' })).toHaveCount(0);
  expect(actions.filter((a) => a.url.endsWith('/decision'))).toHaveLength(0);
});

test('GitHub · no accidental retries after an unknown approval outcome', async ({ page }) => {
  await setup(page);
  const view = page.locator('.gh-shell');
  let attempts = 0;
  await page.route('**/api/v1/github/plans/*/decision', (route) => {
    attempts++;
    return route.abort();
  });
  await view.locator('.gh-account').first().getByRole('button', { name: 'Repositories' }).click();
  await view.getByRole('button', { name: /^acme\/gateway/ }).click();
  await view.getByRole('button', { name: 'Issues', exact: true }).click();
  await view.getByRole('button', { name: 'New issue', exact: true }).click();
  const modal = page.getByRole('dialog');
  await modal.getByLabel('title', { exact: true }).fill('Plan');
  await modal.getByRole('button', { name: 'Preview changes' }).click();
  await modal.getByRole('checkbox').check();
  await modal.getByRole('button', { name: 'Approve & execute' }).click();
  await expect(modal).toContainText('Check the history');
  await expect(modal.getByRole('button', { name: 'Approve & execute' })).toHaveCount(0);
  expect(attempts).toBe(1);
});
