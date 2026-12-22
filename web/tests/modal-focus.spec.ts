import { test, expect, type Page, type Route } from '@playwright/test';

const NOW = Math.floor(Date.now() / 1000);

function makeHosts(tick: number) {
  return [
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
      notes: `Existing note v${tick}`,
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
  ];
}

async function installFocusTestMocks(page: Page) {
  let pollTick = 0;
  let hostFetchCount = 0;
  let statusFetchCount = 0;

  const fulfillJson = (route: Route, body: unknown, status = 200) =>
    route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname.replace(/^\/api\/v1/, '');

    if (p === '/auth/status') {
      statusFetchCount += 1;
      pollTick += 1;
      return fulfillJson(route, {
        initialized: true,
        authenticated: true,
        vault_unlocked: true,
        username: 'kiran',
        role: 'admin',
        workspace_only: false,
        idle_timeout_secs: 1800,
        seconds_until_auto_lock: Math.max(60, 1700 - pollTick),
      });
    }
    if (p === '/auth/activity') return fulfillJson(route, { ok: true });
    if (p === '/hosts') {
      hostFetchCount += 1;
      return fulfillJson(route, makeHosts(hostFetchCount));
    }
    if (p === '/ops/status' || p === '/ops/live') {
      return fulfillJson(route, { interval: 2, hosts: [] });
    }
    if (p === '/ops/reviews') return fulfillJson(route, []);
    if (p === '/ai/proposals') return fulfillJson(route, []);
    if (p === '/workspaces') return fulfillJson(route, { username: 'kiran', workspace_only: false, spaces: [] });
    if (p === '/access-center/overview') {
      return fulfillJson(route, {
        version: '3.2.0',
        origin: 'http://127.0.0.1:4173',
        server_time: NOW,
        vault_unlocked: true,
        unattended: { configured: true, ready: true, reason: null },
        workspaces: [],
        hosts: [],
        cloud_accounts: [],
        tool_catalog: [],
        host_presets: {},
        keys: [],
        requests: [],
      });
    }
    if (p === '/monitor/incidents') return fulfillJson(route, []);
    if (p === '/monitor/fleet') {
      return fulfillJson(route, {
        generated_at: new Date().toISOString(),
        window_seconds: 60,
        hosts: [],
      });
    }
    if (p.startsWith('/monitor/')) return fulfillJson(route, []);
    return fulfillJson(route, {});
  });

  return {
    getCounts: () => ({ hostFetchCount, statusFetchCount }),
  };
}

test.describe('Modal & Drawer input focus stability', () => {
  test('Add & Edit HostModal preserve focus while typing every field and across background polling refreshes', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(String(err)));

    await page.setViewportSize({ width: 1366, height: 860 });
    await page.addInitScript(() => {
      localStorage.setItem('aegis_locale', 'zh');
      localStorage.setItem('aegis_theme', 'obsidian');
    });
    const mocks = await installFocusTestMocks(page);

    await page.goto('/');
    await expect(page.locator('header.workbar')).toBeVisible();

    // Navigate to 主机 (HostLibrary)
    await page.locator('aside.rail nav button', { hasText: '主机' }).click();
    await expect(page.getByText('prod-eu-1')).toBeVisible();

    // 1) Open Add Host modal -> initial focus MUST land on first body input (Name), NOT close button
    const addBtn = page.getByRole('button', { name: /新增主机|添加主机/ }).first();
    await addBtn.click();

    const modal = page.locator('.ui-modal');
    await expect(modal).toBeVisible();

    const nameInput = modal.locator('input[placeholder="prod-eu-1"]');
    const hostnameInput = modal.locator('input[placeholder="10.0.0.12 / server.example.com"]');
    const portInput = modal.locator('input[type="number"]');
    const tagsInput = modal.locator('input[placeholder*="prod, docker"]');
    const notesTextarea = modal.locator('textarea').last();

    // Initial focus should land inside .ui-modal-body on Name input (not header close button)
    await expect(nameInput).toBeFocused();

    // Type continuously into Name, Hostname, Port, Tags, Notes with realistic delay (>10ms so old 10ms timer would fire!)
    await nameInput.pressSequentially('edge-tokyo-09', { delay: 25 });
    await expect(nameInput).toBeFocused();
    await expect(nameInput).toHaveValue('edge-tokyo-09');

    await hostnameInput.click();
    await hostnameInput.pressSequentially('10.24.8.99', { delay: 25 });
    await expect(hostnameInput).toBeFocused();
    await expect(hostnameInput).toHaveValue('10.24.8.99');

    await portInput.click();
    await portInput.fill('');
    await portInput.pressSequentially('2222', { delay: 25 });
    await expect(portInput).toBeFocused();
    await expect(portInput).toHaveValue('2222');

    await tagsInput.click();
    await tagsInput.pressSequentially('jp, edge, k8s', { delay: 25 });
    await expect(tagsInput).toBeFocused();
    await expect(tagsInput).toHaveValue('jp, edge, k8s');

    await notesTextarea.click();
    await notesTextarea.pressSequentially('Primary Tokyo ingress node', { delay: 20 });
    await expect(notesTextarea).toBeFocused();
    await expect(notesTextarea).toHaveValue('Primary Tokyo ingress node');

    // Pressing Cmd/Ctrl+K while modal is open must NOT steal focus to background HostLibrary search
    await page.keyboard.press('Control+k');
    await expect(notesTextarea).toBeFocused();

    // Trigger multiple real background polling refreshes (visibilitychange + online -> /auth/status + /hosts -> re-renders App & HostModal)
    const beforeCounts = mocks.getCounts();
    await page.evaluate(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await expect.poll(() => mocks.getCounts().hostFetchCount).toBeGreaterThan(beforeCounts.hostFetchCount);
    const midCounts = mocks.getCounts();
    await page.evaluate(() => {
      window.dispatchEvent(new Event('online'));
    });
    await expect.poll(() => mocks.getCounts().hostFetchCount).toBeGreaterThan(midCounts.hostFetchCount);
    await page.waitForTimeout(100);
    // Keep typing into Notes after multiple background poll re-renders -> cursor MUST still be in notesTextarea!
    await notesTextarea.pressSequentially(' - stable', { delay: 25 });
    await expect(notesTextarea).toBeFocused();
    await expect(notesTextarea).toHaveValue('Primary Tokyo ingress node - stable');
    expect(mocks.getCounts().statusFetchCount).toBeGreaterThan(beforeCounts.statusFetchCount);

    // Pressing Escape on dirty HostModal opens nested ConfirmModal; cancelling restores focus back to notesTextarea
    await page.keyboard.press('Escape');
    const confirmModal = page.locator('.ui-modal').nth(1);
    await expect(confirmModal).toBeVisible();
    await confirmModal.getByRole('button', { name: '取消' }).click();
    await expect(page.locator('.ui-modal')).toHaveCount(1);
    await expect(notesTextarea).toBeFocused();

    // Discard & close HostModal cleanly -> focus restores back to the trigger button
    await page.keyboard.press('Escape');
    await page.locator('.ui-modal').nth(1).getByRole('button', { name: /放弃并关闭/ }).click();
    await expect(page.locator('.ui-modal')).toHaveCount(0);
    await expect(addBtn).toBeFocused();

    // 2) Open Edit Host modal -> verify focus stays stable across continuous editing of existing fields & background poll
    await page.locator('.host-tile', { hasText: 'prod-eu-1' }).getByRole('button', { name: '管理' }).click();
    await page.getByRole('button', { name: /编辑/ }).first().click();

    await expect(modal).toBeVisible();
    await expect(nameInput).toBeFocused();
    await nameInput.pressSequentially('-edited', { delay: 25 });
    await expect(nameInput).toBeFocused();
    await expect(nameInput).toHaveValue('prod-eu-1-edited');

    await hostnameInput.click();
    await hostnameInput.pressSequentially('.local', { delay: 25 });
    await expect(hostnameInput).toBeFocused();
    await expect(hostnameInput).toHaveValue('10.0.1.10.local');

    // Trigger another background poll while editing existing host -> focus must stay on hostnameInput!
    const editCounts = mocks.getCounts();
    await page.evaluate(() => {
      window.dispatchEvent(new Event('online'));
    });
    await expect.poll(() => mocks.getCounts().hostFetchCount).toBeGreaterThan(editCounts.hostFetchCount);
    await hostnameInput.pressSequentially('2', { delay: 25 });
    await expect(hostnameInput).toBeFocused();
    await expect(hostnameInput).toHaveValue('10.0.1.10.local2');

    expect(pageErrors).toEqual([]);
  });
});
