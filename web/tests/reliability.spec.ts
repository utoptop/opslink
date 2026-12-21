import { expect, test } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { LogWindow } from '../src/components/logWindow';
import { redactTerminal, terminalExcerpt } from '../src/components/TerminalContext';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', trace: 'off', video: 'off', screenshot: 'off' });

test('Terminal · UTF-16 boundary, ANSI, fragmented secrets and bounded log windows', () => {
  const text = '前'.repeat(16384) + '😀' + '甲'.repeat(5999);
  const clipped = terminalExcerpt('selection', text)!;
  expect(clipped.clipped).toBe(true);
  expect(clipped.text).toEqual('甲'.repeat(5999));
  expect(Buffer.from(clipped.text).toString('utf8')).toBe(clipped.text);
  expect(redactTerminal('\x1b[33m早上好😀\x1b[0m\x1b]0;unsafe\x07')).toBe('早上好😀');

  expect(redactTerminal('\x1b[1m👨‍👩‍👦 👩🏾‍💻\x1b[0m')).toBe('👨‍👩‍👦 👩🏾‍💻');
  expect(redactTerminal('postgres://name:secret@example.org')).toBe('postgres://name:[REDACTED]@example.org');
  expect(redactTerminal('a'.repeat(128 * 1024))).toBe('[REDACTED]');
  const logs = new LogWindow();
  logs.push('stdout', '\x1b[31m隔离😀\x1b[0m olk_' + 'a'.repeat(4));
  logs.push('stderr', '连接超时\n');
  logs.push('stdout', 'b'.repeat(39) + '\n-----BEGIN OPENSSH \x1b[33mPRIVATE KEY-----\nabc\n');
  logs.push('stdout', 'hidden\n-----END OPENSSH PRIVATE KEY-----\nOK');
  logs.finish();
  expect(
    logs
      .read()
      .map((x) => x.text)
      .join(''),
  ).toEqual('连接超时\n隔离😀 [REDACTED]\n[REDACTED]\nOK');
  logs.clear();
  logs.push('stdout', '中'.repeat(128 * 1024 + 1) + '\nnext\n');
  expect(
    logs
      .read()
      .map((x) => x.text)
      .join(''),
  ).toEqual('[Oversized line omitted]\nnext\n');
  logs.push('stderr', '中文😊\n'.repeat(1560));
  expect(logs.read()).toHaveLength(1500);
  expect(logs.trimmed).toBe(true);
});

test('2.9 · monitor policy, service grants, rotation, independent session and scopes', async ({
  page,
}, info) => {
  test.setTimeout(80000);
  page.setDefaultTimeout(8000);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-web29-'));
  const config = join(dir, 'opslink.toml'),
    service = join(dir, 'test-service-key'),
    data = join(dir, 'data');
  mkdirSync(data);
  writeFileSync(service, randomBytes(32), { mode: 0o400 });
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  socket.close();
  const peer = createServer();
  peer.on('connection', (s) => s.destroy());
  peer.listen(0, '127.0.0.1');
  await once(peer, 'listening');
  const base = 'http://' + bind;
  const api = base + '/api/v1';
  writeFileSync(
    config,
    '[server]\nbind=' +
      JSON.stringify(bind) +
      '\npublic_url=' +
      JSON.stringify(base) +
      '\ndata_dir=' +
      JSON.stringify(data) +
      '\n[monitor]\nbackground_secs=300\n[unattended]\nenabled=true\nkey_file=' +
      JSON.stringify(service) +
      '\n',
    { mode: 0o600 },
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], { cwd: dir });
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  try {
    await expect
      .poll(() =>
        fetch(api + '/health')
          .then((r) => r.ok)
          .catch(() => false),
      )
      .toBeTruthy();
    const post = async (path: string, data: unknown) => {
      const res = await page.request.post(api + path, { data });
      expect(res.ok(), path + ' HTTP ' + res.status()).toBeTruthy();
      return res.json();
    };
    const password = randomBytes(24).toString('hex');
    await post('/auth/setup', { username: 'owner29', password });
    const h = await post('/hosts', {
      name: 'Loopback fixture',
      hostname: '127.0.0.1',
      port: (peer.address() as { port: number }).port,
      username: 'fixture',
      auth_type: 'password',
      password: randomBytes(20).toString('hex'),
    });
    await post('/hosts/' + h.id + '/trust-key', {
      algorithm: 'ssh-ed25519',
      fingerprint: 'SHA256:fixtureexampleonly',
    });
    const at = new Date(Date.now() - 9 * 3600000).toISOString();
    const snapshot = {
      host_id: h.id,
      sampled_at: at,
      cpu_cores: null,
      cpu_percent: null,
      load1: null,
      load5: null,
      load15: null,
      mem_total_kb: 1000,
      mem_used_kb: 650,
      mem_used_percent: 65,
      swap_used_kb: null,
      swap_total_kb: null,
      swap_used_percent: null,
      network: [],
      disks: [],
      containers: [],
      ports: [],
      docker_available: false,
      docker_error: 'Docker unavailable',
      unavailable: { temperature_c: 'unsupported' },
    };
    const summary = {
      sampled_at: new Date().toISOString(),
      stale_after_secs: 36000,
      alerts: [],
      hosts: [
        {
          host_id: h.id,
          snapshot,
          age_secs: 32400,
          stale_after_secs: 90,
          freshness: 'stale',
          collection_status: 'ssh_unreachable',
          error_reason: 'SSH timeout',
        },
      ],
    };
    await page.route('**/api/v1/monitor/fleet*', (r) => r.fulfill({ json: summary }));
    let recover: (() => void) | undefined;
    await page.routeWebSocket(/\/api\/v1\/ws\/monitor\//, (socket) => {
      socket.send(
        JSON.stringify({
          type: 'history',
          host_id: h.id,
          interval_secs: 75,
          stale_after_secs: 225,
          samples: [snapshot],
        }),
      );
      socket.send(JSON.stringify({ type: 'snapshot', data: snapshot }));
      recover = () =>
        socket.send(
          JSON.stringify({
            type: 'snapshot',
            data: { ...snapshot, sampled_at: new Date(Date.now() - 120000).toISOString() },
          }),
        );
    });
    await page.setViewportSize({ width: 1360, height: 940 });
    await page.goto(base);
    const row = page.locator('.mon-server').first();
    await expect(row).toContainText('SSH 断开');
    await expect(row).toContainText('不可用');
    await expect(row).toHaveAttribute('data-stale', 'true');
    await expect(row).toContainText('过期 · 9h 前');
    await page
      .locator('.mon-server')
      .first()
      .screenshot({ path: info.outputPath('stale-host.png') });
    await row.locator('.fleet-identity').click();
    await expect(page.locator('.mon-error')).toContainText('数据已过期');
    await expect(page.locator('.mon-graph').first()).toContainText('已过期');
    await expect(page.locator('.mon-graph').first()).not.toContainText('WebSocket');
    // The Agent now reports every 75 s. The latest sample is 120 s old, fresh
    // under that policy even though the fleet preview had used a 90 s TTL.
    await expect.poll(() => Boolean(recover)).toBe(true);
    recover!();
    await expect(page.locator('.mon-graph').first()).toContainText('75s WebSocket');
    await expect(page.locator('.mon-error')).toHaveCount(0);
    await page.getByRole('button', { name: '历史统计' }).click();
    const summaryDialog = page.getByRole('dialog', { name: '历史统计' });
    await expect(summaryDialog.locator('table').first()).toBeVisible();
    await summaryDialog.getByLabel('查询范围').selectOption('custom');
    const summaryApi = page.waitForResponse((r) => r.url().includes('/metrics/summary?from='));
    await summaryDialog.getByRole('button', { name: '查询' }).click();
    const res = await summaryApi;
    expect(res.ok()).toBeTruthy();
    expect(new URL(res.url()).searchParams.has('to')).toBe(true);
    await expect(summaryDialog.locator('tbody tr')).toHaveCount(6);
    // Exercise paging and fixed bounds separately from the empty backend store.
    const to = new Date().toISOString(),
      from = new Date(Date.now() - 3600000).toISOString();
    const readings = [24, 43, 17];
    const baseValues = { cpu: 1, ram: 1.5, disk: 2, rx: 18000, tx: 3000, containers: 0 };
    const stats = Object.fromEntries(
      Object.entries(baseValues).map(([key, m]) => [
        key,
        { min: 17 * m, max: 43 * m, avg: 28 * m, count: 3 },
      ]),
    );
    const samples = readings.map((r, i) => ({
      sampled_at: new Date(Date.parse(to) - i * 1200000).toISOString(),
      source: i === 2 ? 'archive' : 'raw',
      ...Object.fromEntries(Object.entries(baseValues).map(([key, m]) => [key, m * r])),
    }));
    await page.route('**/api/v1/hosts/*/metrics/summary?*', (r) => {
      const q = new URL(r.request().url()).searchParams;
      const second = q.get('cursor') === 'older';
      if (!second && !q.get('range')) {
        expect(q.get('from')).toBe(from);
        expect(q.get('to')).toBe(to);
      }
      return r.fulfill({
        json: {
          from,
          to,
          aggregates: stats,
          items: second ? samples.slice(2) : samples.slice(0, 2),
          next_cursor: second ? null : 'older',
          representative_samples: 1,
        },
      });
    });
    await summaryDialog.getByLabel('查询范围').selectOption('1h');
    await summaryDialog.getByRole('button', { name: '查询' }).click();
    const points = summaryDialog.locator('.mon-points tbody tr');
    await expect(points).toHaveCount(2);
    await expect(summaryDialog.locator('tbody tr').first()).toContainText('28%');
    await summaryDialog.screenshot({ path: info.outputPath('history.png') });
    await summaryDialog.getByRole('button', { name: '下一页' }).click();
    await expect(points).toHaveCount(1);
    await expect(points).toContainText('归档');
    await summaryDialog.getByRole('button', { name: '上一页' }).click();
    await expect(points).toHaveCount(2);
    await summaryDialog.getByRole('button', { name: '关闭' }).click();
    await page.getByRole('button', { name: '采集与告警' }).click();
    const settings = page.getByRole('dialog', { name: '采集与告警' });
    await settings.getByLabel('采集周期（秒）').fill('75');
    await settings.getByLabel('CPU (%)').fill('88');
    await settings.getByLabel('告警静默').selectOption('900');
    await settings.screenshot({ path: info.outputPath('policy.png') });
    page.once('dialog', (d) => d.accept());
    await settings.getByRole('button', { name: '保存设置' }).click();
    await expect(settings).toHaveCount(0);
    const changed = await (await page.request.get(api + '/hosts/' + h.id + '/metrics/policy')).json();
    expect(changed.overrides).toMatchObject({ interval_secs: 75, cpu: 88 });
    expect(changed.effective.mute_until).toBeGreaterThan(Date.now() / 1000);
    const issued = await post('/clients', {
      name: 'Service fixture',
      host_ids: [h.id],
      days: 7,
      scopes: ['diagnose', 'shell', 'monitor'],
      password,
    });
    const second = await post('/hosts', {
      name: 'Second fixture', hostname: '127.0.0.1', port: 1, username: 'fixture',
      auth_type: 'password', password: randomBytes(20).toString('hex'),
    });
    await post('/hosts/' + second.id + '/trust-key', {
      algorithm: 'ssh-ed25519', fingerprint: 'SHA256:secondfixtureonly',
    });
    await page.locator('.rail nav').getByRole('button', { name: '账号与安全' }).click();
    await page.locator('.identity-nav').getByText('API 与客户端').click();
    const clients = page.locator('section.ca');
    await expect(clients.locator('.ca-auth')).toContainText('已解锁');
    const collection = clients.locator('.ca-collection');
    const expand = collection.getByRole('button', { name: '独立采集授权' });
    await expand.click();
    await expect(collection.locator('.ca-grant')).toHaveCount(2);
    await collection.getByRole('button', { name: '选择可授权主机' }).click();
    await collection.getByRole('button', { name: '授权 · 2' }).click();
    await expect(collection.locator('form code')).toHaveCount(2);
    await collection.locator('[name=pw]').fill(password);
    page.once('dialog', (d) => d.accept());
    await collection.locator('form').getByRole('button', { name: '授权' }).click();
    await expect(collection.locator('.ca-grant')).toContainText(['已授权','已授权']);
    await expand.click();
    await clients.getByRole('button', { name: '无人值守' }).click();
    const panel = clients.locator('.ca-service');
    await expect(panel).toContainText('服务密钥可用');
    const change = async (action: string, verify: boolean) => {
      if (verify) {
        await panel.getByRole('button', { name: action, exact: true }).click();
        await panel.locator('[name=pw]').fill(password);
      }
      page.once('dialog', (d) => d.accept());
      const response = page.waitForResponse(
        (r) => r.url().endsWith('/unattended') && r.request().method() === 'POST',
      );
      await (verify ? panel.locator('form') : panel)
        .getByRole('button', { name: action, exact: true })
        .click();
      expect((await response).status()).toBe(200);
    };
    await panel.getByRole('button', { name: '独立读取结果' }).click();
    await change('授权', true);
    await expect(panel.locator('.ca-grant')).toContainText('已授权');
    await panel.getByRole('button', { name: 'SSH 执行' }).click();
    await expect(panel.locator('.ca-grant')).toContainText('未单独授权');
    await change('授权', true);
    await expect(panel.locator('.ca-grant')).toContainText('已授权');
    const shot = async (name: string) => {
      expect(await clients.locator('input[type=password],.ca-issued').count()).toBe(0);
      if (name === 'mobile-locked') await panel.scrollIntoViewIfNeeded();
      await expect(page.getByText('采集与告警设置已保存')).toHaveCount(0);
      await page.screenshot({
        path: info.outputPath(name + '.png'),
        mask: [clients.locator('.ca-key header code')],
        maskColor: '#475568',
        animations: 'disabled',
      });
      expect(await clients.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
    };
    await shot('granted');
    await change('锁定', false);
    await expect(panel.locator('.ca-grant')).toContainText('已锁定');
    await page.setViewportSize({ width: 375, height: 810 });
    await shot('mobile-locked');
    await change('解锁', true);
    await expect(panel.locator('.ca-grant')).toContainText('已授权');
    await change('重新加密', true);
    await expect(panel.locator('form')).toHaveCount(0);
    await expect(panel.locator('.ca-grant')).toContainText('已授权');
    await change('撤销授权', false);
    await expect(panel.locator('.ca-grant')).toContainText('未单独授权');
    await page.setViewportSize({ width: 1360, height: 880 });
    await change('授权', true);
    await expect(panel.locator('.ca-grant')).toContainText('已授权');
    await clients.getByRole('button', { name: '轮换与权限' }).click();
    const rotate = clients.locator('form');
    await rotate.getByLabel('Shell 命令执行').uncheck();
    await rotate.getByLabel('只读诊断').uncheck();
    await rotate.getByLabel('容器启停与重启').check();
    await rotate.locator('[name=pw]').fill(password);
    page.once('dialog', (d) => d.accept());
    await rotate.getByRole('button', { name: '确认轮换' }).click();
    const token = await clients.locator('.ca-issued code').innerText();
    expect(token !== issued.token && token.startsWith('olk_')).toBe(true);
    const identity = (key: string) =>
      fetch(api + '/client/whoami', { headers: { Authorization: 'Bearer ' + key } });
    expect((await identity(issued.token)).status).toEqual(401);
    expect((await (await identity(token)).json()).scopes).toEqual(['containers', 'monitor']);
    const serviceState = await (await page.request.get(api + '/clients/' + issued.id + '/unattended')).json();
    expect(serviceState.hosts[0].status).toBe('manual');
    await clients.locator('.ca-issued').getByRole('button', { name: '已保存，隐藏' }).click();
    let cancelled = false;
    await page.route('**/api/v1/clients', async (route) => {
      const res = await route.fetch();
      const json = await res.json();
      json.requests = ['queued', 'timeout', 'success'].map((state, i) => ({
        id: 'test-' + i,
        key_id: issued.id,
        key_name: 'Transient',
        host_id: h.id,
        request_id: 'request_' + i,
        status: ['running', 'unknown', 'success'][i],
        state: !i && cancelled ? 'cancelled' : state,
        tool: 'server_exec',
        mode: 'direct',
        created: Math.floor(Date.now() / 1000),
      }));
      await route.fulfill({ json });
    });
    await page.route('**/api/v1/clients/requests/test-0/cancel', (route) => {
      expect(route.request().method()).toBe('POST');
      cancelled = true;
      return route.fulfill({ json: { status: 'cancelled' } });
    });
    await page.route('**/api/v1/clients/requests/test-2', (route) =>
      route.fulfill({
        json: {
          result: { exit_code: 0, stdout: '正常😀', stderr: 'olk_' + 'a'.repeat(43), stderr_truncated: true },
        },
      }),
    );
    await clients.getByRole('button', { name: '审批与执行' }).click();
    await expect(clients.locator('.ca-stack')).toContainText('排队中');
    await expect(clients.locator('.ca-stack')).toContainText('已超时');
    page.once('dialog', (d) => d.accept());
    await clients.getByRole('button', { name: '取消排队' }).click();
    await expect(clients.locator('.ca-stack')).toContainText('已取消');
    await clients
      .locator('.ca-stack article')
      .filter({ hasText: 'request_2' })
      .getByRole('button', { name: '查看结果' })
      .click();
    await expect(clients.locator('.ca-report-stream')).toHaveText(['正常😀', '[REDACTED]']);
    await expect(clients.locator('.ca-activity-list')).toContainText('输出已截断');
    await page.unroute('**/api/v1/clients');
    // Database-only keys can delegate SSH independently of shell and monitoring.
    await post('/clients', { name: 'DB fixture', host_ids: [h.id], days: 1, scopes: ['database'], password });
    await clients.getByRole('button', { name: '访问密钥', exact: true }).click();
    await clients.getByRole('button', { name: '刷新', exact: true }).first().click();
    const dbKey = clients.locator('.ca-key').filter({ hasText: 'DB fixture' });
    await dbKey.getByRole('button', { name: '无人值守' }).click();
    await change('授权', true);
    await expect(panel.locator('.ca-grant')).toContainText('已授权');
    await post('/auth/logout', {});
    expect((await identity(token)).status).toEqual(200);
    expect(errors).toEqual([]);
  } finally {
    peer.close();
    backend.kill();
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
