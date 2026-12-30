import { randomBytes, createHmac } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });

async function listen(server: Server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return '127.0.0.1:' + (server.address() as { port: number }).port;
}
test('workspace · isolated vault, attachments, Markdown, saved chat, incidents and mobile navigation', async ({
  page,
}, info) => {
  test.setTimeout(240000);
  page.setDefaultTimeout(20000);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-ui-'));
  const errors: string[] = [];
  const snapshot = async (name: string) => page.screenshot({ path: info.outputPath(name + '.png') });
  page.on('pageerror', (e) => errors.push(e.message));
  let providerRequest = '',
    delayed = 0;
  const answer = [
    '## 服务拓扑',
    '',
    '流量由 **网关** 进入 API，调用数据库。',
    '',
    '| 服务 | CPU |',
    '| --- | ---: |',
    '| API | 42% |',
    '',
    '```bash',
    'docker compose ps',
    '```',
    '',
    '```mermaid',
    'flowchart LR',
    '  A[Gateway] --> B[API] --> C[(Database)]',
    '```',
    '',
    '行内公式 $x^2$',
    '',
    '![Preview](https://example.org/check.png)',
    '',
    '<script>alert(1)</script>',
  ].join('\n');
  const upstream = createServer(async (req, res) => {
    if (req.url?.endsWith('/models')) return res.end('{"data":[{"id":"gpt-4o"}]}');
    providerRequest = '';
    for await (const part of req) providerRequest += part.toString();
    if (providerRequest.includes('resume-test')) {
      delayed++;
      const part = (content: string) =>
        'data: ' + JSON.stringify({ choices: [{ delta: { content } }] }) + '\n\n';
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write(part('第一段已收到'));
      setTimeout(() => res.end(part('，后台完成') + 'data: [DONE]\n\n'), 4200);
      return;
    }
    const frame = Buffer.from(
      'data: ' +
        JSON.stringify({
          choices: [
            {
              delta: {
                content: answer,
                images: [
                  {
                    image_url: {
                      url: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p9sAAAAASUVORK5CYII=',
                    },
                  },
                ],
              },
            },
          ],
        }) +
        '\n\ndata: [DONE]\n\n',
    );
    const cut = frame.indexOf('服') + 1;
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    if (providerRequest.includes('image-away')) {
      res.write('data: ' + JSON.stringify({ choices: [{ delta: { content: 'generating' } }] }) + '\n\n');
      setTimeout(() => res.end(frame), 2500);
      return;
    }
    res.write(frame.subarray(0, cut));
    setTimeout(() => res.end(frame.subarray(cut)), 60);
  });
  const model = await listen(upstream);
  const socket = createServer();
  const bind = await listen(socket);
  socket.close();
  const base = 'http://' + bind;
  const backend = spawn(resolve('../target/debug/aegis-ssh'), [], {
    cwd: resolve('..'),
    env: {
      ...process.env,
      AEGIS_DATA_DIR: dir,
      AEGIS_BIND: bind,
      AEGIS_SECURE_COOKIE: 'false',
      AEGIS_MONITOR_BG_SECS: '300',
      OPSLINK_BACKUP_KEY: randomBytes(32).toString('hex'),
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
    await page.goto(base);
    await page.locator('.auth-card').waitFor();
    await snapshot('login');
    await page.locator('[name=username]').fill('owner7');
    await page.locator('[name=login-pass]').fill('fixture-user-pass-918');
    await page.locator('[name=repeat]').fill('fixture-user-pass-918');
    await page.locator('.auth-card button[type=submit]').click();
    await expect(page.locator('.mon-zero').getByRole('button', { name: '添加主机' })).toBeVisible({ timeout: 30000 });
    const post = async (path: string, data: unknown) => {
      const r = await page.request.post(base + '/api/v1' + path, { data });
      expect(r.ok(), await r.text()).toBeTruthy();
      return r.json();
    };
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
    await post('/ai/providers', {
      name: 'Ops Test',
      provider_type: 'openai',
      api_key: 'fake-key',
      base_url: 'http://' + model + '/v1',
      model: 'gpt-4o',
      proxy_mode: 'direct',
    });
    await page.reload();
    await expect(page.locator('.fleet-table tbody tr')).toHaveCount(6);
    await page.getByRole('button', { name: '主机库', exact: true }).click();
    await expect(page.locator('.host-connect small').first()).toHaveText('ops@192.0.2.10:22');
    await snapshot('hosts');
    await page.keyboard.press('Alt+b');
    await expect(page.locator('nav')).toHaveCount(0);
    await page.reload();
    await expect(page.locator('.fleet-table tbody tr')).toHaveCount(6);
    await expect(page.locator('nav')).toHaveCount(0);
    await page.keyboard.press('Alt+b');
    await page.getByRole('button', { name: '主机库', exact: true }).click();
    await page.locator('.search-box input').fill('cache');
    await expect(page.locator('.host-tile')).toHaveCount(1);
    await page.locator('.host-tile footer button').last().click();
    await page.locator('.composer').waitFor();
    await expect(page.locator('.scope-strip').getByText('cache-prod', { exact: true })).toHaveClass(
      /text-primary/,
    );
    await snapshot('assistant');
    await page.getByRole('button', { name: '沉浸模式' }).click();
    await expect(page.locator('.ai-space.immersive')).toHaveCSS('position', 'fixed');
    await expect(page.locator('.scope-strip')).toBeHidden();
    await page.keyboard.press('Escape');
    const nav = (name: string) => page.locator('.rail nav').getByRole('button', { name, exact: true }).click();
    await nav('AI 管理中心');
    const admin = page.locator('.ai-center');
    await expect(admin.locator('.aia-provider')).toHaveCount(1);
    await admin.getByRole('button', { name: '测试连接 Ops Test' }).click();
    await expect(admin.locator('.aia-ok')).toHaveAttribute('title', /HTTP 200/);
    await snapshot('models');
    await admin.getByRole('button', { name: '高级设置' }).click();
    await admin.getByRole('button', { name: /场景路由/ }).click();
    await admin.locator('select[name=model]').selectOption({ index: 1 });
    await admin.locator('select[name=strategy]').selectOption('failover');
    await admin.getByRole('button', { name: '保存' }).click();
    await expect(page.getByText('已保存', { exact: true })).toBeVisible();
    const routing = await (await page.request.get(base + '/api/v1/ai/routing/scenarios')).json();
    expect(routing.routes).toContainEqual(expect.objectContaining({
      scenario: 'image_gen',
      primary_model_id: 'gpt-4o',
      strategy: 'failover',
      allow_cross_provider: false,
    }));
    await snapshot('routing');
    await admin.getByRole('button', { name: '模型服务' }).click();
    const provider = (await (await page.request.get(base + '/api/v1/ai/providers')).json())[0];
    const changed = await page.request.post(base + '/api/v1/ai/models/discover', {
      data: {
        provider_type: 'openai',
        provider_id: provider.id,
        base_url: 'http://127.0.0.1:1/v1',
        proxy_mode: 'direct',
      },
    });
    expect(changed.status()).toBe(400);
    expect(await changed.text()).toContain('Re-enter API key');
    // The per-provider diagnostics are still available through the compatible REST endpoints.
    const proxy = await post('/ai/proxy/test', {
      proxy_mode: 'custom',
      custom_proxy_url: 'http://127.0.0.1:1',
      target_url: 'http://' + model + '/v1/models',
    });
    expect(proxy.ok).toBe(false);
    expect(proxy.message).toContain('TCP connection refused');
    const detected = await post('/ai/models/detect', {
      provider_type: 'openai',
      provider_id: provider.id,
      base_url: 'http://' + model + '/v1',
      proxy_mode: 'direct',
    });
    expect(detected.protocol).toBe('OpenAI compatible');
    expect(detected.result.models).toContainEqual(expect.objectContaining({ id: 'gpt-4o' }));
    await admin.getByRole('button', { name: '编辑 Ops Test' }).click();
    await expect(page.getByRole('dialog')).toContainText('编辑服务');
    await snapshot('provider');
    await page.keyboard.press('Escape');
    await nav('AI Copilot');
    await page.locator('.scope-strip').click();
    await page.getByRole('button', { name: '仅对话', exact: true }).click();
    await page.getByRole('button', { name: '运维面板' }).click();
    await page.locator('.composer input[type=file][hidden]').setInputFiles([
      {
        name: 'trace.log',
        mimeType: 'text/plain',
        buffer: Buffer.from('password=fixture_should_not_leak\nload=high'),
      },
      {
        name: 'tiny.png',
        mimeType: 'image/png',
        buffer: Buffer.from(
          'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p9sAAAAASUVORK5CYII=',
          'base64',
        ),
      },
    ]);
    await expect(page.locator('.composer .chat-files strong')).toHaveCount(2);
    await expect(page.locator('.composer').getByRole('button', { name: /GitHub/ })).toHaveCount(0);
    await page
      .locator('.composer input[type=file][hidden]')
      .setInputFiles([{ name: 'foo.txt', mimeType: 'text/plain', buffer: Buffer.from('hello-file') }]);
    await expect(page.locator('.composer .chat-files strong')).toHaveCount(3);
    let remote = 0;
    await page.route('https://example.org/**', (route) => {
      remote++;
      return route.abort();
    });
    await page.locator('.composer textarea').fill('绘制架构图并给出诊断建议');
    await snapshot('composer');
    await page.locator('.composer button[type=submit]').click();
    await expect(page.locator('.prose-ops h2')).toHaveText('服务拓扑');
    expect(providerRequest).toContain('image_url');
    expect(providerRequest).toContain('hello-file');
    expect(providerRequest).toContain('[REDACTED]');
    expect(providerRequest).not.toContain('fixture_should_not_leak');
    expect(providerRequest).not.toContain('cache-prod');
    await expect(page.locator('.prose-ops table')).toBeVisible();
    await expect(page.locator('.prose-ops code.hljs')).toBeVisible();
    await expect(page.locator('.katex').first()).toBeVisible();
    await expect(page.locator('.diagram img')).toBeVisible();
    await expect
      .poll(() => page.locator('.diagram img').evaluate((el: HTMLImageElement) => el.naturalWidth))
      .toBeGreaterThan(0);
    expect(remote).toBe(0);
    await snapshot('conversation');
    await page.getByRole('button', { name: '沉浸模式' }).click();
    await snapshot('focus');
    await page.getByRole('button', { name: '运维面板' }).click();
    await page.getByRole('button', { name: '任务', exact: true }).click();
    const tasks = page.getByRole('dialog', { name: 'AI 后台任务' });
    await expect(tasks).toContainText('已完成');
    await snapshot('tasks');
    await tasks.getByRole('button', { name: '关闭弹窗' }).click();
    await page.keyboard.press('Escape');
    await page.reload();
    await page.locator('.rail nav button').filter({ hasText: 'AI Copilot' }).click();
    await expect(page.locator('.chat-feed .chat-files strong')).toHaveCount(3);
    await expect(page.locator('.prose-ops h2')).toHaveText('服务拓扑');
    await expect(page.locator('.model-image img')).toBeVisible();
    const link = await page.locator('.chat-files a').first().getAttribute('href');
    expect(await (await page.request.get(base + link)).text()).toContain('[REDACTED]');
    const imageSrc = await page.locator('.model-image img').getAttribute('src');
    if (imageSrc?.startsWith('/')) expect((await page.request.get(base + imageSrc)).ok()).toBeTruthy();
    await page.locator('.composer textarea').fill('resume-test');
    await page.locator('.composer button[type=submit]').click();
    await expect(page.locator('.chat-feed')).toContainText('第一段已收到');
    await page.reload();
    await nav('AI Copilot');
    await expect(page.locator('.chat-feed')).toContainText('第一段已收到');
    await expect
      .poll(async () => (await (await page.request.get(base + '/api/v1/ai/runs')).json()).sessions.length)
      .toBe(1);
    await expect(page.locator('.chat-feed')).toContainText('后台完成', { timeout: 11000 });
    expect(delayed).toBe(1);
    await page.locator('.composer textarea').fill('resume-test-2');
    await page.locator('.composer button[type=submit]').click();
    await expect.poll(() => delayed).toBe(2);
    await page.locator('.composer').getByRole('button', { name: '停止生成' }).click();
    await expect(page.locator('.chat-feed')).toContainText('Cancelled by user');
    let historyTick = 0;
    const now = new Date().toISOString();
    const samples = Array.from({ length: 60 }, (_, i) => ({
      sampled_at: new Date(Date.now() - (60 - i) * 20000).toISOString(),
      cpu_percent: 35 + Math.sin(i * 0.7) * 11 + (i % 9),
      mem_used_percent: 74 - (i % 6),
      mem_used_kb: 2000000,
      mem_total_kb: 3000000,
      net_rx_bps: Math.abs(Math.sin(i * 0.32)) * 80000,
      net_tx_bps: 30000 + (i % 9) * 2000,
      disk_max_percent: 88,
      containers: Array.from({ length: 13 }, (_, k) => ({
        id: 'container-' + k,
        name: k === 12 ? 'tiny-agent' : 'service-' + k,
        state: 'running',
        mem_mib: k === 12 ? 0.0025 + i * 0.00001 : 1700 / (k + 1) + Math.sin(i * 0.28 + k) * 40,
        cpu_percent: k + (i % 7),
      })),
    }));
    await page.route('**/api/v1/monitor/**', (r) => {
      const url = r.request().url();
      if (url.includes('history')) {
        historyTick++;
        samples.at(-1)!.containers[12].mem_mib = 0.004 * historyTick;
        samples.at(-1)!.sampled_at = new Date().toISOString();
      }
      const incident = {
        id: 1,
        host_id: hosts[0].id,
        host_name: hosts[0].name,
        severity: 'warning',
        message: 'Disk / · 88%',
        started_at: now,
        last_seen: now,
        resolved_at: null,
      };
      const items = hosts.slice(0, 4).map((h) => ({
        host_id: h.id,
        name: h.name,
        hostname: h.hostname,
        port: h.port,
        snapshot: {
          ...samples.at(-1),
          sampled_at: new Date().toISOString(),
          cpu_cores: 4,
          ports: [],
          disks: [{ used_percent: 88, mount_point: '/', filesystem: '/dev/sda' }],
          containers: [],
        },
      }));
      const data = url.includes('incidents')
        ? [incident]
        : url.includes('history')
          ? {
              range: '15m',
              generated_at: new Date().toISOString(),
              hosts: items.map((h, i) => ({
                ...h,
                points: i === 0 ? samples : samples.map((p) => ({ ...p, containers: [] })),
              })),
            }
          : {
              hosts: items,
              total_hosts: 4,
              online_hosts: 4,
              avg_cpu_percent: 38,
              max_cpu_percent: 60,
              mem_used_percent: 65,
              used_mem_kb: 8000000,
              total_mem_kb: 12000000,
              alerts: [incident],
            };
      return r.fulfill({ json: data });
    });
    await page.locator('nav button').filter({ hasText: '监控' }).click();
    await page.locator('.incidents summary').click();
    await expect(page.locator('.incident-row')).toBeVisible();
    await page.locator('svg.cursor-crosshair').first().hover();
    await expect(page.getByRole('tooltip')).toBeVisible();
    await expect(page.locator('.liquid').first()).toBeVisible();
    await snapshot('monitor');
    await page.getByLabel('按主机筛选容器').selectOption(hosts[0].id);
    await page.locator('.du-rank').click();
    const rows = page.locator('.container-list button');
    await expect(rows).toHaveCount(13);
    await expect(page.locator('.container-trend svg.cursor-crosshair > g')).toHaveCount(13);
    const tip = page.locator('.container-hint'),
      trend = page.locator('.container-trend svg.cursor-crosshair');
    const verifyTip = async (n: number) => {
      await trend.hover();
      await expect(tip.locator('li')).toHaveCount(n);
      await expect(tip.locator('li').filter({ hasText: 'tiny-agent' })).toContainText('KiB');
      expect(
        await tip.evaluate((el) => {
          const rect = el.getBoundingClientRect();
          return (
            rect.left >= 0 &&
            rect.top >= 0 &&
            rect.right <= innerWidth &&
            rect.bottom <= innerHeight &&
            el.scrollHeight <= el.clientHeight &&
            el.scrollWidth <= el.clientWidth &&
            [...el.querySelectorAll('li')].every((item) => {
              const r = item.getBoundingClientRect();
              return r.bottom <= rect.bottom && r.top >= rect.top && r.right <= rect.right;
            })
          );
        }),
      ).toBeTruthy();
    };
    await verifyTip(13);
    await expect(page.locator('.container-trend .chart-legend')).not.toContainText('service-');
    expect((await tip.boundingBox())!.height).toBeGreaterThan(300);
    await snapshot('tooltip');
    await trend.click();
    await page.keyboard.press('Escape');
    await expect(tip).toHaveCount(0);
    await rows.last().click();
    await expect(page.locator('.container-trend svg.cursor-crosshair > g')).toHaveCount(1);
    await expect(page.locator('.du-readout')).toContainText('KiB');
    const firstAmount = await rows.last().locator('b').textContent();
    await expect(rows.last().locator('b')).not.toHaveText(firstAmount!, { timeout: 9000 });
    await snapshot('containers');
    await rows.last().click();
    await page.mouse.move(15, 15);
    await page.waitForTimeout(250);
    await snapshot('all-containers');
    for (const point of samples) {
      for (let i = 0; i < 40; i++)
        point.containers.push({ ...point.containers[i % 12], name: 'cache-' + i, id: 'cache-' + i });
    }
    await expect(rows).toHaveCount(53, { timeout: 12000 });
    await verifyTip(53);
    expect((await tip.boundingBox())!.width).toBeGreaterThan(500);
    await snapshot('tooltip-53');
    await page.mouse.move(10, 10);

    let monitorAttempts = 0;
    await page.routeWebSocket(/\/api\/v1\/ws\/monitor\//, (socket) => {
      if (++monitorAttempts === 1) {
        void socket.close({ code: 1012, reason: 'restart fixture' });
        return;
      }
      const shot = {
        ...samples.at(-1),
        host_id: decodeURIComponent(new URL(socket.url()).pathname.split('/').pop()!),
        ports: [],
        containers: [],
        load1: 0.2,
        load5: 0.35,
        load15: 0.1,
        cpu_cores: 8,
        os_info: 'Linux',
        uptime_secs: 4000,
        swap_total_kb: 1024,
        swap_used_kb: 0,
        disks: [
          {
            used_percent: 88,
            mount_point: '/mnt/stack/' + 'production-data-'.repeat(11),
            filesystem: '/dev/disk/by-id/' + 'abcde'.repeat(22),
            used_kb: 12000234,
            total_kb: 14444222,
          },
        ],
      };
      socket.send(JSON.stringify({ type: 'history', samples: [shot], interval_secs: 2 }));
      socket.send(
        JSON.stringify({
          type: 'snapshot',
          data: {
            ...shot,
            sampled_at: new Date().toISOString(),
            disks: [{ ...shot.disks[0], used_percent: 89 }],
          },
        }),
      );
    });
    await page.getByRole('button', { name: '单机详情', exact: true }).click();
    const mount = page.locator('.mount-line');
    await expect(mount).toContainText('89%', { timeout: 11000 });
    expect(monitorAttempts).toBeGreaterThanOrEqual(2);
    await mount.scrollIntoViewIfNeeded();
    expect(await mount.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBeTruthy();
    await snapshot('mount');
    await page.getByRole('button', { name: /多机总览/ }).click();
    await page.locator('.incidents summary').click();
    await page.locator('.incident-row button').click();
    await expect(page.locator('.composer textarea')).toHaveValue(/get_metric_history/);
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(page.locator('.rail')).toHaveCount(0);
    await expect(page.locator('.chat-body aside')).toHaveCount(0);
    await snapshot('mobile');
    await page.locator('.workbar button').first().click();
    await page.getByRole('button', { name: '主机库', exact: true }).click();
    await expect(page.locator('.host-tile')).toHaveCount(6);
    await snapshot('mobile-hosts');
    await page.setViewportSize({ width: 1360, height: 900 });
    const sent: string[] = [];
    await page.routeWebSocket(/\/api\/v1\/ws\/terminal\//, (socket) => {
      socket.onMessage((frame) => {
        if (typeof frame !== 'string') sent.push(frame.toString());
        else if (frame.includes('resize')) {
          const row = Buffer.from('echo OpsLink 中文😀\r\n');
          for (const byte of row) socket.send(Buffer.from([byte]));
        }
      });
      socket.send(JSON.stringify({ type: 'ready', active_channels: 1 }));
    });
    await page.locator('.host-connect').first().click();
    const terminal = page.locator('.xterm-screen').first();
    await expect(terminal).toBeVisible();
    await expect(page.locator('.command-line input').first()).toBeVisible();
    const rect = (await terminal.boundingBox())!;
    await page.mouse.move(rect.x + 1, rect.y + 7);
    await page.mouse.down();
    await page.mouse.move(rect.x + 214, rect.y + 7, { steps: 10 });
    await page.mouse.up();
    await page.mouse.click(rect.x + 40, rect.y + 7, { button: 'right' });
    await expect(page.locator('.command-line input').first()).toHaveValue(/echo OpsLink 中文😀/);
    expect(sent).toEqual([]);
    await snapshot('terminal');
    await page.locator('.command-line input').first().press('Enter');
    await expect.poll(() => sent.join('')).toContain('echo OpsLink 中文😀\r');
    await nav('运维中心');
    await expect(page.locator('.ops-cards button')).toHaveCount(6);
    await page.locator('.ops-tabs button').nth(2).click();
    await page.getByText('立即备份').click();
    await expect(page.locator('.ops details').first()).toContainText('success', { timeout: 12000 });
    await expect(page.locator('.ops details').first()).toContainText('SQLite integrity_check');
    await post('/ops/runbooks', { title: 'disk pressure', body: 'check sizes' });
    const job = await post('/ops/run/inspection', {});
    await expect
      .poll(
        async () =>
          (await (await page.request.get(base + '/api/v1/ops/history')).json()).find(
            (j: { id: number }) => j.id === job.id,
          )?.status,
      )
      .toBe('success');
    await page.locator('.ops-tabs button').nth(0).click();
    await page.route('**/api/v1/ops/status', (r) =>
      r.fulfill({
        json: {
          hosts: hosts.map((h, i) => ({
            id: h.id,
            name: h.name,
            live: true,
            cpu: 17 + 12 * i,
            ram: 68 - 4 * i,
            disk: 48 + 7 * i,
            total: 6,
            running: 6,
            time: now,
            alerts: i === 5 ? 1 : 0,
            persistent: i < 3,
          })),
          interval: 20,
          scheduler: { active: 0, next_inspection: Math.floor(Date.now() / 1000) + 1800 },
        },
      }),
    );
    await page.route('**/api/v1/ops/metrics/**', (r) =>
      r.fulfill({
        json: samples.map((s) => ({
          time: Date.parse(s.sampled_at) / 1000,
          cpu: s.cpu_percent,
          ram: s.mem_used_percent,
          disk: 48,
        })),
      }),
    );
    await nav('账号与安全');
    await nav('运维中心');
    await expect(page.locator('.ops .dot.up')).toHaveCount(6);
    await snapshot('operations');
    await nav('项目与部署');
    await page.locator('.proj-tabs nav').getByRole('button', { name: 'Compose', exact: true }).click();
    await page.route('**/api/v1/hosts/*/compose', (r) =>
      r.fulfill({
        json:
          r.request().postDataJSON().action === 'list'
            ? [{ Name: 'web', Status: 'running(2)', ConfigFiles: '/app/compose.yml' }]
            : ['topology', 'registry'].includes(r.request().postDataJSON().action)
              ? {
                  services: [
                    {
                      name: 'gateway',
                      image: 'nginx:stable',
                      networks: ['public'],
                      depends: ['api'],
                      status: 'current',
                      local: 'sha256:88a7cce051ef',
                      remote: 'sha256:88a7cce051ef',
                    },
                    {
                      name: 'api',
                      image: 'example/api:latest',
                      networks: ['public', 'backend'],
                      depends: ['db'],
                      status: 'changed',
                      local: 'sha256:2dcf523aaf95',
                      remote: 'sha256:1111a334f773',
                    },
                  ],
                }
              : { output: 'service running' },
      }),
    );
    await page.locator('.compose-controls').getByRole('button', { name: '发现项目', exact: true }).click();
    await page.getByText('服务依赖', { exact: true }).click();
    await expect(page.locator('.ops-panel .nova-list')).toContainText('→ db');
    await page.getByText('检查镜像更新', { exact: true }).click();
    await expect(page.locator('.ops-panel .nova-list')).toContainText('摘要不同');
    await snapshot('docker');
    await page.getByText('服务状态', { exact: true }).click();
    await expect(page.locator('.proj-compose-pane pre')).toHaveText('service running');
    await page.getByText('重启', { exact: true }).click();
    await expect(page.locator('.ops-confirm button').first()).toBeDisabled();
    await snapshot('compose');
    await nav('账号与安全');
    await snapshot('users');
    // Disconnect the observer, lock the vault and fetch the image only after unlocking.
    const detached = {
      session_id: 'fixture-image',
      messages: [{ role: 'user', content: 'image-away' }],
    };
    const tab = await page.context().newPage();
    await tab.goto(base);
    await tab.evaluate(async (body) => {
      const r = await fetch('/api/v1/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!r.ok) throw new Error(await r.text());
      await r.body!.getReader().read();
    }, detached);
    await tab.close();
    expect((await page.request.post(base + '/api/v1/ai/chat', { data: detached })).status()).toBe(409);
    // Enrollment, locked push, replay and revocation are covered together in monitor-deployment.
    const legacy = await page.request.get(base + '/api/v1/agent/download');
    expect((await legacy.text()).includes('===AEGIS_CPU===')).toBeFalsy();
    const issue = await page.request.post(base + '/api/v1/hosts/' + hosts[0].id + '/agent', { data: { action: 'issue' } });
    expect(issue.status()).toBe(400);
    await post('/auth/lock', {});
    await page.waitForTimeout(3000);
    await post('/auth/login', { username: 'owner7', password: 'fixture-user-pass-918' });
    const detail = await (await page.request.get(base + '/api/v1/ai/sessions/fixture-image')).json();
    expect(detail.running).toBe(false);
    expect(detail.messages).toHaveLength(2);
    const generated = detail.messages[1].attachments[0];
    const png = await page.request.get(base + '/api/v1/ai/files/' + generated.id);
    expect(png.ok()).toBe(true);
    expect((await png.body()).subarray(1, 4).toString()).toBe('PNG');
    await page.reload();
    await nav('账号与安全');
    const account = {
      username: 'owner7',
      role: 'admin',
      action: 'create',
      password: 'fixture-user-pass-918',
    };
    await page.getByText('修改 ID、密码与验证器').click();
    await page.getByText('扫码绑定身份验证器', { exact: false }).first().click();
    await expect(page.locator('.otp-enroll svg')).toBeVisible();
    expect(
      (
        await page.request.post(base + '/api/v1/auth/users', {
          data: { ...account, username: 'duplicate' },
        })
      ).status(),
    ).toBe(409);
    const secret = (await page.locator('.otp-enroll .seed').textContent())!;
    const bits = Array.from(secret, (c) =>
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0'),
    ).join('');
    const key = Buffer.from(bits.match(/.{8}/g)!.map((v) => parseInt(v, 2)));
    const totp = (key: Buffer, delta = 0) => {
      const counter = Buffer.alloc(8);
      counter.writeBigInt64BE(BigInt(Math.floor(Date.now() / 30000) + delta));
      const mac = createHmac('sha1', key).update(counter).digest(),
        offset = mac[19] & 15;
      return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
    };
    expect(
      (
        await page.request.post(base + '/api/v1/auth/profile', {
          data: {
            username: account.username,
            current_password: account.password,
            password: 'short',
          },
        })
      ).status(),
    ).toBe(400);
    const recovery = await post('/auth/recovery', { password: account.password });
    expect(recovery.codes).toHaveLength(6);
    await post('/auth/profile', {
      secret,
      code: totp(key),
      current_password: account.password,
      username: 'owner8',
      password: 'second-fixture-only-pass',
    });
    const oldLogin = await page.request.post(base + '/api/v1/auth/login', { data: account });
    expect(oldLogin.status()).toBe(401);
    account.username = 'owner8';
    account.password = 'second-fixture-only-pass';
    const deny = async (path: string, data: unknown) =>
      expect((await page.request.post(base + '/api/v1' + path, { data })).status()).toBe(401);
    const unlock = { master_password: 'temporary-fixture-only-436' };
    await deny('/auth/login', unlock);
    await deny('/auth/login', account);
    // Use the preceding time window so profile verification can use the current one.
    if (Date.now() % 30000 > 27000) await page.waitForTimeout(3100);
    expect((await post('/auth/login', { ...account, otp: totp(key, -1) })).vault_unlocked).toBe(true);
    // Rename the account once more and verify that the original TOTP still works.
    await post('/auth/profile', {
      username: 'owner9',
      current_password: account.password,
      current_otp: totp(key),
    });
    account.username = 'owner9';
    await deny('/auth/login', account);
    await post('/auth/login', { ...account, otp: totp(key, 1) });
    const code = totp(Buffer.alloc(20));
    const viewer = { ...account, username: 'watcher7', role: 'viewer' };
    await post('/auth/users', { ...viewer, secret: 'A'.repeat(32), code });
    await deny('/auth/login', viewer);
    const login = { ...viewer, otp: code };
    expect((await post('/auth/login', login)).vault_unlocked).toBe(false);
    await deny('/auth/login', login);
    await deny('/auth/unlock', unlock);
    expect((await page.request.get(base + '/api/v1/hosts')).status()).toBe(401);
    await page.reload();
    await expect(page.locator('.duty')).toBeVisible();
    await snapshot('locked');
    const restore = {
      username: account.username,
      password: 'third-fixture-only-768',
      recovery: recovery.codes[0],
    };
    await post('/auth/recover', restore);
    await deny('/auth/recover', restore);
    await deny('/auth/recover', { ...restore, recovery: recovery.codes[1] });
    expect((await post('/auth/login', restore)).vault_unlocked).toBe(true);
    expect((await page.request.get(base + '/api/v1/hosts')).ok()).toBeTruthy();
    await post('/auth/logout', {});
    await page.reload();
    await expect(page.locator('[name=legacy]')).toHaveCount(0);
    await page.locator('[name=username]').fill(account.username);
    await snapshot('id-login');
    await page.locator('[name=vault-or-login]').fill(restore.password);
    await page.locator('.auth-card button[type=submit]').click();
    await expect(page.getByRole('navigation', { name: '主导航' })).toBeVisible();
    expect(errors).toEqual([]);
  } finally {
    backend.kill('SIGTERM');
    upstream.close();
    if (backend.exitCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});

test('durable AI turns, restart, routing, model discovery and accounting', async ({ page }) => {
  test.setTimeout(60000);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-crash-'));
  const listener = createServer(),
    bind = await listen(listener),
    base = 'http://' + bind + '/api/v1';
  listener.close();
  let failures = 0,
    resumed = '',
    sent = 0;
  const upstream = createServer(async (req, res) => {
    if (req.url === '/api/tags') return res.end('{"models":[{"name":"local","digest":"fixture"}]}');
    if (req.url === '/v1/models') return res.end('{"data":[{"id":"local"}]}');
    if (req.url?.startsWith('/bad/')) {
      failures++;
      res.writeHead(503);
      res.end('offline');
      return;
    }
    let raw = '';
    for await (const buf of req) raw += buf;
    const chunk = (content: string) =>
      'data: ' +
      JSON.stringify({
        choices: [{ delta: { content } }],
        usage: { prompt_tokens: 33, completion_tokens: 7 },
      }) +
      '\n\n';
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    sent++;
    if (sent === 1) {
      res.write(chunk('checkpoint'));
      return;
    }
    resumed = raw;
    res.end(chunk(' continued') + 'data: [DONE]\n\n');
  });
  const model = 'http://' + (await listen(upstream));
  const launch = () =>
    spawn(resolve('../target/debug/aegis-ssh'), [], {
      cwd: resolve('..'),
      env: { ...process.env, AEGIS_DATA_DIR: dir, AEGIS_BIND: bind, AEGIS_SECURE_COOKIE: 'false' },
      stdio: 'ignore',
    });
  let backend = launch();
  const ready = () =>
    expect
      .poll(
        async () =>
          fetch(base + '/health')
            .then((r) => r.ok)
            .catch(() => false),
        { timeout: 18000 },
      )
      .toBe(true);
  const send = async (path: string, data?: unknown, method = data ? 'POST' : 'GET') => {
    const r = await page.request.fetch(base + path, { method, data });
    expect(r.ok(), await r.text()).toBeTruthy();
    return r.json();
  };
  try {
    await ready();
    const account = { username: 'owner', password: 'test-restart-only-781' };
    await send('/auth/setup', account);
    const probe = { provider_type: 'openai', base_url: model, proxy_mode: 'direct' };
    const detected = await send('/ai/models/detect', probe);
    expect(detected.protocol).toContain('Ollama');
    expect(detected.result.recommended).toEqual('local');
    expect(
      (await send('/ai/models/detect', { ...probe, base_url: model + '/v1/responses', api_key: 'test' }))
        .protocol,
    ).toContain('Responses');
    for (const name of ['bad', 'good'])
      await send('/ai/providers', {
        ...probe,
        name,
        model: name,
        api_key: 'test',
        base_url: model + (name === 'bad' ? '/bad' : '') + '/v1',
      });
    const all = await send('/ai/providers'),
      ids = ['bad', 'good'].map((n) => all.find((p: { name: string }) => p.name === n).id);
    await send('/ai/routes', { strategy: 'fallback', inspection: false, providers: ids }, 'PUT');
    await page.goto('http://' + bind);
    const chat = {
      route: true,
      request_id: 'df7c230e-002b-4f00-9916-18951e794c01',
      session_id: 'durable',
      messages: [{ role: 'user', content: 'start' }],
    };
    await page.evaluate(async (body) => {
      const r = await fetch('/api/v1/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      await r.body!.getReader().read();
    }, chat);
    await expect.poll(() => sent).toBe(1);
    await expect.poll(async () => JSON.stringify(await send('/ai/sessions/durable'))).toContain('checkpoint');
    await page.waitForTimeout(1500);
    const exit = once(backend, 'exit');
    backend.kill('SIGKILL');
    await exit;
    backend = launch();
    await ready();
    expect((await send('/auth/login', account)).vault_unlocked).toBe(true);
    const tasks = await send('/ai/tasks');
    expect(tasks[0]).toMatchObject({ status: 'interrupted', tools: false, model: 'good' });
    expect((await send('/ai/sessions/durable')).messages[1].content).toBe('checkpoint');
    await send('/ai/routes', { strategy: 'balance', inspection: false, providers: [ids[0]] }, 'PUT');
    await send('/ai/tasks/' + tasks[0].id, { action: 'resume' });
    await expect.poll(async () => (await send('/ai/tasks'))[0].status).toBe('success');
    expect(resumed).toContain('checkpoint');
    const done = await send('/ai/sessions/durable');
    expect(done.messages).toHaveLength(2);
    expect(done.messages[1].content).toBe('checkpoint continued');
    expect((await send('/ai/tasks'))[0]).toMatchObject({ attempts: 2, input: 33, output: 7 });
    expect((await page.request.post(base + '/ai/chat', { data: { ...chat, route: false } })).status()).toBe(
      409,
    );
    expect(
      (await page.request.post(base + '/ai/tasks/' + tasks[0].id, { data: { action: 'resume' } })).status(),
    ).toBe(409);
    expect(failures).toBe(1);
    expect(sent).toBe(2);
  } finally {
    upstream.closeAllConnections();
    upstream.close();
    if (backend.exitCode == null && backend.signalCode == null) {
      const exit = once(backend, 'exit');
      backend.kill('SIGTERM');
      await exit;
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Nexus AI · two upstream protocols, scoped token, public IDs and chat switch', async ({
  page,
}, info) => {
  const binary = process.env.NEXUS_BIN || resolve('../../nexus-ai/target/debug/nexus-ai');
  test.skip(!existsSync(binary), 'Set NEXUS_BIN to run the real Nexus AI gateway');
  test.setTimeout(70000);
  const tmp = mkdtempSync(join(tmpdir(), 'opslink-nexus-'));
  const calls: { path: string; model: string; correctKey: boolean }[] = [];
  const server = createServer(async (req, res) => {
    const path = req.url!;
    res.setHeader('content-type', 'application/json');
    if (path.startsWith('/v1beta/models/gemini-test:streamGenerateContent')) {
      expect(req.headers['x-goog-api-key']).toBe('fixture-google');
      expect(req.headers.authorization).toBeUndefined();
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      return res.end(
        'data: ' +
          JSON.stringify({
            candidates: [
              {
                content: { role: 'model', parts: [{ text: 'native google fixture' }] },
                finishReason: 'STOP',
              },
            ],
            usageMetadata: {
              promptTokenCount: 100,
              candidatesTokenCount: 7,
              thoughtsTokenCount: 3,
              cachedContentTokenCount: 24,
              totalTokenCount: 110,
            },
          }) +
          '\n\n',
      );
    }
    if (path.startsWith('/v1beta/models'))
      return res.end(
        JSON.stringify({
          models: [{ name: 'models/gemini-test', supportedGenerationMethods: ['generateContent'] }],
        }),
      );
    if (path === '/picture/v1/models') {
      return res.end(
        JSON.stringify({
          data: [{ id: 'gpt-image-1', capabilities: { image_generation: true } }, { id: 'chat-only' }],
        }),
      );
    }
    if (path === '/tools/v1/models')
      return res.end(
        JSON.stringify({
          data: ['gpt-6.3-astra', 'gpt-6.2-sol', 'custom-reasoner', 'unknown-failure'].map((id) => ({
            id,
          })),
        }),
      );
    if (path.endsWith('/models'))
      return res.end(JSON.stringify({ data: [{ id: 'gpt-test' }, { id: 'hidden-model' }] }));
    let raw = '';
    for await (const buf of req) raw += buf;
    const { model, messages, input, store, tools } = JSON.parse(raw);
    const expectKey = path.startsWith('/v1beta/') ? 'fixture-google' : 'fixture-open';
    calls.push({ path, model, correctKey: req.headers.authorization === 'Bearer ' + expectKey });
    if (path === '/picture/v1/images/generations') {
      expect(JSON.parse(raw)).toMatchObject({ prompt: 'blue landscape', size: '1536x1024' });
      expect(raw).not.toContain('private-context');
      return res.end(
        JSON.stringify({
          data: [
            {
              b64_json:
                'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p9sAAAAASUVORK5CYII=',
            },
          ],
        }),
      );
    }
    if (path.startsWith('/tools/')) {
      if (path.endsWith('/chat/completions')) {
        res.writeHead(400);
        const message =
          model === 'unknown-failure'
            ? 'private-test-only'
            : 'Function tools with reasoning_effort require /v1/responses. private-test-only';
        return res.end(JSON.stringify({ error: { message } }));
      }
      const encrypted = 'opaque-test-context';
      const items = [
        { type: 'reasoning', id: 'rs_1', summary: [], encrypted_content: encrypted },
        {
          type: 'function_call',
          id: 'fc_1',
          call_id: 'call_1',
          name: 'get_host_metrics',
          arguments: '{}',
        },
      ];
      if (
        store !== false ||
        !tools?.length ||
        !Array.isArray(input) ||
        (input.length > 1 &&
          (input[1]?.encrypted_content !== encrypted ||
            input[2]?.id !== 'fc_1' ||
            input[3]?.type !== 'function_call_output' ||
            input[3]?.call_id !== 'call_1'))
      ) {
        res.writeHead(400);
        return res.end(JSON.stringify({ error: { message: 'Missing reasoning item' } }));
      }
      const step =
        input.length === 1
          ? items.map((item, output_index) => ({
              type: 'response.output_item.done',
              item,
              output_index,
            }))
          : [{ type: 'response.output_text.delta', delta: 'Tool follow-up OK' }];
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      return res.end(
        step.map((e) => 'data: ' + JSON.stringify(e) + '\n\n').join('') +
          'data: {"type":"response.completed"}\n\n',
      );
    }
    // Simulate a Gemini-compatible endpoint that enforces signature replay.
    if (messages[1]?.content === 'signature fixture') {
      const prior = messages.filter((m: { role: string }) => m.role === 'assistant');
      const tool = (id: string) => ({
        id,
        type: 'function',
        function: { name: 'get_host_metrics', arguments: '{}' },
        extra_content: { google: { thought_signature: 'fixture-signature-' + id } },
      });
      const matches = prior.every((m: { tool_calls: ReturnType<typeof tool>[] }, i: number) => {
        const id = 'step-' + i;
        const call = m.tool_calls[0];
        const output = messages[3 + 2 * i];
        return (
          call.id === id &&
          call.extra_content?.google?.thought_signature === 'fixture-signature-' + id &&
          output?.role === 'tool' &&
          output.tool_call_id === id
        );
      });
      if (!matches) {
        res.writeHead(400);
        return res.end(JSON.stringify({ error: { message: 'Function call is missing thought_signature' } }));
      }
      if (prior.length < 2) {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        const delta = { role: 'assistant', tool_calls: [tool('step-' + prior.length)] };
        return res.end(
          'data: ' + JSON.stringify({ choices: [{ index: 0, delta }] }) + '\n\ndata: [DONE]\n\n',
        );
      }
    }
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.end(
      'data: ' +
        JSON.stringify({
          choices: [{ index: 0, delta: { content: 'Reply from ' + model }, finish_reason: 'stop' }],
        }) +
        '\n\ndata: [DONE]\n\n',
    );
  });
  const upstream = 'http://' + (await listen(server));
  const a = createServer(),
    b = createServer();
  const nb = await listen(a),
    ob = await listen(b);
  a.close();
  b.close();
  const nx = 'http://' + nb,
    ops = 'http://' + ob;
  const nexus = spawn(binary, [], {
    env: { ...process.env, NEXUS_BIND: nb, NEXUS_DATA_DIR: tmp, NEXUS_SECURE_COOKIE: 'false' },
    stdio: 'ignore',
  });
  const op = spawn(resolve('../target/debug/aegis-ssh'), [], {
    cwd: resolve('..'),
    env: {
      ...process.env,
      AEGIS_BIND: ob,
      AEGIS_DATA_DIR: join(tmp, 'ops'),
      AEGIS_SECURE_COOKIE: 'false',
    },
    stdio: 'ignore',
  });
  try {
    for (const url of [nx + '/healthz', ops + '/api/v1/health'])
      await expect
        .poll(
          () =>
            fetch(url)
              .then((r) => r.ok)
              .catch(() => false),
          { timeout: 18000 },
        )
        .toBe(true);
    const admin = async (path: string, data?: unknown) => {
      const r = await page.request.fetch(nx + '/admin/' + path, {
        headers: { 'X-Nexus': 'console' },
        method: data ? 'POST' : 'GET',
        data,
      });
      expect(r.status(), path).toBe(200);
      return r.json();
    };
    await admin('session', {
      name: 'owner',
      password: 'fixture-only-7722',
      setup: readFileSync(join(tmp, 'setup.code'), 'utf8').trim(),
    });
    for (const name of ['Primary', 'Secondary'])
      await admin('providers', { name, kind: 'openai', base: upstream + '/v1', key: 'fixture-open' });
    await admin('providers', {
      name: 'Gemini',
      kind: 'gemini',
      base: upstream + '/v1beta',
      key: 'fixture-google',
    });
    const models = (await admin('state')).models.filter(
      (m: { public: string }) => !m.public.includes('hidden'),
    );
    expect(models).toHaveLength(3);
    const token = (
      await admin('tokens', {
        name: 'OpsLink',
        enabled: true,
        scopes: ['models', 'usage', 'extension', 'unified', 'chat', 'responses', 'generate'],
        models: models.map((m: { id: number }) => m.id),
      })
    ).token;
    const setup = await page.request.post(ops + '/api/v1/auth/setup', {
      data: { username: 'test-admin', password: 'only-this-fixture-11' },
    });
    expect(setup.ok()).toBeTruthy();
    await page.goto(ops);
    await page.locator('.rail nav').getByRole('button', { name: 'AI 管理中心', exact: true }).click();
    await page.getByRole('button', { name: '添加服务', exact: true }).click();
    await page.getByLabel('服务类型').selectOption('nexus');
    await expect(page.getByLabel('API Base URL')).toHaveValue('http://127.0.0.1:8787/v1');
    await page.getByLabel('API Base URL').fill(nx + '/v1');
    await expect(page.getByLabel('连接方式')).toHaveValue('direct');
    expect((await page.request.get(nx + '/healthz')).status()).toBe(200);
    const field = page.getByLabel('Nexus Token');
    const readModels = page.getByRole('button', { name: '读取模型', exact: true });
    const feedback = page.locator('fieldset [role=alert]');
    const options = page.locator('.aia-pair select option');
    await field.fill(token.slice(0, 13) + '…');
    await expect(readModels).toBeDisabled();
    await expect(feedback).toContainText('完整 49 位令牌');
    await field.fill(token.slice(0, 48));
    await expect(readModels).toBeDisabled();
    await expect(feedback).toContainText('完整 49 位令牌');
    await field.fill(token);
    await readModels.click();
    await expect(options).toHaveCount(3);

    // Exercise the actual Nexus console's rotate and copy actions. Confine the
    // short-lived credential to this test context, never the system clipboard.
    const consolePage = await page.context().newPage();
    await consolePage.addInitScript(() => {
      let clipboard = '';
      Object.defineProperty(navigator, 'clipboard', {
        value: {
          writeText: async (text: string) => {
            clipboard = text;
          },
          readText: async () => clipboard,
        },
      });
    });
    await consolePage.goto(nx + '/#tokens');
    await consolePage.getByRole('button', { name: '轮换令牌' }).click();
    await consolePage.getByRole('button', { name: '确认轮换' }).click();
    await consolePage.locator('[data-action="copy"][data-id="raw-key"]').click();
    const rotated = await consolePage.evaluate(() => navigator.clipboard.readText());
    expect(rotated.length).toBe(49);
    await consolePage.close();
    await page.bringToFront();
    await readModels.click();
    await expect(feedback).toContainText('401');
    await expect(feedback).not.toContainText('ApiError');
    await expect(options).toHaveCount(0);
    const decorated = 'Authorization: Bearer ' + rotated.slice(0, 14) + '\u200B' + rotated.slice(14);
    const probe = (api_key: string) =>
      page.request.post(ops + '/api/v1/ai/models/detect', {
        data: { provider_type: 'nexus', proxy_mode: 'direct', base_url: nx + '/v1', api_key },
      });
    const masked = await probe(rotated.slice(0, 13) + '…');
    expect(masked.status()).toBe(400);
    expect((await masked.text()).includes(rotated.slice(0, 13))).toBe(false);
    const actual = await probe(decorated);
    expect(actual.ok()).toBeTruthy();
    expect((await actual.json()).result.models).toHaveLength(3);
    await field.fill(decorated);
    await expect(readModels).toBeEnabled();
    await readModels.click();
    await expect(options).toHaveCount(3);
    await expect(page.locator('.aia-pair select')).not.toContainText('hidden-model');
    await page.locator('.aia-pair select').selectOption('gemini-test');
    await page.screenshot({ path: info.outputPath('nexus.png') });
    await page.locator('form button[type=submit]:visible').click();
    await expect(field).toHaveCount(0);
    await page.locator('.rail nav').getByRole('button', { name: 'AI Copilot', exact: true }).click();
    const chooser = page.locator('.copilot-model > div > button');
    await expect(chooser).toContainText('gemini-test');
    await chooser.click();
    await expect(page.locator('.copilot-model [role=button]')).toHaveCount(3);
    await chooser.click();
    const providers = await (await page.request.get(ops + '/api/v1/ai/providers')).json();
    expect(providers[0]).toMatchObject({
      provider_type: 'nexus',
      base_url: nx + '/v1',
      proxy_mode: 'direct',
    });
    expect(JSON.stringify(providers).includes(token)).toBe(false);
    expect(JSON.stringify(providers).includes(rotated)).toBe(false);
    const alias = models.find((m: { public: string }) => m.public.startsWith('gpt-test@')).public;
    for (const [name, selected] of [
      ['gemini-test', 'gemini-test'],
      ['gpt-test', alias],
    ]) {
      await chooser.click();
      await page.locator('.copilot-model').getByText(selected, { exact: true }).last().click();
      await page.locator('.composer textarea').fill('test ' + name);
      await page.locator('.composer button[type=submit]').click();
      await expect(page.locator('.chat-feed')).toContainText('Reply from ' + name);
    }
    expect(calls).toEqual([
      { path: '/v1beta/openai/chat/completions', model: 'gemini-test', correctKey: true },
      { path: '/v1/chat/completions', model: 'gpt-test', correctKey: true },
    ]);
    await page.getByRole('button', { name: '运维面板' }).click();
    await page.locator('.usage-panel button').first().click();
    await expect(page.locator('.usage-panel')).toContainText('不限');
    await expect(page.locator('.usage-panel')).toContainText('工具调用');
    await page.screenshot({ path: info.outputPath('nexus-chat.png') });
    const redirect = await page.request.post(ops + '/api/v1/ai/models/discover', {
      data: {
        provider_id: providers[0].id,
        provider_type: 'nexus',
        base_url: upstream,
        proxy_mode: 'direct',
      },
    });
    expect(redirect.status()).toBe(400);
    await page.reload();
    await expect(chooser).toContainText(alias);
    const signedSession = 'signature-replay';
    const signed = await page.request.post(ops + '/api/v1/ai/chat', {
      data: {
        session_id: signedSession,
        provider_id: providers[0].id,
        model_override: 'gemini-test',
        messages: [{ role: 'user', content: 'signature fixture' }],
      },
    });
    const events = await signed.text();
    expect(signed.ok()).toBe(true);
    expect(events).toContain('Reply from gemini-test');
    expect(events).not.toContain('fixture-signature-');
    expect(events.match(/"type":"tool_start"/g)).toHaveLength(2);
    expect(calls.slice(2)).toEqual(
      Array(3).fill({ path: '/v1beta/openai/chat/completions', model: 'gemini-test', correctKey: true }),
    );
    const history = await page.request.get(ops + '/api/v1/ai/sessions/' + signedSession);
    expect(history.ok()).toBe(true);
    const persisted = await history.text();
    expect(persisted).toContain('Reply from gemini-test');
    expect(persisted).not.toContain('fixture-signature-');
    const nativeToken = (
      await admin('tokens', {
        name: 'Native Google only',
        enabled: true,
        scopes: ['models', 'native', 'generate', 'usage', 'extension'],
        models: models.map((m: { id: number }) => m.id),
      })
    ).token;
    const native = await page.request.post(ops + '/api/v1/ai/providers', {
      data: {
        name: 'Native Google only',
        provider_type: 'nexus',
        base_url: nx + '/v1',
        model: 'gemini-test',
        api_key: nativeToken,
        proxy_mode: 'direct',
      },
    });
    expect(native.status()).toBe(201);
    const chatNative = await page.request.post(ops + '/api/v1/ai/chat', {
      data: {
        session_id: 'native-google',
        provider_id: (await native.json()).id,
        messages: [{ role: 'user', content: 'native' }],
      },
    });
    expect(await chatNative.text()).toContain('native google fixture');
    const [head] = await (await page.request.get(ops + '/api/v1/ai/tasks?session=native-google')).json();
    const record = await (await page.request.get(ops + '/api/v1/ai/tasks/' + head.id)).json();
    expect(record.usage[0].meta).toMatchObject({
      mode: 'native',
      protocol: 'gemini',
      receipt: true,
      cached_tokens: 24,
      reasoning_tokens: 3,
      context: { snapshot: 0 },
    });
    const usage = await (await page.request.get(ops + '/api/v1/ai/usage?session=native-google')).json();
    expect(usage.session[0]).toMatchObject({
      requests: 1,
      input: 100,
      output: 10,
      cached: 24,
      reasoning: 3,
    });

    // With a real local Nexus gateway, route an ordinary chat model to the
    // same provider's image model and account for exactly one generation.
    await admin('providers', {
      name: 'Picture',
      kind: 'openai',
      base: upstream + '/picture/v1',
      key: 'fixture-open',
    });
    const imageModels = (await admin('state')).models.filter((m: { public: string }) =>
      ['gpt-image-1', 'chat-only'].includes(m.public),
    );
    expect(imageModels).toHaveLength(2);
    const imageToken = (
      await admin('tokens', {
        name: 'Images via Nexus',
        enabled: true,
        scopes: ['models', 'extension', 'unified', 'images', 'chat'],
        models: imageModels.map((m: { id: number }) => m.id),
      })
    ).token;
    const pictureProvider = await page.request.post(ops + '/api/v1/ai/providers', {
      data: {
        name: 'Images via Nexus',
        provider_type: 'nexus',
        base_url: nx + '/v1',
        model: 'chat-only',
        api_key: imageToken,
        proxy_mode: 'direct',
      },
    });
    expect(pictureProvider.status()).toBe(201);
    const picture = await page.request.post(ops + '/api/v1/ai/chat', {
      data: {
        session_id: 'picture-demo',
        provider_id: (await pictureProvider.json()).id,
        image_mode: 'landscape',
        messages: [
          { role: 'user', content: 'private-context' },
          { role: 'assistant', content: 'ok' },
          { role: 'user', content: 'blue landscape' },
        ],
      },
    });
    expect(await picture.text()).toContain('file_created');
    expect(calls.filter((c) => c.path.startsWith('/picture/'))).toEqual([
      { path: '/picture/v1/images/generations', model: 'gpt-image-1', correctKey: true },
    ]);
    const [imageHead] = await (await page.request.get(ops + '/api/v1/ai/tasks?session=picture-demo')).json();
    const imageTask = await (await page.request.get(ops + '/api/v1/ai/tasks/' + imageHead.id)).json();
    expect(imageTask.usage).toHaveLength(1);
    expect(imageTask.usage[0].meta).toMatchObject({ protocol: 'image' });
    await admin('providers', {
      name: 'GPT tools',
      kind: 'openai',
      base: upstream + '/tools/v1',
      key: 'fixture-open',
      policy: 'all',
    });
    const extra = (await admin('state')).models.filter((m: { remote: string }) =>
      ['gpt-6.3-astra', 'gpt-6.2-sol', 'custom-reasoner', 'unknown-failure'].includes(m.remote),
    );
    expect(extra).toHaveLength(4);
    const access = (
      await admin('tokens', {
        name: 'GPT fixture',
        enabled: true,
        models: extra.map((m: { id: number }) => m.id),
      })
    ).token;
    const provider = await (
      await page.request.post(ops + '/api/v1/ai/providers', {
        data: {
          name: 'GPT tools',
          provider_type: 'nexus',
          proxy_mode: 'direct',
          base_url: nx + '/v1',
          model: 'gpt-6.3-astra',
          api_key: access,
        },
      })
    ).json();
    for (const m of extra) {
      const before = calls.length;
      const reply = await page.request.post(ops + '/api/v1/ai/chat', {
        data: {
          provider_id: provider.id,
          model_override: m.public,
          session_id: 'gpt-' + m.id,
          messages: [{ role: 'user', content: 'Test' }],
        },
      });
      const output = await reply.text();
      expect(output).not.toContain('opaque-test-context');
      expect(output).not.toContain('private-test-only');
      const paths = calls.slice(before).map((c) => c.path);
      const chat = '/tools/v1/chat/completions',
        responses = '/tools/v1/responses';
      if (m.remote === 'unknown-failure') {
        expect(paths).toEqual([chat]);
        expect(output).toContain('本轮首次请求');
      } else {
        expect(paths).toEqual(
          m.remote === 'custom-reasoner' ? [chat, responses, responses] : [responses, responses],
        );
        expect(output).toContain('Tool follow-up OK');
        expect(output.match(/"type":"tool_start"/g)).toHaveLength(1);
        const record = await page.request.get(ops + '/api/v1/ai/sessions/gpt-' + m.id);
        expect(await record.text()).not.toContain('opaque-test-context');
      }
    }
  } finally {
    for (const p of [op, nexus])
      if (p.exitCode === null && p.signalCode === null) {
        const exit = once(p, 'exit');
        p.kill('SIGTERM');
        await exit;
      }
    server.closeAllConnections();
    server.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('Agent · approval survives restart, offline SSH result resumes the same task once', async ({
  page,
}, info) => {
  test.setTimeout(55000);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-loop-'));
  let sends = 0,
    after = '';
  const gateway = createServer(async (req, res) => {
    if (req.url?.endsWith('/models')) return res.end('{"data":[{"id":"mock"}]}');
    let raw = '';
    for await (const part of req) raw += part;
    const body = JSON.parse(raw);
    sends++;
    const delta =
      sends === 1
        ? {
            tool_calls: [
              {
                index: 0,
                id: 'approve-1',
                type: 'function',
                function: {
                  name: 'propose_action',
                  arguments: JSON.stringify({
                    title: '仅用于离线测试的审批',
                    reason: '已明确指定重启操作',
                    action_kind: 'shell_command',
                    command: 'systemctl restart offline-demo',
                    risk_level: 'high',
                    rollback_plan: '核对旧版本后由管理员恢复',
                  }),
                },
              },
            ],
          }
        : { content: '目标离线，未执行，需检查连接。' };
    if (sends > 1) after = JSON.stringify(body.messages);
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.end('data: ' + JSON.stringify({ choices: [{ delta }] }) + '\n\ndata: [DONE]\n\n');
  });
  const model = 'http://' + (await listen(gateway));
  const stub = createServer();
  const addr = await listen(stub);
  stub.close();
  await once(stub, 'close');
  const base = 'http://' + addr;
  const launch = () =>
    spawn(resolve('../target/debug/aegis-ssh'), [], {
      cwd: resolve('..'),
      env: { ...process.env, AEGIS_DATA_DIR: dir, AEGIS_BIND: addr, AEGIS_SECURE_COOKIE: 'false' },
      stdio: 'ignore',
    });
  let proc = launch();
  const stop = async () => {
    if (proc.exitCode === null && proc.signalCode === null) {
      const end = once(proc, 'exit');
      proc.kill('SIGTERM');
      await end;
    }
  };
  const ready = () =>
    expect
      .poll(
        () =>
          fetch(base + '/api/v1/health')
            .then((r) => r.ok)
            .catch(() => false),
        { timeout: 10000 },
      )
      .toBe(true);
  async function api(path: string, data?: unknown) {
    const res = await page.request.fetch(base + '/api/v1' + path, {
      method: data ? 'POST' : 'GET',
      data,
    });
    expect(res.ok(), await res.text()).toBeTruthy();
    return res.json();
  }
  try {
    await ready();
    const user = { username: 'owner', password: 'fixture-only-copilot-881' };
    await api('/auth/setup', user);
    const host = await api('/hosts', {
      name: 'dm',
      hostname: '127.0.0.1',
      port: 1,
      username: 'ops',
      auth_type: 'password',
      password: 'fixture-only',
    });
    const provider = await api('/ai/providers', {
      name: 'Fixture',
      provider_type: 'openai',
      base_url: model + '/v1',
      model: 'mock',
      api_key: 'fixture-only',
      proxy_mode: 'direct',
    });
    const req = await page.request.post(base + '/api/v1/ai/chat', {
      data: {
        provider_id: provider.id,
        host_ids: [host.id],
        session_id: 'loop-test',
        messages: [{ role: 'user', content: '在 dm 重启 offline-demo' }],
      },
    });
    expect(await req.text()).toContain('waiting_approval');
    expect(sends).toBe(1);
    await stop();
    proc = launch();
    await ready();
    await api('/auth/login', user);
    await page.goto(base);
    await page.evaluate(() => sessionStorage.setItem('opslink.chat', 'loop-test'));
    await page.reload();
    await page.locator('.rail nav button').filter({ hasText: 'AI Copilot' }).click();
    await page.getByRole('button', { name: '运维面板' }).click();
    await expect(page.locator('.agent-panel')).toContainText('等待审批');
    await page.locator('.agent-toggle').click();
    await expect(page.locator('.agent-path')).toContainText('生成审批');
    expect((await api('/ai/sessions/loop-test')).session.host_ids).toEqual([host.id]);
    await expect(page.locator('button[aria-pressed]').filter({ hasText: /^dm$/ })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await page.screenshot({ path: info.outputPath('approval.png') });
    await page
      .locator('.chat-feed button')
      .filter({ hasText: /批准|审批执行/ })
      .last()
      .click();
    const approval = page.getByRole('dialog', { name: /确认执行高风险提案/ });
    await expect(approval).toContainText('systemctl restart offline-demo');
    await expect(approval).toContainText('dm');
    expect(sends).toBe(1);
    await approval.getByRole('button', { name: '确认执行', exact: true }).click();
    await expect.poll(() => sends, { timeout: 14000 }).toBe(2);
    const messages = JSON.parse(after);
    expect(messages.filter((m: { role: string }) => m.role === 'user')).toHaveLength(1);
    expect(messages.at(-1)).toMatchObject({ role: 'tool', tool_call_id: 'approve-1' });
    expect(JSON.parse(messages.at(-1).content)).toMatchObject({
      status: 'failed',
      error_type: 'preflight',
      exit_code: null,
    });
    await expect(page.locator('.agent-panel')).toContainText('未确认解决');
    await expect(page.locator('.chat-feed')).toContainText('目标离线', { timeout: 11000 });
    await page.reload();
    await expect(page.locator('.chat-feed')).toContainText('目标离线');
    expect(sends).toBe(2);
    const [t] = await api('/ai/tasks');
    const detail = await api('/ai/tasks/' + t.id);
    expect(detail.evidence).toHaveLength(1);
    expect(detail.approvals[0].execution.task_id).toBe(t.id);
    expect((await api('/ai/sessions/loop-test')).session.host_ids).toEqual([host.id]);
    await expect(page.locator('button[aria-pressed]').filter({ hasText: /^dm$/ })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await page.locator('.source-cards button').first().click();
    await expect(page.locator('.proof-card')).toContainText('preflight');
    await expect(page.locator('.proof-card')).toContainText(detail.evidence[0].hash);
    await expect(page.locator('.message-cost')).toContainText('2 API');
    await page.screenshot({ path: info.outputPath('result.png') });
  } finally {
    await stop();
    gateway.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
