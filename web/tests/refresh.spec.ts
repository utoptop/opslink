import { randomBytes } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test.use({ channel: process.env.PW_CHANNEL || 'chrome', viewport: { width: 1360, height: 880 } });

async function listen(server: Server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return '127.0.0.1:' + (server.address() as { port: number }).port;
}
test('Copilot · background image turn, compact admin, maintenance and terminal preview', async ({
  page,
}, info) => {
  test.setTimeout(90000);
  page.setDefaultTimeout(6000);
  const dir = mkdtempSync(join(tmpdir(), 'opslink-refresh-'));
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const snapshot = async (name: string) => page.screenshot({ path: info.outputPath(name + '.png') });
  const pictures: any[] = [];
  const chats: string[] = [];
  const upstream = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/v1/models')
      return res.end(JSON.stringify({ data: [{ id: 'gpt-4o' }, { id: 'gpt-image-1' }] }));
    let body = '';
    for await (const part of req) body += part.toString();
    if (req.url === '/v1/images/generations') {
      pictures.push(JSON.parse(body));
      setTimeout(
        () =>
          res.end(
            JSON.stringify({
              created: 123,
              data: [
                {
                  b64_json:
                    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p9sAAAAASUVORK5CYII=',
                },
              ],
            }),
          ),
        1500,
      );
      return;
    }
    if (req.url === '/v1/chat/completions') {
      chats.push(body);
      res.setHeader('Content-Type', 'text/event-stream');
      return res.end(
        'data: ' +
          JSON.stringify({
            choices: [{ delta: { content: ['```bash', 'echo safe', '```'].join('\n') } }],
          }) +
          '\n\ndata: [DONE]\n\n',
      );
    }
    res.writeHead(404);
    res.end('{}');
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
    const post = async (path: string, data: unknown) => {
      const r = await page.request.post(base + '/api/v1' + path, { data });
      expect(r.ok(), await r.text()).toBeTruthy();
      return r.json();
    };
    await post('/auth/setup', { username: 'owner7', password: 'fixture-user-pass-918' });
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

    const nav = async (name: string) =>
      page.locator('.rail nav').getByRole('button', { name, exact: true }).click();
    await page.goto(base);
    await nav('主机库');
    await expect(page.locator('.host-connect')).toHaveCount(6);
    await expect(page.locator('.rail')).not.toContainText('绘图');
    await nav('AI Copilot');
    const composer = page.locator('.composer');
    await expect(composer).toBeVisible();
    await expect(composer).not.toContainText(/github/i);
    await expect(composer.getByRole('button', { name: '添加附件' })).toBeVisible();
    await expect(page.locator('.copilot-suggestions button')).toHaveCount(4);
    const draft = composer.locator('textarea');
    const initialHeight = await composer.evaluate((node) => node.clientHeight);
    expect(initialHeight).toBeLessThanOrEqual(58);
    await snapshot('copilot');
    await page.locator('.copilot-suggestions button').first().click();
    await expect(draft).toHaveValue(/CPU/);
    await draft.fill(['one', 'two', 'three', 'four'].join('\n'));
    await expect.poll(() => composer.evaluate((node) => node.clientHeight)).toBeGreaterThan(initialHeight);
    await draft.fill('');
    await expect.poll(() => composer.evaluate((node) => node.clientHeight)).toBe(initialHeight);
    await page.getByRole('button', { name: '对话选项' }).click();
    await page.locator('.copilot-options button').filter({ hasText: '知识库与巡检' }).click();
    await expect(page.locator('.kb-box input')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('.kb-box')).toHaveCount(0);
    await page.getByRole('button', { name: '对话选项' }).click();
    await expect(page.locator('.copilot-options')).toContainText('加密素材');
    await page.locator('.copilot-options button').filter({ hasText: '提示词缓存' }).click();
    await expect(page.locator('.copilot-options button').last()).toHaveAttribute('aria-pressed', 'false');
    await page.keyboard.press('Escape');
    await page.locator('.image-toggle').click();
    await expect(page.locator('.copilot-suggestions button')).toHaveCount(3);
    await page.locator('.composer select[aria-label="画幅"]').selectOption('landscape');
    await page.locator('.composer textarea').fill('一张蓝色云计算示意图');
    await snapshot('chat');
    await page.locator('.composer button[type=submit]').click();
    await expect.poll(() => pictures.length).toBe(1);
    await nav('AI 管理中心');
    await expect(page.locator('.ai-center nav button')).toHaveCount(3);
    await expect(page.locator('.aia-line').first()).toContainText('Ops Test');
    await snapshot('admin');
    await page.locator('.ai-center nav button').nth(1).click();
    await expect(page.locator('.aia-main')).toContainText(/消耗|用量|预算|费用/);
    await page.locator('.ai-center nav button').nth(2).click();
    await expect(page.locator('.aia-main')).toContainText('路由');
    await nav('AI Copilot');
    const result = page.locator('.generated-images img').first();
    await expect(result).toBeVisible();
    await page.reload();
    await nav('AI Copilot');
    await expect(result).toBeVisible();
    await expect.poll(() => result.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(1);
    expect(pictures).toHaveLength(1);
    expect(chats).toHaveLength(0);
    expect(pictures[0]).toMatchObject({
      prompt: '一张蓝色云计算示意图',
      size: '1536x1024',
      model: 'gpt-image-1',
    });
    expect(JSON.stringify(pictures)).not.toContain('api-prod-01');
    await page.setViewportSize({ width: 390, height: 844 });
    await snapshot('mobile');
    await expect(composer).not.toContainText(/github/i);
    expect(await composer.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBeTruthy();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    await page.setViewportSize({ width: 1360, height: 880 });
    await nav('运维中心');
    await page.locator('.ops-tabs button').filter({ hasText: '主动维护' }).click();
    const maintenance = page.locator('.maintenance');
    await expect(maintenance.getByRole('button', { name: '关闭' })).toHaveAttribute('aria-pressed', 'true');
    await maintenance.getByRole('button', { name: '本地规则' }).click();
    await maintenance.getByRole('button', { name: '保存' }).click();
    await expect(maintenance).toContainText('策略已保存');
    const policy = await (await page.request.get(base + '/api/v1/ops/maintenance')).json();
    expect(policy.policy.mode).toBe('local');
    await snapshot('maintenance');
    await nav('主机库');
    const sent: string[] = [];
    await page.routeWebSocket(/\/api\/v1\/ws\/terminal\//, (socket) => {
      socket.onMessage((frame) => {
        if (typeof frame !== 'string') sent.push(frame.toString());
      });
      socket.send(JSON.stringify({ type: 'ready', terminal_id: 'test-terminal', active_channels: 1 }));
      socket.send(Buffer.from('test line\r\n'));
    });
    const requests: any[] = [];
    page.on('request', (r) => {
      if (r.url().endsWith('/ai/chat')) requests.push(r.postDataJSON());
    });
    await page.locator('.host-connect').first().click();
    const command = page.locator('.command-line input').first();
    await command.fill('echo api_key=supersecret');
    await page.locator('.pty-ask').click();
    await expect(page.locator('.pty-excerpt pre')).toContainText('[REDACTED]');
    await expect(page.locator('.pty-excerpt pre')).not.toContainText('supersecret');
    expect(chats.length).toBe(0);
    await page.locator('.pty-copilot form button[type=submit]').click();
    const insert = page.getByTitle('填入终端命令栏（不立即执行）');
    await expect(insert).toBeVisible();
    await snapshot('terminal');
    expect(requests[0].host_ids).toEqual([]);
    expect(requests[0].terminal_id).toBeUndefined();
    expect(chats.join('')).not.toContain('supersecret');
    expect(chats.join('')).toContain('echo api_key');
    await insert.click();
    await expect(command).toHaveValue('echo api_key=supersecret');
    await page.getByRole('dialog').getByRole('button', { name: '确认替换' }).click();
    await expect(command).toHaveValue('echo safe');
    expect(sent).toEqual([]);
    expect(errors).toEqual([]);
  } finally {
    backend.kill();
    upstream.closeAllConnections();
    upstream.close();
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
