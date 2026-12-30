import { expect, test, type WebSocketRoute } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

test.use({ viewport: { width: 1360, height: 880 } });

test('terminal survives navigation, hidden tabs and transport loss without repeating input', async ({ page }) => {
  const port = createServer().listen(0, '127.0.0.1');
  await once(port, 'listening');
  const bind = '127.0.0.1:' + (port.address() as AddressInfo).port;
  port.close();
  const base = 'http://' + bind;
  const dir = mkdtempSync(join(tmpdir(), 'opslink-pty-'));
  const config = join(dir, 'opslink.toml');
  writeFileSync(config, `[server]
bind = "${bind}"
data_dir = ${JSON.stringify(dir)}
[auth]
secure_cookie = false
[monitor]
background_secs = 300
`);
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], {
    cwd: resolve('..'),
    env: { PATH: process.env.PATH, HOME: dir },
  });
  try {
    await expect.poll(() => fetch(base + '/api/v1/health').then(r => r.ok, () => false)).toBe(true);
    const post = async (path: string, data: unknown) => {
      const r = await page.request.post(base + '/api/v1' + path, { data });
      expect(r.ok()).toBe(true);
    };
    await post('/auth/setup', { username: 'owner7', password: 'fixture-user-pass-918' });
    for (const name of ['term-a', 'term-b']) {
      await post('/hosts', {
        name, username: 'ops', hostname: '127.0.0.1', port: 1,
        auth_type: 'password', password: 'fixture', tags: [],
      });
    }
    const sockets: WebSocketRoute[] = [];
    const input: string[] = [];
    const closed = new Map<WebSocketRoute, number | undefined>();
    const probes: WebSocketRoute[] = [];
    let pong = true;
    const sizes: number[][] = [];
    await page.routeWebSocket(/\/api\/v1\/ws\/terminal\//, socket => {
      sockets.push(socket);
      socket.onClose(code => closed.set(socket, code));
      socket.onMessage(frame => {
        if (typeof frame !== 'string') return input.push(frame.toString());
        const msg = JSON.parse(frame);
        if (msg.type === 'ping') {
          probes.push(socket);
          if (pong) socket.send(JSON.stringify({ type: 'pong' }));
        }
        if (msg.type === 'resize') sizes.push([msg.cols, msg.rows]);
      });
    });
    const nav = (name: string) => page.locator('.rail nav').getByRole('button', { name, exact: true }).click();
    const connect = (name: string) => page.locator('.host-connect').filter({ hasText: name }).click();
    const tab = (name: string) => page.locator('.term-tab-list > div').filter({ hasText: name });
    const command = page.locator('.command-line input:visible');
    const status = page.locator('.pty-status:visible');
    const ready = (socket: WebSocketRoute, offset = 0, id = 'pty-a') => socket.send(JSON.stringify({
      type: 'ready', terminal_id: id, resumable: true, resumed: offset > 0, offset, truncated: false,
    }));
    const visibility = (hidden: boolean) => page.evaluate(hidden => {
      Object.defineProperty(document, 'hidden', { configurable: true, value: hidden });
      Object.defineProperty(document, 'visibilityState', { configurable: true, value: hidden ? 'hidden' : 'visible' });
      document.dispatchEvent(new Event('visibilitychange'));
    }, hidden);
    await page.clock.install();
    await page.goto(base);
    await nav('主机库');
    await connect('term-a');
    await expect.poll(() => sockets.length).toBe(1);
    const first = sockets[0];
    ready(first);
    await expect(status).toContainText('就绪');
    await command.fill('echo once');
    await command.press('Enter');
    await expect.poll(() => input).toEqual(['echo once\r']);
    await command.fill('unsent draft');

    // Route changes and switching SSH tabs must leave the first PTY untouched.
    await nav('主机库');
    const line = Buffer.from('后台 😀 resumed\r\n');
    first.send(line.subarray(0, 6));
    await connect('term-b');
    await expect.poll(() => sockets.length).toBe(2);
    const legacy = sockets[1];
    legacy.send(JSON.stringify({ type: 'ready', terminal_id: 'pty-b' }));
    await expect(status).toContainText('就绪');
    first.send(line.subarray(6, 9)); // stop halfway through the emoji
    await tab('term-a').click();
    await expect(command).toHaveValue('unsent draft');
    await nav('主机库');
    await visibility(true);
    await page.clock.fastForward('00:10:00');
    expect(probes).toHaveLength(0);
    await visibility(false);
    await expect.poll(() => probes.includes(first)).toBe(true);
    await nav('终端');
    await expect(command).toHaveValue('unsent draft');
    expect(closed.size).toBe(0);
    expect(sizes.length).toBeGreaterThan(0);
    expect(sizes.every(([cols, rows]) => cols > 10 && rows > 4)).toBe(true);

    // Reattach using bytes, not JS character count. Do not replay even a partial command.
    await first.close({ code: 1012, reason: 'transport lost' });
    await expect.poll(() => sockets.length).toBe(3);
    const resumed = sockets[2];
    const url = new URL(resumed.url());
    expect(new URL(first.url()).searchParams.get('resumable')).toBe('true');
    expect(url.pathname).toBe(new URL(first.url()).pathname);
    expect(url.searchParams.get('resume_id')).toBe('pty-a');
    expect(url.searchParams.get('offset')).toBe('9');
    await page.locator('.command-line:visible').dispatchEvent('submit');
    ready(resumed, 9);
    resumed.send(line.subarray(9));
    await expect(status).toContainText('就绪');
    await expect(command).toHaveValue('unsent draft');
    expect(input).toEqual(['echo once\r']);
    const screen = page.locator('.xterm-screen:visible');
    await expect(async () => {
      const { x, y } = (await screen.boundingBox())!;
      await page.mouse.move(x + 1, y + 7);
      await page.mouse.down();
      await page.mouse.move(x + 200, y + 7, { steps: 8 });
      await page.mouse.up();
      await page.mouse.click(x + 40, y + 7, { button: 'right' });
      expect(await command.inputValue()).toContain('后台 😀 resumed');
    }).toPass({ timeout: 4000 });
    await command.fill('echo after');
    await command.press('Enter');
    await expect.poll(() => input).toEqual(['echo once\r', 'echo after\r']);
    await tab('term-a').getByTitle('关闭标签页').click();
    await expect.poll(() => closed.get(resumed)).toBe(4000);

    // Servers without resume support must never trigger an automatic replacement shell.
    await legacy.close({ code: 1012 });
    await expect(status).toContainText('重新连接');
    await page.clock.fastForward('00:01:00');
    expect(sockets.length).toBe(3);

    // Simulate a half-open socket after wake. An expired PTY must not spawn a new one.
    await status.getByRole('button', { name: '重新连接' }).click();
    await expect.poll(() => sockets.length).toBe(4);
    const stale = sockets[3];
    ready(stale, 0, 'pty-c');
    await expect(status).toContainText('就绪');
    pong = false;
    await visibility(true);
    await visibility(false);
    await expect.poll(() => probes.includes(stale)).toBe(true);
    await page.clock.fastForward('00:15');
    await expect.poll(() => sockets.length).toBe(5);
    const expired = sockets[4];
    expect(new URL(expired.url()).searchParams.get('resume_id')).toBe('pty-c');
    expired.send(JSON.stringify({ type: 'error', code: 'TERMINAL_GONE', error: 'Session expired' }));
    await expect(status).toContainText('Session expired');
    await page.clock.fastForward('00:01:00');
    expect(sockets.length).toBe(5);
    expect(input).toEqual(['echo once\r', 'echo after\r']);
  } finally {
    backend.kill();
    if (backend.exitCode === null && backend.signalCode === null) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
