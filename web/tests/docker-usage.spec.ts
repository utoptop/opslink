import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { alignHosts, stackSeries } from '../src/components/dockerSeries';

test.use({
  channel: process.env.PW_CHANNEL || 'chrome',
  viewport: { width: 1440, height: 960 },
  timezoneId: 'Asia/Shanghai',
});
const names = [
  'edge-proxy',
  'livekit',
  'gateway',
  'HAProxy',
  'metrics-agent',
  'HAProxy-SNI',
  'certbot',
  'matrix-proxy',
  'nexus-agent',
  'nginx',
  'auto-up',
  'tiny-sidecar',
];
const sizes = [65.95, 45.51, 28.28, 27.52, 15.43, 14.64, 13.78, 8.34, 3.95, 3.25, 1.12, 0.125];
const point = (ms: number, i: number) => ({
  sampled_at: new Date(ms).toISOString(),
  cpu_percent: 42,
  mem_used_percent: 50,
  mem_used_kb: 1000000,
  mem_total_kb: 2000000,
  net_rx_bps: 41003,
  net_tx_bps: 19200,
  disk_max_percent: 56,
  containers: names.map((name, k) => {
    const v =
      sizes[k] +
      (k > 7
        ? 0
        : sizes[k] *
          (Math.sin(i / 3.5 + k * 2) * 0.042 +
            Math.cos(i / 7 + k * 0.6) * 0.024 +
            (i > 26 ? 0.04 : 0) -
            (i < 24 ? 0.095 : 0) -
            (i >= 18 && i < 24 ? 0.09 : 0) +
            (i >= 45 && i <= 55 ? 0.08 : 0)));
    return {
      id: 'ctr' + k,
      name,
      mem_mib: +v.toFixed(4),
      state: 'running',
      mem_limit_mib: 512,
      mem_percent: 8,
      cpu_percent: k === 11 ? 0.03 : (13 - k) * 0.55,
    };
  }),
});

test('Time alignment, same names across hosts and reporting gaps', () => {
  const hosts = ['primary', 'secondary'].map((id, j) => ({
    host_id: id,
    name: id,
    hostname: id,
    connected: true,
    points: [0, 20, 40, 600, 620].map((s, i) => point((s + 2 * j) * 1000, i)),
  }));
  const chart = alignHosts(hosts, false);
  expect(chart.stamps).toHaveLength(5);
  expect(chart.rows).toHaveLength(names.length * 2);
  const stack = stackSeries(chart.rows, chart.stamps);
  expect(stack.segments).toEqual([
    [0, 1, 2],
    [3, 4],
  ]);
  expect(stack.totals[0]).toBeCloseTo(hosts[0].points[0].containers.reduce((v, c) => v + c.mem_mib, 0) * 2);
  expect(stack.layers.at(-1)!.top).toEqual(stack.totals);
  expect(stackSeries(chart.rows, [0, 86400000]).segments).toEqual([[0], [1]]);
});

test('Stacked container totals, keyboard, filtering, 30 day range and mobile', async ({ page }, info) => {
  test.setTimeout(40000);
  page.setDefaultTimeout(4500);
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bind = '127.0.0.1:' + (socket.address() as { port: number }).port;
  socket.close();
  const dir = mkdtempSync(join(tmpdir(), 'opslink-plot-'));
  const config = join(dir, 'opslink.toml');
  writeFileSync(
    config,
    '[server]\nbind=' +
      JSON.stringify(bind) +
      '\ndata_dir=' +
      JSON.stringify(dir) +
      '\n[monitor]\nbackground_secs=300\n',
  );
  const backend = spawn(resolve('../target/debug/aegis-ssh'), ['--config', config], { cwd: dir });
  const base = 'http://' + bind;
  const api = base + '/api/v1/';
  const end = Date.parse('2026-12-20T10:24:00Z');
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  try {
    await expect
      .poll(async () => {
        try {
          return (await fetch(api + 'health')).ok;
        } catch {
          return false;
        }
      })
      .toBeTruthy();
    const post = async (path: string, data: object) => {
      const r = await page.request.post(api + path, { data });
      expect(r.ok()).toBeTruthy();
      return r.json();
    };
    await post('auth/setup', { username: 'viewer-test', password: 'fixture-access-only-886' });
    const host = await post('hosts', {
      name: 'edge-prod',
      hostname: '192.0.2.27',
      port: 22,
      username: 'fixture',
      auth_type: 'password',
      password: 'example',
    });
    const ranges: string[] = [];
    await page.route('**/api/v1/monitor/fleet**', async (route) => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('history')) {
        const range = url.searchParams.get('range')!;
        ranges.push(range);
        const days = parseInt(range);
        const duration = range.endsWith('d') ? days * 86400000 : 3600000;
        const points = Array.from({ length: 81 }, (_, i) => point(end - duration + (i * duration) / 80, i));
        return route.fulfill({
          json: {
            range,
            generated_at: new Date(end).toISOString(),
            hosts: [{ host_id: host.id, name: host.name, hostname: host.hostname, connected: true, points }],
          },
        });
      }
      return route.fulfill({
        json: {
          sampled_at: new Date(end).toISOString(),
          hosts: [
            {
              host_id: host.id,
              name: host.name,
              hostname: host.hostname,
              connected: true,
              tags: [],
              snapshot: { ...point(end, 80), disks: [], ports: [], networks: [], uptime_secs: 123456 },
            },
          ],
          total_hosts: 1,
          online_hosts: 1,
          avg_cpu_percent: 42,
          max_cpu_percent: 42,
          mem_used_percent: 50,
          used_mem_kb: 1000000,
          total_mem_kb: 2000000,
          alerts: [],
        },
      });
    });
    await page.goto(base);
    const card = page.locator('.du-card');
    const plot = card.locator('svg.cursor-crosshair');
    const pick = async (label: string) => {
      await page.locator('.mon-time').getByRole('button', { name: label, exact: true }).click();
      await expect(card.locator('[data-band]')).toHaveCount(12);
      await expect.poll(() => ranges.at(-1)).toEqual(label);
    };
    await pick('1h');
    await expect(plot.locator('path[fill^="url"]')).toHaveCount(12);
    const capture = async (name: string) => {
      const box = (await card.boundingBox())!;
      const hint = (await tip.count()) ? await tip.boundingBox() : null;
      const y = Math.min(box.y, hint?.y ?? Infinity) - 10;
      const bottom = Math.max(box.y + box.height, hint ? hint.y + hint.height : 0) + 10;
      await page.screenshot({
        path: info.outputPath(name + '.png'),
        clip: {
          x: box.x - 10,
          y: Math.max(y, 0),
          width: box.width + 20,
          height: Math.min(page.viewportSize()!.height, bottom) - Math.max(y, 0),
        },
      });
    };
    const tip = page.locator('.container-hint');
    const hover = async (fraction: number) => {
      await card.scrollIntoViewIfNeeded();
      const rect = (await plot.boundingBox())!;
      await page.mouse.move(rect.x + rect.width * fraction, rect.y + rect.height * 0.44);
      await expect(tip.locator('li')).toHaveCount(12);
    };
    await hover(0.79);
    await expect(tip.locator('footer')).toContainText(
      point(end, 63)
        .containers.reduce((v, c) => v + c.mem_mib, 0)
        .toFixed(2) + ' MiB',
    );
    await expect(tip.locator('li').last()).toContainText('128.00 KiB');
    await expect(card.locator('.du-time span').first()).toBeVisible();
    await capture('docker-memory');
    await plot.click();
    await page.keyboard.press('End');
    await expect(tip.locator('time')).toContainText('18:24');
    await page.keyboard.press('Escape');
    await expect(tip).toHaveCount(0);
    await card.getByRole('searchbox').fill('tiny');
    await expect(card.locator('[data-band]')).toHaveCount(1);
    await expect(card.locator('.du-readout')).toContainText('128.00 KiB');
    await card.getByRole('searchbox').clear();
    await card.getByRole('button', { name: 'CPU' }).click();
    await expect(card.locator('.du-readout')).toContainText('%');
    await card.getByRole('button', { name: '内存' }).click();
    for (const label of ['7d', '14d', '30d']) await pick(label);
    await expect(card.locator('.du-time span').first()).toHaveText('11/20');
    await expect(card.locator('.du-time span').last()).toHaveText('12/20');
    await page.mouse.move(3, 3);
    await card.scrollIntoViewIfNeeded();
    await capture('docker-month');
    await page.setViewportSize({ width: 390, height: 844 });
    await card.evaluate((element) => element.scrollIntoView({ block: 'center' }));
    await expect.poll(() => card.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
    await capture('docker-mobile');
    await hover(0.48);
    expect(
      await tip.evaluate((el) => {
        const r = el.getBoundingClientRect();
        return (
          r.left >= 0 &&
          r.right <= innerWidth &&
          r.bottom <= innerHeight &&
          r.top >= 0 &&
          el.scrollHeight <= el.clientHeight
        );
      }),
    ).toBeTruthy();
    expect(errors).toEqual([]);
  } finally {
    backend.kill();
    if (backend.exitCode === null && !backend.signalCode) await once(backend, 'exit');
    rmSync(dir, { recursive: true, force: true });
  }
});
