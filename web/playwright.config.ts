import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  workers: 1,
  timeout: 45_000,
  expect: { timeout: 8_000 },
  use: {
    baseURL: 'http://127.0.0.1:4173',
    channel: process.env.OPSLINK_CHROMIUM ? undefined : 'chrome',
    launchOptions: {
      executablePath: process.env.OPSLINK_CHROMIUM || undefined,
      args: process.env.OPSLINK_CONSTRAINED === '1'
        ? ['--disable-gpu', '--disable-software-rasterizer']
        : [],
    },
    headless: true,
    trace: 'off',
  },
  webServer: {
    command: 'npx vite preview --host 127.0.0.1 --port 4173 --strictPort',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
