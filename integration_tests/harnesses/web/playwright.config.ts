import { defineConfig } from '@playwright/test';
import { existsSync } from 'node:fs';
import { join } from 'node:path';

// This harness pins an older Playwright than the browsers installed for the
// login router; reuse an installed Chromium when the pinned one is missing
// (a local macOS convenience; CI installs the pinned browsers).
const INSTALLED_CHROMIUM = join(process.env.HOME ?? '', 'Library/Caches/ms-playwright/chromium_headless_shell-1254/chrome-headless-shell-mac-arm64/chrome-headless-shell');
const chromiumLaunch = existsSync(INSTALLED_CHROMIUM) ? { launchOptions: { executablePath: INSTALLED_CHROMIUM } } : {};

export default defineConfig({
  testDir: './test',
  // The scenario chains multiple real on-chain transactions against the
  // public Arbitrum Sepolia RPC (root card registerCard, device sub-card
  // registerSubCard, new-card registerCard on offer acceptance), each of
  // which can take up to press's own 300s waitForTransactionReceipt
  // timeout (see press/src/chain/registry.ts) if the RPC lags on receipt
  // propagation. Budget for that worst case rather than a fixed guess.
  timeout: 900_000,
  // One worker: smoke.spec and login.spec both make the press submit
  // transactions from its single signing account. Run in parallel, they
  // race on that account's nonce ("nonce too low" → HTTP 500). Same reason
  // suites/ sets fileParallelism: false.
  workers: 1,
  webServer: {
    // Serves static/ and proxies /proxy/<press|wallet-service|relay>/... to
    // the real services, same-origin — sidesteps those services' missing
    // CORS headers without touching their source (see serve.mjs's doc
    // comment for why).
    command: 'node serve.mjs',
    port: 8901,
    reuseExistingServer: !process.env.CI,
  },
  use: {
    baseURL: 'http://localhost:8901',
  },
  // card_login.md / wallet plan step 1.8: the login runs in all three engines.
  // smoke.spec uses Chrome's CDP virtual authenticator, so it stays Chromium-only.
  projects: [
    { name: 'chromium', use: { browserName: 'chromium', ...chromiumLaunch } },
    { name: 'firefox', use: { browserName: 'firefox' }, testMatch: /login\.spec\.ts/ },
    { name: 'webkit', use: { browserName: 'webkit' }, testMatch: /login\.spec\.ts/ },
  ],
});
