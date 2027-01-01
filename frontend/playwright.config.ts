import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "@playwright/test";

const frontendDir = path.dirname(fileURLToPath(import.meta.url));
const mainDbUrl = `sqlite:///${path.join(frontendDir, "e2e", ".tmp", "main.db").replace(/\\/g, "/")}`;
const backendPort = 8011;
const frontendPort = 4173;
const browserChannel = process.env.HOMENET_E2E_BROWSER_CHANNEL ?? "chrome";

export default defineConfig({
  testDir: "./e2e",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${frontendPort}`,
    channel: browserChannel,
    headless: true,
    viewport: { width: 1440, height: 900 },
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: `node e2e/support/run_backend.mjs --host 127.0.0.1 --port ${backendPort} --db-url "${mainDbUrl}" --seed full --reset`,
      url: `http://127.0.0.1:${backendPort}/api/v1/status`,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `npm run preview -- --host 127.0.0.1 --port ${frontendPort} --strictPort`,
      url: `http://127.0.0.1:${frontendPort}`,
      env: { ...process.env, HOMENET_API_TARGET: `http://127.0.0.1:${backendPort}` },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
