import { defineConfig, devices } from "@playwright/test";

// Starts three local processes: the intentionally vulnerable lab API (127.0.0.1 only),
// the APIShield backend (fresh SQLite DB, lab targets allowed) and the built dashboard.
const PY = process.env.PYTHON ?? "python";
const DB = "/tmp/apishield-e2e.db";

export default defineConfig({
  testDir: "./e2e",
  timeout: 180_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: "http://127.0.0.1:4173",
    trace: "retain-on-failure",
    viewport: { width: 1440, height: 900 },
    colorScheme: "dark",
    launchOptions: process.env.PW_CHROMIUM_PATH ? { executablePath: process.env.PW_CHROMIUM_PATH } : {},
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } },
  ],
  webServer: [
    {
      command: `cd ../backend && ${PY} -c "import uvicorn; from tests.labs.vulnerable_api import make_app; uvicorn.run(make_app(), host='127.0.0.1', port=8766, log_level='warning')"`,
      url: "http://127.0.0.1:8766/api/v2/health",
      reuseExistingServer: false,
    },
    {
      command: `rm -f ${DB} && cd ../backend && ${PY} -m apishield.cli.main server --port 8765`,
      url: "http://127.0.0.1:8765/api/health",
      reuseExistingServer: false,
      env: {
        APISHIELD_ENV: "development",
        APISHIELD_DATABASE_URL: `sqlite:///${DB}`,
        APISHIELD_SECRET_KEY: "e2e-only-secret-key-0123456789abcdefghijklmnop",
        APISHIELD_ALLOW_PRIVATE_TARGETS: "true",
        APISHIELD_CORS_ORIGINS: "http://127.0.0.1:4173",
      },
    },
    {
      command: "npm run build && npx vite preview --host 127.0.0.1 --port 4173 --strictPort",
      url: "http://127.0.0.1:4173",
      reuseExistingServer: false,
      env: { APISHIELD_API: "http://127.0.0.1:8765" },
      timeout: 120_000,
    },
  ],
});
