import fs from "node:fs";
import path from "node:path";
import { expect, type Page, test } from "@playwright/test";

const LAB = "http://127.0.0.1:8766";
const SHOTS = process.env.SCREENSHOT_DIR;
const SPEC = fs.readFileSync(path.resolve(import.meta.dirname, "lab-openapi.json"), "utf-8");

async function shot(page: Page, name: string) {
  if (!SHOTS) return;
  fs.mkdirSync(SHOTS, { recursive: true });
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
}

function labToken(sub: string): string {
  // Same HS256 tokens the lab issues (lab-only secret; see backend/tests/labs/vulnerable_api.py)
  return process.env[`LAB_TOKEN_${sub}`] ?? "";
}

test("register, add target, import, authorize, scan, triage and report", async ({ page }) => {
  test.skip(!labToken("ALICE"), "LAB_TOKEN_ALICE/BOB are provided by the e2e runner script");

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to APIShield" })).toBeVisible();
  await shot(page, "01-login");
  await page.getByRole("link", { name: "Create a workspace" }).click();
  await page.getByLabel("Full name").fill("Kirtan");
  await page.getByLabel("Workspace").fill("Security Lab");
  await page.getByLabel("Email").fill("owner@example.com");
  await page.getByLabel("Password", { exact: true }).fill("e2e-password-12345");
  await page.getByLabel("Confirm password").fill("e2e-password-12345");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await expect(page.getByText("No targets yet")).toBeVisible();

  // target
  await page.getByRole("link", { name: "Add your first target" }).click();
  await page.getByLabel("Name").fill("Lab API");
  await page.getByLabel("Base URL").fill(LAB);
  await page.getByLabel("Environment").selectOption("testing");
  await page.getByRole("switch", { name: "Isolated lab mode" }).click();
  await page.getByRole("button", { name: "Create target" }).click();
  await expect(page.getByRole("heading", { name: "Lab API" })).toBeVisible();

  // import spec
  await page.getByLabel("Specification content").fill(SPEC);
  await page.getByRole("button", { name: "Import" }).click();
  await expect(page.getByText(/Imported 10 new/)).toBeVisible();
  await expect(page.getByRole("tab", { name: "Endpoints (10)" })).toBeVisible();

  // scope: raise rate limit for a quick test run
  await page.getByRole("tab", { name: "Scope" }).click();
  await page.getByLabel("Requests / second").fill("50");
  await page.getByRole("button", { name: "Save scope" }).click();
  await expect(page.getByText(/Scope saved/)).toBeVisible();

  // user contexts
  await page.getByRole("tab", { name: "Authentication" }).click();
  for (const [name, sub, isDefault] of [
    ["alice", "ALICE", true],
    ["bob", "BOB", false],
  ] as const) {
    await page.getByRole("button", { name: "Add context" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name").fill(name);
    await dialog.getByLabel("Type").selectOption("jwt");
    await dialog.getByLabel("Secret / token").fill(labToken(sub));
    if (isDefault) await dialog.getByLabel(/Default/).check();
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("cell", { name: new RegExp(`^${name}`) })).toBeVisible();
  }
  await expect(page.getByText(labToken("ALICE"))).toHaveCount(0);

  // authorization
  await page.getByRole("tab", { name: "Authorization" }).click();
  await page.getByLabel(/Authorized by/).fill("APIShield test suite (lab owner)");
  await page.getByLabel(/Statement/).fill("Local intentionally vulnerable lab started by the e2e runner.");
  await page.getByRole("checkbox", { name: /I confirm I own this API/ }).check();
  await page.getByRole("button", { name: "Record authorization" }).click();
  await expect(page.getByText("Authorized for the current scope")).toBeVisible();
  await page.getByRole("tab", { name: "Endpoints (10)" }).click();
  await shot(page, "03-target-detail");

  // scan
  await page.getByRole("link", { name: "Scan", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Target").selectOption({ label: "Lab API" });
  await dialog.getByText("Advanced options").click();
  await dialog.getByLabel(/Object identifiers per context/).fill('{"alice": {"user_id": "1"}}');
  await dialog.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByText(/Scan · Lab API/)).toBeVisible();
  await shot(page, "04-scan-running");
  await expect(page.getByText("completed", { exact: true }).first()).toBeVisible({ timeout: 150_000 });
  await expect(page.getByRole("link", { name: /SQL injection indicator/ })).toBeVisible();
  await shot(page, "05-scan-results");

  // findings & triage
  await page.getByRole("link", { name: "Vulnerabilities" }).click();
  await page.getByLabel("Severity").selectOption("critical");
  await expect(page.getByRole("link", { name: "JWT with alg 'none' accepted" })).toBeVisible();
  await page.getByLabel("Severity").selectOption("");
  await shot(page, "06-vulnerabilities");
  await page.getByRole("link", { name: "Object of one user readable by another user" }).click();
  await expect(page.getByText(/received the same object/)).toBeVisible();
  // alice owns user 1 (configured object id) -> high confidence, not "needs verification"
  await expect(page.getByText(/context 'bob' received the same object as 'alice'/)).toBeVisible();
  await expect(page.getByText("Needs verification")).toHaveCount(0);
  await expect(page.getByText(labToken("BOB"))).toHaveCount(0);
  await page.getByLabel("Change status").selectOption("confirmed");
  await page.getByLabel("Note").fill("Reproduced against the lab database.");
  await page.getByRole("button", { name: "Update status" }).click();
  await expect(page.getByText(/Status changed to Confirmed/)).toBeVisible();
  await page.getByRole("button", { name: "Explain (deterministic)" }).click();
  await expect(page.getByText("Deterministic guidance", { exact: true })).toBeVisible();
  await shot(page, "07-finding-detail");

  // report
  await page.getByRole("link", { name: "Security Reports" }).click();
  await page.getByLabel("Format").selectOption("html");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: /Generate & download/ }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/\.html$/);
  const html = fs.readFileSync(await file.path(), "utf-8");
  expect(html).toContain("Executive summary");
  expect(html).not.toContain(labToken("ALICE"));
  await shot(page, "08-reports");

  // overview reflects real data
  await page.getByRole("link", { name: "Overview" }).click();
  await expect(page.getByText("Vulnerability trend")).toBeVisible();
  await shot(page, "02-overview");
  await page.getByRole("link", { name: "API Explorer" }).click();
  await expect(page.getByText("/api/v2/users/{user_id}").first()).toBeVisible();
  await shot(page, "09-api-explorer");
  await page.getByRole("link", { name: "Integrations" }).click();
  await expect(page.getByText("apishield scan")).toBeVisible();
  await shot(page, "10-integrations");
});
