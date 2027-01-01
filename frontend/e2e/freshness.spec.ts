import { expect, test } from "@playwright/test";

test.describe("Refresh and freshness", () => {
  test("shows last-updated time, never polls, and reloads only on demand", async ({ page }) => {
    await page.goto("/devices");
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();

    const freshness = page.getByRole("status").filter({ hasText: "Collected periodically" });
    await expect(freshness).toContainText(/Data loaded \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC/);
    await expect(freshness).toContainText("Collected periodically — not a live stream.");

    let deviceRequests = 0;
    page.on("request", (request) => {
      if (request.url().includes("/api/v1/devices")) deviceRequests += 1;
    });

    await page.waitForTimeout(1200);
    expect(deviceRequests).toBe(0);

    await page.getByRole("button", { name: "Reload devices" }).click();
    await expect.poll(() => deviceRequests).toBe(1);
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();
    await expect(freshness).not.toContainText("Last refresh failed");
  });

  test("app shell owns the single /status request across navigation", async ({ page }) => {
    let statusRequests = 0;
    page.on("request", (request) => {
      if (request.url().endsWith("/api/v1/status")) statusRequests += 1;
    });

    await page.goto("/");
    await expect(page.getByRole("banner").getByText("API ok")).toBeVisible();
    await expect.poll(() => statusRequests).toBe(1);

    await page.getByRole("navigation", { name: "Primary" }).getByRole("link", { name: "Adapters" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Adapters" })).toBeVisible();
    await expect(page.getByText("status = disabled")).toBeVisible();
    await page.waitForTimeout(300);
    expect(statusRequests).toBe(1);
  });

  test("global refresh action reloads the current page data", async ({ page }) => {
    await page.goto("/devices");
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();

    let deviceRequests = 0;
    page.on("request", (request) => {
      // The page query uses limit=25; the palette's device lookup uses limit=200.
      if (request.url().includes("/api/v1/devices") && request.url().includes("limit=25")) deviceRequests += 1;
    });

    await page.keyboard.press("Control+k");
    const dialog = page.getByRole("dialog", { name: "Command palette" });
    await dialog.getByRole("option", { name: /Reload current page data/ }).click();
    await expect.poll(() => deviceRequests).toBe(1);
    await expect(page.getByRole("status").filter({ hasText: "Collected periodically" })).toContainText("Data loaded");
  });

  test("concurrent reloads settle on the latest response without stale data or stuck loading", async ({ page }) => {
    await page.goto("/devices");
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();

    let delayed = false;
    let requests = 0;
    await page.route("**/api/v1/devices**", async (route) => {
      requests += 1;
      if (!delayed) {
        delayed = true;
        await new Promise((resolve) => setTimeout(resolve, 800));
      }
      try {
        await route.continue();
      } catch {
        // The first request is intentionally aborted by the second reload.
      }
    });

    const reload = page.getByRole("button", { name: "Reload devices" });
    await reload.click();
    await reload.click();

    await expect.poll(() => requests).toBeGreaterThanOrEqual(2);
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();
    const freshness = page.getByRole("status").filter({ hasText: "Collected periodically" });
    await expect(freshness).toContainText("Data loaded");
    await expect(freshness).not.toContainText("Updating…");
    await expect(freshness).not.toContainText("Last refresh failed");
  });

  test("failed refresh is reported and recovers on retry", async ({ page }) => {
    await page.goto("/devices");
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();

    await page.route("**/api/v1/devices**", (route) =>
      route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ detail: "database unavailable" }) }),
    );
    await page.getByRole("button", { name: "Reload devices" }).click();
    const freshness = page.getByRole("status").filter({ hasText: "Collected periodically" });
    await expect(freshness).toContainText("Last refresh failed");
    await expect(page.getByText("database unavailable").first()).toBeVisible();

    await page.unroute("**/api/v1/devices**");
    await page.getByRole("button", { name: "Reload devices" }).click();
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();
    await expect(freshness).not.toContainText("Last refresh failed");
  });

  test("every page labels data as periodically collected, not live", async ({ page }) => {
    for (const path of ["/", "/devices", "/interfaces", "/traffic", "/adapters"]) {
      await page.goto(path);
      await expect(page.getByText("Collected periodically — not a live stream.")).toBeVisible();
    }
  });
});
