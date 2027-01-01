import { expect, test } from "@playwright/test";

test.describe("Dashboard", () => {
  test("loads real backend data and keeps measurement scopes separate", async ({ page }) => {
    const pageErrors: Error[] = [];
    page.on("pageerror", (error) => pageErrors.push(error));

    await page.goto("/");

    await expect(page.getByRole("heading", { level: 1, name: "Network overview" })).toBeVisible();
    await expect(page.getByRole("banner").getByText("API ok")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Discovered devices" })).toBeVisible();
    await expect(page.getByRole("link", { name: "laptop-amir" })).toBeVisible();

    // One chart per measurement scope, never combined into a single total.
    await expect(page.getByRole("img", { name: "Device traffic (IPFIX) summary chart" })).toBeVisible();
    await expect(page.getByRole("img", { name: "Interface traffic (SNMP IF-MIB) summary chart" })).toBeVisible();

    await expect(page.getByRole("heading", { name: "Recent traffic activity" })).toBeVisible();
    await expect(page.getByRole("link", { name: "mac:a8:bb:cc:dd:ee:01" }).first()).toBeVisible();

    // Freshness is explicit and never claims a live stream.
    await expect(page.getByText(/Data loaded \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC/)).toBeVisible();
    await expect(page.getByText("Collected periodically — not a live stream.")).toBeVisible();

    expect(pageErrors).toEqual([]);
  });

  test("shows API failure state and recovers on retry", async ({ page }) => {
    await page.route("**/api/v1/**", (route) => route.abort());
    await page.goto("/");

    await expect(page.getByRole("heading", { level: 1, name: "Network overview" })).toBeVisible();
    await expect(page.getByText("App status is unavailable")).toBeVisible();
    await expect(page.getByRole("banner").getByText("API offline")).toBeVisible();
    await expect(
      page.getByText("The API is unreachable. Check that the backend is running.").first(),
    ).toBeVisible();
    await expect(page.getByText("Last refresh failed").first()).toBeVisible();

    await page.unroute("**/api/v1/**");
    await page.getByRole("button", { name: "Reload data" }).click();

    await expect(page.getByRole("banner").getByText("API ok")).toBeVisible();
    await expect(page.getByRole("link", { name: "laptop-amir" })).toBeVisible();
    await expect(page.getByText("App status is unavailable")).toHaveCount(0);
  });
});
