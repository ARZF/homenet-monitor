import { expect, test } from "@playwright/test";

test.describe("Interfaces", () => {
  test("lists interfaces and shows interface-scope traffic samples", async ({ page }) => {
    await page.goto("/interfaces");

    await expect(page.getByRole("heading", { level: 1, name: "Interfaces" })).toBeVisible();
    await expect(page.getByRole("button", { name: "eth0" })).toBeVisible();
    await expect(page.getByRole("button", { name: "br-lan" })).toBeVisible();
    await expect(page.getByRole("button", { name: "wlan0" })).toBeVisible();

    await page.getByRole("button", { name: "eth0" }).click();

    await expect(page.getByRole("heading", { name: "eth0" })).toBeVisible();
    await expect(page.getByText("Scope: interface").first()).toBeVisible();
    await expect(page.getByText("SNMP IF-MIB · scope: interface")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Interface traffic samples" })).toBeVisible();
    await expect(page.locator("table tbody tr").first()).toBeVisible();
    await expect(page.getByText(/\/s$/).first()).toBeVisible();
    await expect(page.getByText("Source: SNMP")).toBeVisible();
  });

  test("filters by ifIndex and agent key and validates ifIndex", async ({ page }) => {
    await page.goto("/interfaces");

    await page.getByLabel("ifIndex").fill("2");
    await expect(page.getByText("1–1 of 1 interfaces")).toBeVisible();
    await expect(page.getByRole("button", { name: "br-lan" })).toBeVisible();
    await expect(page.getByRole("button", { name: "eth0" })).toHaveCount(0);

    await page.getByRole("button", { name: "Clear filters" }).click();
    await page.getByLabel("Agent key (exact, host:port)").fill("192.168.1.1:161");
    await expect(page.getByText("1–3 of 3 interfaces")).toBeVisible();

    await page.getByLabel("ifIndex").fill("abc");
    await expect(page.getByRole("alert")).toHaveText("ifIndex must be a non-negative whole number.");
    await expect(page.getByLabel("ifIndex")).toHaveAttribute("aria-invalid", "true");
  });
});
