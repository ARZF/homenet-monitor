import { expect, test } from "@playwright/test";

const LAPTOP_PATH = `/devices/${encodeURIComponent("mac:a8:bb:cc:dd:ee:01")}`;
const AMBIGUOUS_PATH = `/devices/${encodeURIComponent("mac:a8:bb:cc:dd:ee:06")}`;

test.describe("Devices", () => {
  test("lists devices with working pagination", async ({ page }) => {
    await page.goto("/devices");

    await expect(page.getByRole("heading", { level: 1, name: "Devices" })).toBeVisible();
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();
    await expect(page.locator("table tbody tr")).toHaveCount(25);

    await page.getByRole("button", { name: "Next" }).click();
    await expect(page.getByText("26–30 of 30 devices")).toBeVisible();
    await expect(page.locator("table tbody tr")).toHaveCount(5);

    await page.getByRole("button", { name: "Previous" }).click();
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();
  });

  test("filters by hostname, IP and MAC and shows empty filter state", async ({ page }) => {
    await page.goto("/devices");

    await page.getByLabel("Hostname contains").fill("laptop");
    await expect(page.getByText("1–1 of 1 devices")).toBeVisible();
    await expect(page.getByRole("link", { name: "laptop-amir" })).toBeVisible();
    await expect(page).toHaveURL(/hostname=laptop/);

    await page.getByRole("button", { name: "Clear filters" }).click();
    await page.getByLabel("IP address (exact)").fill("192.168.1.20");
    await expect(page.getByText("1–1 of 1 devices")).toBeVisible();
    await expect(page.getByRole("link", { name: "pixel-phone" })).toBeVisible();

    await page.getByRole("button", { name: "Clear filters" }).click();
    await page.getByLabel("MAC address").fill("a8:bb:cc:dd:ee:02");
    await expect(page.getByText("1–1 of 1 devices")).toBeVisible();
    await expect(page.getByRole("link", { name: "pixel-phone" })).toBeVisible();

    // Ambiguous IPs are withheld: filtering by one matches no device.
    await page.getByRole("button", { name: "Clear filters" }).click();
    await page.getByLabel("IP address (exact)").fill("192.168.1.99");
    await expect(page.getByText("No devices match these filters")).toBeVisible();

    // Both MAC claims on the ambiguous IP stay in the inventory and are flagged.
    await page.getByRole("button", { name: "Clear filters" }).click();
    await page.getByLabel("Hostname contains").fill("guest");
    await expect(page.getByText("1–1 of 1 devices")).toBeVisible();
    await expect(page.locator("table tbody tr")).toHaveCount(1);
    await expect(page.locator("table tbody").getByText("Ambiguous IP")).toHaveCount(1);

    await page.getByRole("button", { name: "Clear filters" }).click();
    await page.getByLabel("Hostname contains").fill("does-not-exist");
    await expect(page.getByText("No devices match these filters")).toBeVisible();

    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(page.getByText("1–25 of 30 devices")).toBeVisible();
  });

  test("device detail shows identity, IP ownership history and device-scope traffic", async ({ page }) => {
    await page.goto("/devices");
    await page.getByRole("link", { name: "laptop-amir" }).first().click();

    await expect(page.getByRole("heading", { level: 1, name: "laptop-amir" })).toBeVisible();
    await expect(page).toHaveURL(new RegExp(LAPTOP_PATH.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    await expect(page.getByText("mac:a8:bb:cc:dd:ee:01").first()).toBeVisible();

    const history = page.getByRole("heading", { name: "IP ownership history" }).locator("..");
    await expect(history).toBeVisible();
    await expect(page.getByRole("cell", { name: "192.168.1.10", exact: true })).toBeVisible();
    await expect(page.getByRole("cell", { name: "192.168.1.11", exact: true })).toBeVisible();
    await expect(page.getByText("Active", { exact: true })).toBeVisible();
    await expect(page.getByText(/^Ended \d{4}-\d{2}-\d{2}/)).toBeVisible();

    await expect(page.getByRole("img", { name: "Device traffic (IPFIX) summary chart" })).toBeVisible();
    await expect(page.getByText("Pre-NAT LAN flow (IP-based)").first()).toBeVisible();
    await expect(page.getByText("Scope: device").or(page.getByText("scope: device")).first()).toBeVisible();
  });

  test("ambiguous device keeps its warning and missing device shows a clear error", async ({ page }) => {
    await page.goto(AMBIGUOUS_PATH);

    await expect(page.getByRole("heading", { level: 1, name: "unknown-device" })).toBeVisible();
    await expect(page.getByText("Ambiguous IP ownership")).toBeVisible();
    await expect(page.getByText("192.168.1.99").first()).toBeVisible();

    await page.goto(`/devices/${encodeURIComponent("mac:00:00:00:00:00:00")}`);
    await expect(page.getByText("Device could not be loaded")).toBeVisible();
    await expect(page.getByText("device not found")).toBeVisible();
    await expect(page.getByRole("link", { name: "← Back to devices" })).toBeVisible();
  });
});
