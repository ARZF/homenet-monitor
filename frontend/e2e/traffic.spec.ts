import { expect, test } from "@playwright/test";

function localInput(date: Date): string {
  const pad = (value: number) => value.toString().padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

test.describe("Traffic", () => {
  test("keeps device and interface scopes separate and resets filters", async ({ page }) => {
    await page.goto("/traffic");

    await expect(page.getByRole("heading", { level: 1, name: "Traffic history" })).toBeVisible();
    await expect(page.getByRole("img", { name: "Device traffic (IPFIX) summary chart" })).toBeVisible();
    await expect(page.getByRole("img", { name: "Interface traffic (SNMP IF-MIB) summary chart" })).toBeVisible();
    await expect(page.locator("table tbody tr").first()).toBeVisible();

    await page.getByLabel("Measurement scope").selectOption("device");
    await expect(page.getByRole("img", { name: "Device traffic (IPFIX) summary chart" })).toBeVisible();
    await expect(page.getByRole("img", { name: "Interface traffic (SNMP IF-MIB) summary chart" })).toHaveCount(0);

    // Interface samples must never leak into a device-scope query.
    await page.getByLabel("Source").selectOption("snmp");
    await expect(page.getByText("No traffic samples match these filters")).toBeVisible();
    await expect(page.getByText("No device-scope traffic buckets in this range.")).toBeVisible();

    await page.getByRole("button", { name: "Reset filters" }).click();
    await expect(page.getByRole("img", { name: "Device traffic (IPFIX) summary chart" })).toBeVisible();
    await expect(page.getByRole("img", { name: "Interface traffic (SNMP IF-MIB) summary chart" })).toBeVisible();
    await expect(page.locator("table tbody tr").first()).toBeVisible();
  });

  test("filters by reliability, direction and preset interval", async ({ page }) => {
    await page.goto("/traffic");

    await page.getByLabel("Reliability").selectOption("exact");
    await expect(page.locator("table tbody tr").first()).toBeVisible();
    await expect(page.locator("table tbody").getByText("Sampled")).toHaveCount(0);
    await expect(page.locator("table tbody").getByText("Unknown reliability")).toHaveCount(0);
    await expect(page.locator("table tbody").getByText("Exact").first()).toBeVisible();

    await page.getByLabel("Direction").selectOption("upload");
    await expect(page.locator("table tbody").getByText("Download")).toHaveCount(0);

    await page.getByRole("button", { name: "Reset filters" }).click();
    await page.getByRole("button", { name: "7 days" }).click();
    await expect(page.getByRole("button", { name: "7 days" })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByLabel("Interval")).toHaveValue("day");
    await expect(page.getByText(/day buckets · /)).toBeVisible();

    await page.getByRole("button", { name: "30 days" }).click();
    await expect(page.getByRole("button", { name: "30 days" })).toHaveAttribute("aria-pressed", "true");
  });

  test("validates custom date ranges and sends from/to to the API", async ({ page }) => {
    await page.goto("/traffic");
    await expect(page.locator("table tbody tr").first()).toBeVisible();

    await page.getByRole("button", { name: "Custom range" }).click();
    const fromInput = page.getByLabel("From (local time)");
    const toInput = page.getByLabel("To (local time)");
    await expect(fromInput).toBeVisible();

    const now = new Date();
    await fromInput.fill(localInput(new Date(now.getTime() + 24 * 3600 * 1000)));
    await toInput.fill(localInput(new Date(now.getTime() - 24 * 3600 * 1000)));
    await page.getByRole("button", { name: "Apply range" }).click();
    await expect(page.getByRole("alert")).toHaveText("The start of the range must not be later than the end.");

    await fromInput.fill(localInput(new Date(now.getTime() - 2 * 3600 * 1000)));
    await toInput.fill(localInput(new Date(now.getTime() - 1 * 3600 * 1000)));
    const summaryRequest = page.waitForRequest(
      (request) => request.url().includes("/api/v1/traffic/summary") && request.url().includes("from="),
    );
    await page.getByRole("button", { name: "Apply range" }).click();
    const request = await summaryRequest;
    const url = new URL(request.url());
    expect(url.searchParams.get("from")).toBeTruthy();
    expect(url.searchParams.get("to")).toBeTruthy();
    await expect(page.getByRole("alert")).toHaveCount(0);
    await expect(page.getByText(/range: \d{4}-\d{2}-\d{2}/)).toBeVisible();
  });

  test("shows empty state instead of zero for missing traffic data", async ({ page }) => {
    await page.goto("/traffic");
    await page.getByLabel("Device ID (exact)").fill("mac:does-not-exist");

    await expect(page.getByText("No traffic samples match these filters")).toBeVisible();
    await expect(page.getByText("No device-scope traffic buckets in this range.")).toBeVisible();
    await expect(page.locator("table tbody")).toHaveCount(0);
  });
});
