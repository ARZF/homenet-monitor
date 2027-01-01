import { expect, test } from "@playwright/test";

import { forwardApiTo, startBackend } from "./support/backend";

test.describe("Resilience", () => {
  test("renders empty states across pages for an empty database", async ({ page }) => {
    const backend = await startBackend({ port: 8015, seed: "empty" });
    try {
      await forwardApiTo(page, backend.baseUrl);

      await page.goto("/");
      await expect(page.getByText("No devices discovered yet")).toBeVisible();
      await expect(page.getByText("No recent traffic samples")).toBeVisible();
      await expect(page.getByText("No collection run persisted yet")).toBeVisible();

      await page.goto("/devices");
      await expect(page.getByText("No devices discovered yet")).toBeVisible();

      await page.goto("/interfaces");
      await expect(page.getByText("No interfaces recorded yet")).toBeVisible();

      await page.goto("/traffic");
      await expect(page.getByText("No device-scope traffic buckets in this range.")).toBeVisible();
      await expect(page.getByText("No interface-scope traffic buckets in this range.")).toBeVisible();
      await expect(page.getByText("No traffic samples match these filters")).toBeVisible();

      await page.goto("/adapters");
      await expect(page.getByText("status = disabled")).toBeVisible();
      await expect(page.getByText("No persisted adapter rows")).toBeVisible();
      await expect(page.getByText("No persisted IPFIX status yet")).toBeVisible();
    } finally {
      await backend.stop();
    }
  });

  test("surfaces database unavailable without crashing", async ({ page }) => {
    const backend = await startBackend({ port: 8016, seed: "none" });
    try {
      await forwardApiTo(page, backend.baseUrl);

      await page.goto("/");
      await expect(page.getByRole("banner").getByText("Degraded")).toBeVisible();
      await expect(page.getByText("Database: error")).toBeVisible();
      await expect(page.getByText("database unavailable").first()).toBeVisible();

      await page.goto("/devices");
      await expect(page.getByRole("banner").getByText("Degraded")).toBeVisible();
      await expect(page.getByText("Could not load this data")).toBeVisible();
      await expect(page.getByText("database unavailable").first()).toBeVisible();
      await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();

      await page.goto("/adapters");
      await expect(page.getByText("Live IPFIX status could not be loaded")).toBeVisible();
      await expect(page.getByText("database unavailable").first()).toBeVisible();
    } finally {
      await backend.stop();
    }
  });

  test("responsive navigation works on a small viewport", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/");

    await expect(page.getByRole("navigation", { name: "Primary" })).toBeHidden();
    const menuButton = page.getByRole("button", { name: "Menu" });
    await expect(menuButton).toBeVisible();
    await menuButton.click();

    const mobileNav = page.getByRole("navigation", { name: "Primary mobile" });
    await expect(mobileNav).toBeVisible();
    await expect(mobileNav.getByRole("link", { name: /Devices/ })).toBeVisible();
    await mobileNav.getByRole("link", { name: /Devices/ }).click();

    await expect(page).toHaveURL(/\/devices$/);
    await expect(page.getByRole("heading", { level: 1, name: "Devices" })).toBeVisible();
    await expect(mobileNav).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Menu" })).toBeVisible();
  });

  test("command palette supports keyboard navigation, focus restore and device search", async ({ page }) => {
    await page.goto("/");

    const trigger = page.getByRole("button", { name: "Open command palette" });
    await trigger.click();
    const dialog = page.getByRole("dialog", { name: "Command palette" });
    await expect(dialog).toBeVisible();
    const search = page.getByRole("combobox", { name: "Search pages, actions and devices" });
    await expect(search).toBeFocused();

    await search.fill("Traffic");
    // "Interfaces" also mentions traffic in its hint, so the first option wins.
    await expect(dialog.getByRole("option", { name: /Interfaces/ })).toHaveAttribute("aria-selected", "true");
    await page.keyboard.press("ArrowDown");
    await expect(dialog.getByRole("option", { name: /^Traffic/ })).toHaveAttribute("aria-selected", "true");
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(trigger).toBeFocused();

    await page.keyboard.press("Control+k");
    await expect(dialog).toBeVisible();
    await search.fill("Historical charts");
    await expect(dialog.getByRole("option", { name: /^Traffic/ })).toHaveAttribute("aria-selected", "true");
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/traffic$/);
    await expect(page.getByRole("heading", { level: 1, name: "Traffic history" })).toBeVisible();

    // Device search by MAC address from the mobile-friendly trigger.
    await trigger.click();
    await search.fill("a8:bb:cc:dd:ee:02");
    await expect(dialog.getByRole("option", { name: /pixel-phone/ })).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/devices\/mac%3Aa8%3Abb%3Acc%3Add%3Aee%3A02$/);
    await expect(page.getByRole("heading", { level: 1, name: "pixel-phone" })).toBeVisible();
  });
});
