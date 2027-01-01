import { expect, test, type APIRequestContext } from "@playwright/test";

import { forwardApiTo, freeUdpPort, holdUdpPort, sendIpfixDatagram, startBackend } from "./support/backend";

async function waitForIpfixStatus(
  request: APIRequestContext,
  baseUrl: string,
  expected: string,
  timeoutMs = 15_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const response = await request.get(`${baseUrl}/api/v1/adapters/ipfix/status`);
    if (response.ok()) {
      const body = (await response.json()) as { status?: string };
      if (body.status === expected) return;
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`IPFIX status did not reach ${expected} within ${timeoutMs} ms`);
}

test.describe("Adapters", () => {
  test("keeps live IPFIX runtime state separate from historical persisted status", async ({ page }) => {
    await page.goto("/adapters");

    await expect(page.getByRole("heading", { level: 1, name: "Adapters" })).toBeVisible();
    await expect(page.getByText("status = disabled")).toBeVisible();
    await expect(page.getByText("Historical · not live")).toBeVisible();
    await expect(page.getByText("Traffic observed (mixed reliability)").first()).toBeVisible();
    await expect(
      page.getByText("Persisted by a collection run (possibly a previous application run); not live state."),
    ).toBeVisible();
    await expect(page.getByText("Persisted", { exact: true }).first()).toBeVisible();
    await expect(page.getByRole("heading", { name: "SNMP IF-MIB adapter" })).toBeVisible();
  });

  test("transitions live IPFIX status from listening to traffic observed", async ({ page, request }) => {
    const ipfixPort = await freeUdpPort();
    const backend = await startBackend({ port: 8013, ipfixPort, pollEnabled: true, pollInterval: 5 });
    try {
      await forwardApiTo(page, backend.baseUrl);
      await page.goto("/adapters");

      await expect(page.getByText("status = listening_no_traffic")).toBeVisible({ timeout: 15_000 });
      // The persisted snapshot is still the seeded historical one, not the live state.
      await expect(page.getByText("Historical · not live")).toBeVisible();

      await sendIpfixDatagram(ipfixPort);
      await waitForIpfixStatus(request, backend.baseUrl, "traffic_observed");

      await page.getByRole("button", { name: "Reload adapters" }).click();
      await expect(page.getByText("status = traffic_observed")).toBeVisible();
      await expect(page.getByText("Traffic observed", { exact: true }).first()).toBeVisible();
    } finally {
      await backend.stop();
    }
  });

  test("reports receiver_unavailable when the UDP port cannot be bound", async ({ page }) => {
    const held = await holdUdpPort();
    const backend = await startBackend({ port: 8014, ipfixPort: held.port, pollEnabled: true });
    try {
      await forwardApiTo(page, backend.baseUrl);
      await page.goto("/adapters");

      await expect(page.getByText("status = receiver_unavailable")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByText(/cannot bind UDP receiver/).first()).toBeVisible();
    } finally {
      await backend.stop();
      await held.close();
    }
  });

  test("reports configured_not_started when polling is disabled", async ({ page }) => {
    const ipfixPort = await freeUdpPort();
    const backend = await startBackend({ port: 8012, ipfixPort, pollEnabled: false });
    try {
      await forwardApiTo(page, backend.baseUrl);
      await page.goto("/adapters");

      await expect(page.getByText("status = configured_not_started")).toBeVisible();
      await expect(page.getByText("Traffic observed (mixed reliability)").first()).toBeVisible();
      await expect(page.getByText("Historical · not live")).toBeVisible();
    } finally {
      await backend.stop();
    }
  });
});
