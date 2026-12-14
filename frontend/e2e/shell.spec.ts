import { expect, test } from "@playwright/test";

test("workspace shell, search, and theme are usable", async ({ page }, testInfo) => {
  await page.route("**/api/**", async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    const body = pathname === "/api/settings" ? { tier_count: 2, tiers: {} } : [];
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  });
  await page.goto("/");
  await expect(page.getByText("Sonata", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create pentest" })).toBeVisible();

  if (testInfo.project.name === "desktop") {
    await expect(page.getByRole("navigation", { name: "Pentest navigation" })).toBeVisible();
    await page.getByRole("button", { name: "Collapse navigation" }).click();
    await expect(page.locator(".beautiful-shell")).toHaveClass(/sidebar-collapsed/);
    await page.getByRole("button", { name: "Expand navigation" }).click();
    await expect(page.locator(".beautiful-shell")).not.toHaveClass(/sidebar-collapsed/);
    await page.keyboard.press("Control+K");
    await expect(page.getByRole("dialog", { name: "Search workspace" })).toBeVisible();
    await page.keyboard.press("Escape");
  } else {
    await page.getByRole("button", { name: "Expand navigation" }).click();
    await expect(page.locator(".shell-sidebar")).toHaveClass(/open/);
    await page.mouse.click((page.viewportSize()?.width ?? 412) - 4, 120);
    await expect(page.locator(".shell-sidebar")).not.toHaveClass(/open/);
    await page.getByRole("button", { name: "Create pentest" }).click();
    // The dialog opens on the setup choice; the form under test is the manual one.
    await page.getByRole("button", { name: /Manual setup/ }).click();
    await page.getByRole("button", { name: /CTF/ }).click();
    const modalBody = page.locator(".modal-body");
    await expect(modalBody).toBeVisible();
    const scrollable = await modalBody.evaluate((element) => element.scrollHeight > element.clientHeight);
    expect(scrollable).toBe(true);
    await modalBody.evaluate((element) => { element.scrollTop = element.scrollHeight; });
    await expect(page.locator(".modal-foot").getByRole("button", { name: "Create pentest", exact: true })).toBeVisible();
    await page.locator(".modal-head .x").click();
  }

  await page.getByRole("button", { name: /Switch to (light|dark) mode/ }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", /^(light|dark)$/);
  const noPageOverflow = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  expect(noPageOverflow).toBe(true);
});
