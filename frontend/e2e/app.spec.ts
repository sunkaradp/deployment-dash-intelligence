import { expect, test } from "@playwright/test";

test("visitor can open the analyzer and review the default manifest", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Ship with/i })).toBeVisible();

  await page.getByRole("button", { name: /Analyze a manifest/i }).click();
  await expect(page.getByRole("heading", { name: /Know the risk/i })).toBeVisible();
  await page.getByRole("button", { name: /Analyze manifest/i }).click();

  await expect(page.getByRole("heading", { name: /Readiness overview/i })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Findings/i })).toBeVisible();
});

test("clean sample can be loaded and analyzed", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /Analyze a manifest/i }).click();
  await page.getByRole("button", { name: /Clean sample/i }).click();
  await page.getByRole("button", { name: /Analyze manifest/i }).click();

  await expect(page.getByRole("heading", { name: /Readiness overview/i })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Findings/i })).toBeVisible();
});
