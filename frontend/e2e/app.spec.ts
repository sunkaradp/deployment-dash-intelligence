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


test("manifest canary values are not sent in browser network requests", async ({ page }) => {
  const canary = "DEPLOYDASH_PRIVACY_CANARY_7f31c9";
  const leaks: string[] = [];
  page.on("request", (request) => {
    const body = request.postData() || "";
    if (request.url().includes(canary) || body.includes(canary)) leaks.push(request.url());
  });

  await page.goto("/");
  await page.getByRole("button", { name: /Analyze a manifest/i }).click();
  await page.getByRole("textbox").first().fill([
    "apiVersion: apps/v1",
    "kind: Deployment",
    "metadata:",
    "  name: privacy-check",
    "  annotations:",
    "    example.com/canary: " + canary,
    "spec:",
    "  replicas: 1",
    "  selector:",
    "    matchLabels:",
    "      app: privacy-check",
    "  template:",
    "    metadata:",
    "      labels:",
    "        app: privacy-check",
    "    spec:",
    "      containers:",
    "        - name: app",
    "          image: nginx:1.27",
  ].join("\n"));
  await page.getByRole("button", { name: /Analyze manifest/i }).click();
  await expect(page.getByRole("heading", { name: /Readiness overview/i })).toBeVisible();
  expect(leaks).toEqual([]);
});
