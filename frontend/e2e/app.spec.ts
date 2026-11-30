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


test("multiple SARIF reports are combined without losing scanner attribution", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /Analyze a manifest/i }).click();

  const report = (tool: string, rule: string) => ({
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: tool, semanticVersion: "1.0.0", rules: [{ id: rule, shortDescription: { text: tool + " finding" } }] } },
      results: [{ ruleId: rule, message: { text: tool + " detected a test issue" }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/app.ts" }, region: { startLine: 7 } } }] }]
    }]
  });
  await page.locator('input[type="file"]').setInputFiles([
    { name: "codeql.sarif", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(report("CodeQL", "JS_TEST_RULE"))) },
    { name: "semgrep.sarif", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(report("Semgrep", "PY_TEST_RULE"))) }
  ]);

  await expect(page.getByRole("heading", { name: /Multiple scanners findings imported/i })).toBeVisible();
  await expect(page.getByText(/CodeQL/).first()).toBeVisible();
  await expect(page.getByText(/Semgrep/).first()).toBeVisible();
  await expect(page.getByText(/2 finding\(s\) detected/)).toBeVisible();
});


test("landing page and analyzer remain usable on a phone viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Ship with/i })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();

  await page.getByRole("button", { name: /Analyze a manifest/i }).click();
  await expect(page.getByRole("heading", { name: /Know the risk/i })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Release timeline" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Infrastructure map" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();

  await page.getByRole("button", { name: /Analyze manifest/i }).click();
  await expect(page.getByRole("heading", { name: /Readiness overview/i })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();
  await expect(page.getByRole("button", { name: /Export report/i })).toBeVisible();
});

test("landing page navigation and workspace do not overflow at narrow phone width", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto("/");
  await expect(page.getByRole("button", { name: /Analyze a manifest/i })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();

  await page.getByRole("button", { name: /Analyze a manifest/i }).click();
  await expect(page.getByRole("textbox", { name: /Kubernetes YAML manifest/i })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();
});


test("marketing site uses motion and respects reduced-motion preferences", async ({ page }) => {
  await page.goto("/");
  const orbit = page.locator(".orbit-one");
  await expect(orbit).toBeVisible();
  const normalMotion = await orbit.evaluate((element) => getComputedStyle(element).animationName);
  expect(normalMotion).not.toBe("none");

  await page.emulateMedia({ reducedMotion: "reduce" });
  const reducedMotion = await orbit.evaluate((element) => getComputedStyle(element).animationDuration);
  expect(reducedMotion).toBe("1e-05s");
});


test("analyzer results and selected finding inspector animate into view", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /Analyze a manifest/i }).click();
  await page.getByRole("button", { name: /Analyze manifest/i }).click();

  const scoreRing = page.locator(".score-ring");
  const scoreAnimation = await scoreRing.evaluate((element) => getComputedStyle(element).animationName);
  expect(scoreAnimation).toContain("dd-score-arrive");

  const inspector = page.locator(".finding-detail");
  const inspectorAnimation = await inspector.evaluate((element) => getComputedStyle(element).animationName);
  expect(inspectorAnimation).toContain("dd-inspector-arrive");

  const secondFinding = page.locator(".finding-item").nth(1);
  await secondFinding.click();
  await expect(secondFinding).toHaveClass(/selected/);
  await expect(inspector).toBeVisible();

  await page.emulateMedia({ reducedMotion: "reduce" });
  const reducedMotion = await scoreRing.evaluate((element) => getComputedStyle(element).animationName);
  expect(reducedMotion).toBe("none");
});


test("release timeline tracks local readiness, finding review and report export", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /Analyze a manifest/i }).click();
  await expect(page.getByRole("heading", { name: "Release timeline" })).toBeVisible();
  await expect(page.locator(".timeline-step").nth(1).locator("small")).toHaveText("Waiting for analysis");

  await page.getByRole("button", { name: /Analyze manifest/i }).click();
  await expect(page.locator(".timeline-step").nth(1).locator("small")).toHaveText("Checks completed");

  const secondFinding = page.locator(".finding-item").nth(1);
  await secondFinding.click();
  await expect(page.locator(".timeline-metadata span").first()).toHaveText(/1 of .* finding\(s\) opened/);

  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: /Export report/i }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("deployment-readiness-report.json");
  await expect(page.locator(".timeline-step").nth(3).locator("small")).toHaveText("JSON exported");
});

test("infrastructure map exposes interactive local processing stages and respects reduced motion", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /Analyze a manifest/i }).click();

  const flow = page.getByRole("group", { name: "Local analysis flow" });
  await expect(flow).toBeVisible();
  const checksNode = page.getByRole("button", { name: "Inspect Rule checks node" });
  await checksNode.click();
  await expect(checksNode).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("heading", { name: "Rule checks" })).toBeVisible();

  await page.getByRole("button", { name: /Analyze manifest/i }).click();
  await expect(flow).toHaveClass(/is-analyzed/);
  await expect(page.getByText(/signals/).first()).toBeVisible();

  await page.getByRole("button", { name: "Inspect JSON report node" }).click();
  await expect(page.getByRole("heading", { name: "JSON report" })).toBeVisible();

  await page.emulateMedia({ reducedMotion: "reduce" });
  const signalAnimation = await flow.locator(".infra-route").evaluate((element) => getComputedStyle(element, "::after").animationName);
  expect(signalAnimation).toBe("none");
});
