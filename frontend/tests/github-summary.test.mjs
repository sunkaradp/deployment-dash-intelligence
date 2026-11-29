import test from "node:test";
import assert from "node:assert/strict";
import { renderSummary } from "../bin/github-summary.mjs";
test("renders severity counts and neutralizes Markdown", () => {
  const summary = renderSummary({ reports: [{ file: "manifests/app.yaml", risk_score: 72, findings: [{ severity: "high", rule_id: "PRIVILEGED_CONTAINER", resource: "Deployment/example", path: "spec.template.spec.containers[0]", recommendation: "Set privileged false | [details](https://evil.example) `</summary>`" }] }] });
  assert.match(summary, /Deployment Dash Intelligence/);
  assert.match(summary, /\| 0 \| 1 \| 0 \| 0 \| 0 \|/);
  assert.ok(summary.includes("PRIVILEGED\\_CONTAINER"));
  assert.doesNotMatch(summary, /\[details\]\(https:\/\/evil\.example\)/);
  assert.match(summary, /Advisory manifest analysis only/);
});
test("reports parse errors and caps findings", () => {
  const findings = Array.from({ length: 55 }, (_, index) => ({ severity: "low", rule_id: "RULE_" + index, path: "path", recommendation: "review" }));
  const summary = renderSummary({ reports: [{ file: "bad.yaml", error: "parse failed" }, { file: "many.yaml", risk_score: 5, findings }] });
  assert.ok(summary.includes("bad\\.yaml"));
  assert.match(summary, /Showing first 50 of 55 findings/);
  assert.doesNotMatch(summary, /RULE_54/);
});
test("rejects malformed report shapes", () => { assert.throws(() => renderSummary({}), /reports array/); });


test("summary shows the source scanner for imported findings", () => { const summary = renderSummary({ reports: [{ file: "scan.sarif", scanner_name: "Multiple scanners", findings: [{ severity: "high", scanner_name: "CodeQL", rule_id: "RULE", resource: "src/app.ts", path: "src/app.ts:8", recommendation: "Review" }] }] }); assert.match(summary, /\| Severity \| Scanner \| Rule/); assert.match(summary, /\| high \| CodeQL \|/); });
