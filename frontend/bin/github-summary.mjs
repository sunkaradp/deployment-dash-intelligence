import { appendFile, readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
const MAX_FINDINGS = 50;
function safe(value) {
  return String(value ?? "—").replace(/[\r\n\t]+/g, " ").replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "").replace(/\|/g, "\\|").replace(/([*_{}\[\]()#+.!<>])/g, "\\$1").slice(0, 240);
}
export function renderSummary(report) {
  if (!report || !Array.isArray(report.reports)) throw new Error("Invalid Deploy Dash JSON report: expected a reports array.");
  const files = report.reports, valid = files.filter((item) => !item.error);
  const findings = valid.flatMap((item) => Array.isArray(item.findings) ? item.findings.map((finding) => ({ ...finding, file: item.file })) : []);
  const errors = files.filter((item) => item.error);
  const score = valid.length ? Math.max(...valid.map((item) => Number(item.risk_score) || 0)) : 0;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) { const severity = String(finding.severity || "").toLowerCase(); if (Object.hasOwn(counts, severity)) counts[severity] += 1; }
  const lines = ["## Deployment Dash Intelligence", "", "**Files scanned:** " + files.length + " · **Findings:** " + findings.length + " · **Highest file risk score:** " + score + "/100", "", "| Critical | High | Medium | Low | Errors |", "| ---: | ---: | ---: | ---: | ---: |", "| " + counts.critical + " | " + counts.high + " | " + counts.medium + " | " + counts.low + " | " + errors.length + " |"];
  if (findings.length) {
    lines.push("", "### Findings", "", "| Severity | Rule | Resource / file | Evidence path | Recommendation |", "| --- | --- | --- | --- | --- |");
    for (const finding of findings.slice(0, MAX_FINDINGS)) lines.push("| " + safe(finding.severity) + " | " + safe(finding.rule_id) + " | " + safe(finding.resource || finding.file) + " | " + safe(finding.path) + " | " + safe(finding.recommendation) + " |");
    if (findings.length > MAX_FINDINGS) lines.push("", "Showing first " + MAX_FINDINGS + " of " + findings.length + " findings. See job logs for the full report.");
  } else if (!errors.length) lines.push("", "No findings were reported by the configured rules.");
  if (errors.length) { lines.push("", "### Files that could not be analyzed", ""); for (const item of errors) lines.push("- " + safe(item.file) + ": " + safe(item.error)); }
  lines.push("", "> Advisory manifest analysis only. Review recommendations before applying changes; this is not a runtime or compliance assessment.", "");
  return lines.join("\n");
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const reportPath = process.argv[2], summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!reportPath || !summaryPath) { process.stderr.write("Usage: node github-summary.mjs <report.json> (GITHUB_STEP_SUMMARY required)\n"); process.exit(2); }
  try { await appendFile(summaryPath, renderSummary(JSON.parse(await readFile(reportPath, "utf8"))), "utf8"); }
  catch (error) { process.stderr.write("Could not write Deploy Dash job summary: " + (error instanceof Error ? error.message : "unknown error") + "\n"); process.exit(2); }
}
