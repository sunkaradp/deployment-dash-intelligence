
const MAX_FINDINGS = 50;
function safe(value) {
  return String(value ?? "—").replace(/[\r\n\t]+/g, " ").replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "").replace(/\|/g, "\\|").replace(/([`*_{}\[\]()#+.!<>])/g, "\\$1").slice(0, 240);
}
export function renderSummary(report) {
  if (!report || !Array.isArray(report.reports)) throw new Error("Invalid Deploy Dash JSON report: expected a reports array.");
  const files = report.reports, valid = files.filter((item) => !item.error);
  const findings = valid.flatMap((item) => Array.isArray(item.findings) ? item.findings.map((finding) => ({ ...finding, scanner_name: finding.scanner_name || item.scanner_name || "Deploy Dash", file: item.file })) : []);
  const errors = files.filter((item) => item.error);
  const score = valid.length ? Math.max(...valid.map((item) => Number(item.risk_score) || 0)) : 0;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) { const severity = String(finding.severity || "").toLowerCase(); if (Object.hasOwn(counts, severity)) counts[severity] += 1; }
  const lines = ["## Deployment Dash Intelligence", "", "**Inputs reviewed:** " + files.length + " · **Findings:** " + findings.length + " · **Highest local risk score:** " + score + "/100", "", "| Critical | High | Medium | Low | Errors |", "| ---: | ---: | ---: | ---: | ---: |", "| " + counts.critical + " | " + counts.high + " | " + counts.medium + " | " + counts.low + " | " + errors.length + " |"];
  if (findings.length) {
    lines.push("", "### Findings", "", "| Severity | Scanner | Rule | Resource / file | Evidence path | Recommendation |", "| --- | --- | --- | --- | --- | --- |");
    for (const finding of findings.slice(0, MAX_FINDINGS)) lines.push("| " + safe(finding.severity) + " | " + safe(finding.scanner_name) + " | " + safe(finding.rule_id) + " | " + safe(finding.resource || finding.file) + " | " + safe(finding.path) + " | " + safe(finding.recommendation) + " |");
    if (findings.length > MAX_FINDINGS) lines.push("", "Showing first " + MAX_FINDINGS + " of " + findings.length + " findings. See job logs for the full report.");
  } else if (!errors.length) lines.push("", "No findings were reported by the configured rules.");
  if (errors.length) { lines.push("", "### Files that could not be analyzed", ""); for (const item of errors) lines.push("- " + safe(item.file) + ": " + safe(item.error)); }
  lines.push("", "> Advisory configuration and scanner-finding review only. Review recommendations before applying changes; this does not assess runtime state or certify compliance.", "");
  return lines.join("\n");
}
