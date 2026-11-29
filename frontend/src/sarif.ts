import type { Analysis, Finding, Severity } from "./analyzer.js";
const MAX_FINDINGS = 5_000;
function obj(value: unknown): Record<string, any> { return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, any> : {}; }
function boundedText(value: unknown, field: string, maxLength: number): string { if (value == null) return ""; if (typeof value !== "string") throw new Error("SARIF " + field + " must be a string."); if (value.length > maxLength) throw new Error("SARIF " + field + " exceeds the " + maxLength + " character safety limit."); return value; }
function record(value: unknown, field: string): Record<string, any> { if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("SARIF " + field + " must be an object."); return value as Record<string, any>; }
function safeHelpUri(value: unknown): string | undefined { if (typeof value !== "string" || value.length > 2_048) return undefined; try { const parsed = new URL(value); return parsed.protocol === "https:" ? parsed.href : undefined; } catch { return undefined; } }
export function analysisFromSarif(raw: unknown): Analysis {
  const report = record(raw, "report");
  if (report.version !== "2.1.0") throw new Error("Only SARIF version 2.1.0 is supported.");
  if (!Array.isArray(report.runs) || report.runs.length === 0) throw new Error("This file does not contain a SARIF runs array.");
  const runs = report.runs;
  if (runs.length > 50) throw new Error("SARIF report exceeds the 50-run safety limit.");

  const findings: Finding[] = [];
  const seen = new Set<string>();
  const artifactUrisWithFindings = new Set<string>();
  const scannerNames = new Set<string>();

  let importedResultCount = 0;
  let importedRuleCount = 0;
  let primaryScannerName = "External scanner";
  let primaryScannerSet = false;
  for (const runValue of runs) {
    const run = record(runValue, "run " + (findings.length + 1));
    const tool = record(run.tool, "tool");
    const driver = record(tool.driver, "driver");
    const runScannerName = boundedText(driver.name || "External scanner", "tool name", 256) || "External scanner";
    const runScannerVersion = boundedText(driver.semanticVersion || driver.version, "tool version", 128) || undefined;
    scannerNames.add(runScannerName);
    if (!primaryScannerSet) { primaryScannerName = runScannerName; primaryScannerSet = true; }
    if (driver.rules != null && !Array.isArray(driver.rules)) throw new Error("SARIF rules must be an array.");
    const rules = (driver.rules || []).map((rule: unknown, index: number) => record(rule, "rule " + (index + 1)));
    const rulesById = new Map<string, Record<string, any>>();
    for (const rule of rules) { if (typeof rule.id === "string" && !rulesById.has(rule.id)) rulesById.set(rule.id, rule); }
    importedRuleCount += rules.length;
    if (importedRuleCount > 10_000) throw new Error("SARIF report exceeds the 10,000-rule safety limit.");
    if (run.results != null && !Array.isArray(run.results)) throw new Error("SARIF results must be an array.");
    const results = run.results || [];
    if (results.length > MAX_FINDINGS - importedResultCount) throw new Error("SARIF report exceeds the 5,000-result safety limit.");

    for (const item of results) {
      importedResultCount += 1;
      if (importedResultCount > MAX_FINDINGS) throw new Error("SARIF report exceeds the 5,000-result safety limit.");
      const result = record(item, "result " + importedResultCount);
      const ruleId = boundedText(result.ruleId, "rule ID", 256) || "EXTERNAL_SCANNER_FINDING";
      const ruleIndex = Number.isInteger(result.ruleIndex) ? Number(result.ruleIndex) : -1;
      const descriptor = rulesById.get(ruleId) || (ruleIndex >= 0 && ruleIndex < rules.length ? rules[ruleIndex] : undefined) || {};
      const resultProperties = result.properties == null ? {} : record(result.properties, "result properties");
      const ruleProperties = descriptor.properties == null ? {} : record(descriptor.properties, "rule properties");
      const rawLevel = result.level ?? obj(descriptor.defaultConfiguration).level;
      const sourceLevel = rawLevel == null ? undefined : boundedText(rawLevel, "result level", 64) || undefined;
      const level = (sourceLevel || "warning").toLowerCase();
      const rawSourceSeverity = resultProperties.severity ?? resultProperties.controlSeverity ??
        ruleProperties.severity ?? ruleProperties.controlSeverity;
      const sourceSeverity = rawSourceSeverity == null ? undefined : boundedText(rawSourceSeverity, "source severity", 64) || undefined;
      const severityText = (sourceSeverity || "").toLowerCase();
      const rawSecurityScore = resultProperties["security-severity"] ?? ruleProperties["security-severity"];
      const parsedSecurityScore = typeof rawSecurityScore === "number" ? rawSecurityScore
        : typeof rawSecurityScore === "string" && rawSecurityScore.trim() !== "" ? Number(rawSecurityScore) : NaN;
      const sourceSecurityScore = Number.isFinite(parsedSecurityScore) && parsedSecurityScore >= 0 && parsedSecurityScore <= 10
        ? parsedSecurityScore : undefined;
      const securitySeverity = sourceSecurityScore ?? 0;
      const severity: Severity = /critical/.test(severityText) || securitySeverity >= 9 ? "critical"
        : /high/.test(severityText) || securitySeverity >= 7 || level === "error" ? "high"
        : /low|info/.test(severityText) || level === "note" ? "low" : "medium";

      const firstLocation = Array.isArray(result.locations) ? obj(result.locations[0]) : {};
      const physicalLocation = obj(firstLocation.physicalLocation);
      const artifact = obj(physicalLocation.artifactLocation);
      const region = obj(physicalLocation.region);
      const uri = boundedText(artifact.uri || "manifest", "artifact URI", 2_048);
      const line = region.startLine ? ":" + region.startLine : "";
      const path = uri + line;
      const message = boundedText(
        obj(result.message).text || obj(descriptor.shortDescription).text || ruleId,
        "result message", 4_096
      );
      const key = runScannerName + "|" + ruleId + "|" + path + "|" + message;
      if (seen.has(key)) continue;
      seen.add(key);
      artifactUrisWithFindings.add(uri);

      const affectedResources = boundedText(resultProperties.affectedResources, "affected resources", 4_096);
      const affectedFields = boundedText(resultProperties.affectedFields, "affected fields", 4_096);
      const affectedText = message + "\n" + (affectedResources || affectedFields);
      const containerMatch = affectedText.match(/\(([^()]+)\)/);
      const container = containerMatch?.[1];
      const resourceFromProps = boundedText(resultProperties.resourceName || resultProperties.resource || resultProperties.workload, "resource name", 2_048);
      const resource = resourceFromProps || (container ? "Container: " + container : "Workload not specified");
      const namespace = boundedText(resultProperties.namespace, "namespace", 256);
      const title = boundedText(
        obj(descriptor.shortDescription).text || obj(result.message).text || ruleId.replace(/[-_]/g, " "),
        "rule title", 1_024
      );
      const helpText = boundedText(
        obj(resultProperties).remediation || obj(resultProperties).recommendation || obj(descriptor.help).text ||
        "Review the source scanner rule and validate the finding in the target environment before remediation.",
        "recommendation", 4_096
      );
      findings.push({
        rule_id: ruleId,
        severity,
        title,
        message,
        path,
        recommendation: helpText,
        help_uri: safeHelpUri(descriptor.helpUri),
        resource,
        container,
        namespace: namespace || undefined,
        scanner_name: runScannerName,
        scanner_version: runScannerVersion,
        source_severity: sourceSeverity,
        source_level: sourceLevel,
        source_security_score: sourceSecurityScore,
        points: severity === "critical" ? 25 : severity === "high" ? 15 : severity === "medium" ? 8 : 4,
      });
    }
  }

  const score = Math.min(100, findings.reduce((sum, item) => sum + item.points, 0));
  const risk: Severity = score >= 60 ? "critical" : score >= 35 ? "high" : score >= 15 ? "medium" : "low";
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  findings.forEach((item) => { bySeverity[item.severity] += 1; });

  return {
    source: "sarif",
    scanner_name: scannerNames.size > 1 ? "Multiple scanners" : primaryScannerName,
    risk_score: score,
    risk_level: risk,
    summary: { workloads_analyzed: artifactUrisWithFindings.size, documents_ignored: 0, findings: findings.length, by_severity: bySeverity },
    findings,
    disclaimer: "Imported SARIF results. The count represents unique artifact files with findings; source scanner identity and severity are retained where supplied. The 0–100 indicator is a local heuristic, not a scanner score or compliance rating.",
  };
}
