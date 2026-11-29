import { appendFile, readFile } from "node:fs/promises";
import { renderSummary } from "./github-summary.mjs";

const [reportPath, summaryPath] = process.argv.slice(2);
if (!reportPath || !summaryPath) {
  process.stderr.write("Usage: node write-github-summary.mjs <report.json> <summary-file>\n");
  process.exit(2);
}
try {
  const report = JSON.parse(await readFile(reportPath, "utf8"));
  await appendFile(summaryPath, renderSummary(report), "utf8");
} catch (error) {
  process.stderr.write("Could not write Deploy Dash job summary: " + (error instanceof Error ? error.message : "unknown error") + "\n");
  process.exit(2);
}
