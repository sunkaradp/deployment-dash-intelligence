import { readFile } from "node:fs/promises";
import { renderSummary } from "./github-summary.mjs";

try {
  const report = JSON.parse(await readFile(0, "utf8"));
  process.stdout.write(renderSummary(report));
} catch (error) {
  process.stderr.write("Could not render Deploy Dash job summary: " + (error instanceof Error ? error.message : "unknown error") + "\n");
  process.exit(2);
}
