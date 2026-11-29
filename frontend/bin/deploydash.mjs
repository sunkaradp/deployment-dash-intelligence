#!/usr/bin/env node
import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { analyzeYaml } from "../.cli-build/analyzer.js";
import { analysisFromSarif } from "../.cli-build/sarif.js";

const MAX_FILES = 200;
const MAX_FILE_BYTES = 1_000_000;
const MAX_TOTAL_INPUT_BYTES = 20_000_000;

function addFile(target, files) {
  if (files.length >= MAX_FILES) throw new Error(`Input contains more than ${MAX_FILES} input files.`);
  files.push(target);
}

function usage() {
  process.stdout.write("Deploy Dash CLI\n\nUsage: npm run deploydash -- <file-or-directory> [--json]\n\nScans YAML/JSON Kubernetes manifests and imports SARIF 2.1.0 reports. Read-only; no cluster access.\n");
}

async function collect(target, files) {
  const info = await stat(target);
  if (info.isFile()) {
    if (/\.(ya?ml|json|sarif)$/i.test(target)) addFile(target, files);
    return;
  }
  if (!info.isDirectory()) return;
  const entries = await readdir(target, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
    const child = path.join(target, entry.name);
    if (entry.isDirectory()) await collect(child, files);
    else if (entry.isFile() && /\.(ya?ml|json|sarif)$/i.test(entry.name)) addFile(child, files);
    if (files.length > MAX_FILES) throw new Error(`Input contains more than ${MAX_FILES} input files.`);
  }
}

const args = process.argv.slice(2);
if (args.includes("--help") || args.length === 0) {
  usage();
  process.exit(args.length === 0 ? 2 : 0);
}
const jsonOutput = args.includes("--json");
const targets = args.filter((arg) => arg !== "--json");
const files = [];
try {
  for (const value of targets) {
    const target = path.resolve(process.cwd(), value);
    await collect(target, files);
  }
  const uniqueFiles = [...new Set(files)].sort();
  if (uniqueFiles.length > MAX_FILES) throw new Error(`Input contains more than ${MAX_FILES} unique input files.`);
  if (!uniqueFiles.length) throw new Error("No .yaml, .yml, .json or .sarif input files found.");
  const reports = [];
  let totalInputBytes = 0;
  for (const file of uniqueFiles) {
    const info = await stat(file);
    totalInputBytes += info.size;
    if (totalInputBytes > MAX_TOTAL_INPUT_BYTES) {
      throw new Error(`Combined input exceeds the ${(MAX_TOTAL_INPUT_BYTES / 1_000_000).toFixed(0)} MB safety limit.`);
    }
    if (info.size > MAX_FILE_BYTES) {
      reports.push({ file: path.relative(process.cwd(), file), error: "File exceeds the 1 MB safety limit." });
      continue;
    }
    const source = await readFile(file, "utf8");
    try {
      const extension = path.extname(file).toLowerCase();
      let analysis;
      if (extension === ".sarif") {
        analysis = analysisFromSarif(JSON.parse(source));
      } else if (extension === ".json") {
        let parsed;
        try { parsed = JSON.parse(source); } catch { parsed = undefined; }
        if (parsed && typeof parsed === "object" && ("runs" in parsed || parsed.version === "2.1.0")) {
          analysis = analysisFromSarif(parsed);
        } else {
          analysis = analyzeYaml(source);
        }
      } else {
        analysis = analyzeYaml(source);
      }
      reports.push({ file: path.relative(process.cwd(), file), ...analysis });
    } catch (error) {
      reports.push({ file: path.relative(process.cwd(), file), error: error instanceof Error ? error.message : "Analysis failed." });
    }
  }
  if (jsonOutput) {
    process.stdout.write(JSON.stringify({ scanner: "Deploy Dash", version: "0.1.0", reports }, null, 2) + "\n");
  } else {
    for (const report of reports) {
      process.stdout.write(`\n${report.file}\n`);
      if (report.error) {
        process.stdout.write(`  ERROR  ${report.error}\n`);
        continue;
      }
      if (report.source === "sarif") process.stdout.write(`  Scanner: ${report.scanner_name || "External scanner"}\n`);
      process.stdout.write(`  Risk: ${report.risk_level.toUpperCase()} (${report.risk_score}/100) · ${report.summary.findings} findings\n`);
      for (const finding of report.findings) {
        const scanner = finding.scanner_name ? ` [${finding.scanner_name}]` : "";
        process.stdout.write(`  [${finding.severity.toUpperCase()}]${scanner} ${finding.rule_id} — ${finding.title}\n    ${finding.path}\n    ${finding.recommendation}\n`);
      }
    }
  }
  const hasErrors = reports.some((report) => report.error);
  const hasFindings = reports.some((report) => report.findings?.length);
  process.exitCode = hasErrors ? 2 : hasFindings ? 1 : 0;
} catch (error) {
  process.stderr.write((error instanceof Error ? error.message : "Scan failed.") + "\n");
  process.exitCode = 2;
}
