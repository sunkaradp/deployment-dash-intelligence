import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const cliPath = fileURLToPath(new URL("../bin/deploydash.mjs", import.meta.url));

test("CLI imports SARIF 2.1.0 reports and preserves scanner attribution", () => {
  const directory = mkdtempSync(path.join(tmpdir(), "deploydash-cli-"));
  try {
    const report = {
      version: "2.1.0",
      runs: [{
        tool: { driver: { name: "CodeQL", semanticVersion: "2.20.0", rules: [{ id: "JS_TEST", shortDescription: { text: "Test finding" } }] } },
        results: [{ ruleId: "JS_TEST", message: { text: "Synthetic security finding" }, level: "error", locations: [{ physicalLocation: { artifactLocation: { uri: "src/app.js" }, region: { startLine: 11 } } }] }]
      }]
    };
    const file = path.join(directory, "codeql.sarif");
    writeFileSync(file, JSON.stringify(report));
    const run = spawnSync(process.execPath, [cliPath, file, "--json"], { encoding: "utf8" });

    assert.equal(run.status, 1, run.stderr);
    const output = JSON.parse(run.stdout);
    assert.equal(output.reports.length, 1);
    assert.equal(output.reports[0].source, "sarif");
    assert.equal(output.reports[0].scanner_name, "CodeQL");
    assert.equal(output.reports[0].findings[0].scanner_name, "CodeQL");
    assert.equal(output.reports[0].findings[0].scanner_version, "2.20.0");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("CLI detects SARIF stored in a JSON file without confusing Kubernetes JSON", () => {
  const directory = mkdtempSync(path.join(tmpdir(), "deploydash-json-"));
  try {
    const report = { version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep" } }, results: [{ ruleId: "RULE", message: { text: "Finding" } }] }] };
    const file = path.join(directory, "scanner-output.json");
    writeFileSync(file, JSON.stringify(report));
    const run = spawnSync(process.execPath, [cliPath, file, "--json"], { encoding: "utf8" });
    assert.equal(run.status, 1, run.stderr);
    assert.equal(JSON.parse(run.stdout).reports[0].scanner_name, "Semgrep");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("CLI still analyzes Kubernetes YAML manifests", () => {
  const directory = mkdtempSync(path.join(tmpdir(), "deploydash-yaml-"));
  try {
    const file = path.join(directory, "workload.yaml");
    writeFileSync(file, [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: demo",
      "spec:",
      "  replicas: 1",
      "  selector:",
      "    matchLabels:",
      "      app: demo",
      "  template:",
      "    metadata:",
      "      labels:",
      "        app: demo",
      "    spec:",
      "      containers:",
      "        - name: app",
      "          image: nginx:latest"
    ].join("\n"));
    const run = spawnSync(process.execPath, [cliPath, file, "--json"], { encoding: "utf8" });
    assert.equal(run.status, 1, run.stderr);
    const result = JSON.parse(run.stdout).reports[0];
    assert.equal(result.source, "yaml");
    assert.ok(result.findings.length > 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
