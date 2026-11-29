import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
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


test("CLI enforces the file-count limit for individually supplied paths", () => {
  const directory = mkdtempSync(path.join(tmpdir(), "deploydash-count-limit-"));
  try {
    const files = Array.from({ length: 201 }, (_, index) => {
      const file = path.join(directory, "manifest-" + index + ".yaml");
      writeFileSync(file, "");
      return file;
    });
    const run = spawnSync(process.execPath, [cliPath, ...files, "--json"], { encoding: "utf8" });
    assert.equal(run.status, 2);
    assert.match(run.stderr, /more than 200 input files/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("CLI enforces a combined byte limit across many individually valid-sized inputs", () => {
  const directory = mkdtempSync(path.join(tmpdir(), "deploydash-total-size-"));
  try {
    const files = Array.from({ length: 21 }, (_, index) => {
      const file = path.join(directory, "report-" + index + ".sarif");
      writeFileSync(file, "");
      truncateSync(file, 1_000_000);
      return file;
    });
    const run = spawnSync(process.execPath, [cliPath, ...files, "--json"], { encoding: "utf8" });
    assert.equal(run.status, 2);
    assert.match(run.stderr, /Combined input exceeds the 20 MB safety limit/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
