import test from "node:test";
import assert from "node:assert/strict";
import { analysisFromSarif } from "../.cli-build/sarif.js";
const sarif = (results = [], rules = []) => ({ version: "2.1.0", runs: [{ tool: { driver: { name: "Test scanner", rules } }, results }] });
test("SARIF resolves rule metadata by ID and preserves severity", () => { const r=analysisFromSarif(sarif([{ruleId:"RISK",message:{text:"Unsafe setting"},level:"error"}],[{id:"RISK",shortDescription:{text:"Risky configuration"},helpUri:"https://example.com/control"}])); assert.equal(r.findings[0].title,"Risky configuration"); assert.equal(r.findings[0].severity,"high"); assert.equal(r.findings[0].help_uri,"https://example.com/control"); });
test("SARIF ignores out-of-range indexes and unsafe help URI schemes", () => { const r=analysisFromSarif(sarif([{ruleIndex:999,message:{text:"Finding"},locations:[{physicalLocation:{artifactLocation:{uri:"app.yaml"}}}]}],[{id:"OTHER",helpUri:"javascript:alert(1)"}])); assert.equal(r.findings[0].rule_id,"EXTERNAL_SCANNER_FINDING"); assert.equal(r.findings[0].help_uri,undefined); });
test("SARIF rejects malformed field types and oversized results", () => { assert.throws(()=>analysisFromSarif(sarif([{ruleId:42}])),/rule ID must be a string/); assert.throws(()=>analysisFromSarif(sarif(Array.from({length:5001},()=>({})))),/5,000-result/); });
test("SARIF resolves large rule catalogs", () => { const rules=Array.from({length:5000},(_,i)=>({id:"RULE_"+i,shortDescription:{text:"Rule "+i}})); const results=Array.from({length:500},(_,i)=>({ruleId:"RULE_"+(4999-i),message:{text:"Finding "+i}})); const r=analysisFromSarif(sarif(results,rules)); assert.equal(r.findings.length,500); assert.equal(r.findings[0].title,"Rule 4999"); });

test("SARIF rejects a missing or unsupported version and malformed run entries", () => {
  assert.throws(() => analysisFromSarif({ runs: [] }), /version 2\.1\.0/);
  assert.throws(() => analysisFromSarif({ version: "1.0.0", runs: [{ results: [] }] }), /version 2\.1\.0/);
  assert.throws(() => analysisFromSarif({ version: "2.1.0", runs: [null] }), /run 1 must be an object/);
});
test("SARIF rejects malformed driver, rule and result collection shapes", () => {
  assert.throws(() => analysisFromSarif({ version: "2.1.0", runs: [{ results: [] }] }), /tool must be an object/);
  assert.throws(() => analysisFromSarif({ version: "2.1.0", runs: [{ tool: { driver: [] }, results: [] }] }), /driver must be an object/);
  assert.throws(() => analysisFromSarif({ version: "2.1.0", runs: [{ tool: { driver: { rules: {} } }, results: [] }] }), /rules must be an array/);
  assert.throws(() => analysisFromSarif({ version: "2.1.0", runs: [{ tool: { driver: {} }, results: [null] }] }), /result 1 must be an object/);
});
test("SARIF bounds resource metadata and affected-resource text", () => {
  const tooLong = "x".repeat(4097);
  assert.throws(() => analysisFromSarif(sarif([{ ruleId: "R", properties: { resourceName: tooLong } }])), /resource name exceeds/);
  assert.throws(() => analysisFromSarif(sarif([{ ruleId: "R", properties: { affectedResources: tooLong } }])), /affected resources exceeds/);
});

test("SARIF import remains scanner-neutral when a result omits its rule ID", () => {
  const r = analysisFromSarif(sarif([{ message: { text: "Dependency risk" } }]));
  assert.equal(r.scanner_name, "Test scanner");
  assert.equal(r.findings[0].rule_id, "EXTERNAL_SCANNER_FINDING");
  assert.match(r.findings[0].recommendation, /source scanner rule/);
  assert.doesNotMatch(r.findings[0].recommendation, /Kubescape/);
});


test("mixed-scanner SARIF retains per-finding provenance and does not collapse identical results", () => { const result = analysisFromSarif({ version: "2.1.0", runs: [ { tool: { driver: { name: "Semgrep", semanticVersion: "1.125.0", rules: [{ id: "SHARED_RULE", shortDescription: { text: "Shared risk" } }] } }, results: [{ ruleId: "SHARED_RULE", message: { text: "Same issue" }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/app.ts" }, region: { startLine: 12 } } }] }] }, { tool: { driver: { name: "Trivy", version: "0.60.0", rules: [{ id: "SHARED_RULE", shortDescription: { text: "Shared risk" } }] } }, results: [{ ruleId: "SHARED_RULE", message: { text: "Same issue" }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/app.ts" }, region: { startLine: 12 } } }] }] } ] }); assert.equal(result.scanner_name, "Multiple scanners"); assert.equal(result.findings.length, 2); assert.deepEqual(result.findings.map((finding) => finding.scanner_name), ["Semgrep", "Trivy"]); assert.deepEqual(result.findings.map((finding) => finding.scanner_version), ["1.125.0", "0.60.0"]); });


test("SARIF preserves native severity, level and security score beside mapped severity", () => { const r = analysisFromSarif(sarif([{ ruleId: "SOURCE", level: "error", properties: { severity: "critical", "security-severity": "9.8" } }], [{ id: "SOURCE" }])); const finding = r.findings[0]; assert.equal(finding.severity, "critical"); assert.equal(finding.source_severity, "critical"); assert.equal(finding.source_level, "error"); assert.equal(finding.source_security_score, 9.8); });
