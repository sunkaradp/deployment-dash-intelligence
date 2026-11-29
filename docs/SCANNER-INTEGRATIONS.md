# External Scanner Integration Guide

**Status:** Integration recipes for the existing SARIF ingestion path  
**Current capability:** Consume pre-generated SARIF 2.1.0 reports in the browser, CLI and composite GitHub Action  
**Not included:** Scanner installation, scanner execution orchestration, hosted ingestion, or a unified blocking policy engine

Deployment Dash does not run Trivy, Checkov, Gitleaks or CodeQL itself. Run each scanner in your own CI environment, write SARIF 2.1.0 reports to a directory, then pass that directory to the Deploy Dash composite action.

## 1. End-to-end flow

~~~text
Repository / IaC / image inputs
        |
        +--> Trivy ----------- reports/sarif/trivy-*.sarif
        +--> Checkov --------- reports/sarif/checkov.sarif
        +--> Gitleaks ------- reports/sarif/gitleaks.sarif
        +--> CodeQL --------- reports/sarif/codeql.sarif
                                      |
                                      v
                         Deploy Dash composite action
                                      |
                                      v
                   Normalized, source-attributed summary
~~~

The action reads reports that already exist in the workspace. Its summary keeps the scanner name with each imported finding. Scanner execution and permissions remain under your workflow's control.

## 2. Scanner command examples

Pin scanner versions in your own CI environment. The commands below show the report-generation pattern; adapt targets, language databases, build steps and credentials to your repository.

### Trivy — filesystem and container image

~~~bash
mkdir -p reports/sarif

# Filesystem: dependencies, secrets, misconfiguration and licenses
trivy fs --exit-code 0 --format sarif \
  --output reports/sarif/trivy-filesystem.sarif .

# Container image: replace with the immutable image digest built by your pipeline
trivy image --exit-code 0 --format sarif \
  --output reports/sarif/trivy-image.sarif "$IMAGE_REF"
~~~

Trivy documents SARIF 2.1.0 output and lists vulnerability, misconfiguration, secret and license scanner support in its [reporting guide](https://trivy.dev/docs/latest/guide/configuration/reporting/).

### Checkov — Infrastructure as Code

~~~bash
mkdir -p reports/sarif
checkov -d infra -o cli -o sarif \\
  --output-file-path console,reports/sarif/checkov.sarif
~~~

Checkov's CLI supports SARIF as an output format and --output-file-path; its [SARIF documentation](https://www.checkov.io/8.Outputs/SARIF.html) shows scanner identity, rule identifiers, severity and source locations. See also the [CLI reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html).

### Gitleaks — secret detection

~~~bash
mkdir -p reports/sarif
gitleaks git . --exit-code 0 --redact \
  --report-format sarif \
  --report-path reports/sarif/gitleaks.sarif
~~~

Gitleaks documents SARIF among its report formats and provides report path and redaction options in its [README](https://github.com/gitleaks/gitleaks#reporting).

**Sensitive-data warning:** Secret-scanner reports can contain sensitive evidence. Review the generated report before uploading or retaining it, keep CI artifacts private, and apply your organization's retention policy. Do not publish raw secret findings or upload them to the public demo.

### CodeQL CLI — source-code analysis

CodeQL requires a database created for the target language and build context before analysis. After your normal database creation step, generate SARIF 2.1.0:

~~~bash
mkdir -p reports/sarif
codeql database analyze codeql-database \
  --format=sarifv2.1.0 \
  --output=reports/sarif/codeql.sarif
~~~

Use the query suite or pack appropriate to your language and repository. GitHub documents the [database analyze command](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-analyze), the required database/query inputs and the stable sarifv2.1.0 format.

## 3. Feed the report directory to Deploy Dash

Once the scanner steps have finished:

~~~yaml
- name: Review scanner reports with Deploy Dash
  uses: ./.github/actions/deploydash
  with:
    path: reports/sarif
    fail-on-findings: "false"
    output: json
~~~

For a workflow outside this repository, use the repository reference for the composite action, for example:

~~~yaml
uses: sunkaradp/deployment-dash-intelligence/.github/actions/deploydash@<reviewed-commit>
~~~

Pin it to a reviewed full commit SHA rather than a floating branch or tag.

The action writes a Markdown report to GITHUB_STEP_SUMMARY. It shows the originating scanner for imported findings and labels the aggregate score as a local heuristic.

## 4. Run locally

You can use the CLI to review reports without GitHub Actions:

~~~bash
cd frontend
npm ci
npm run deploydash -- ../reports/sarif --json
~~~

The CLI limits a scan to 200 input files, 1 MB per file and 20 MB total input. The CLI returns:
- 0 when no findings were reported.
- 1 when findings were detected.
- 2 for input or analysis errors.

For a browser review, open the [public demo](https://sunkaradp.github.io/deployment-dash-intelligence/) and select multiple SARIF/JSON reports together. Use synthetic or explicitly approved, sanitized reports only; do not upload secrets or customer data to the public static demo.

## 5. Important interpretation limits

- Deployment Dash consumes the scanner's report; it does not independently reproduce the scanner's detection.
- Scanner name, version, rule identifier and native severity are preserved where the report supplies them.
- The local risk indicator is a project heuristic. It is not the original scanner's score, a vulnerability exploitability assessment, or a compliance rating.
- Different scanner rules may describe related issues. The current importer keeps source provenance; it is not yet a complete cross-scanner correlation or deduplication engine.
- A missing result does not prove that a component is secure. Scanner configuration, coverage, suppressions and report freshness remain the operator's responsibility.
- The current GitHub Action is a report summarizer. It is not yet a hosted orchestrator, policy-as-code gate across all scanners, or a remediation system.

## 6. Suggested next integration milestones

1. Add versioned real scanner fixtures generated by pinned Trivy, Checkov, Gitleaks and CodeQL versions.
2. Add adapter contract tests for rule metadata, severity, fingerprints, locations and secret redaction.
3. Validate behavior for empty reports, partial runs, parser errors and mixed SARIF runs.
4. Add optional workflow policy configuration after the source findings and policy semantics are stable.
5. Only then consider a hosted project inventory and scan-history service.
