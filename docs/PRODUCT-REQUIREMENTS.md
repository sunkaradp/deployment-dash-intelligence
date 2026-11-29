# Deployment Dash — Product Requirements

**Status:** Product direction and staged requirements  
**Maturity:** Early-stage open-source foundation; not a production DevSecOps platform  
**Last updated:** 2026-11-29

## 1. Product vision

Deployment Dash aims to become a developer-friendly DevSecOps risk platform that helps engineering teams understand and manage security and operational risk across the software delivery lifecycle.

The platform should correlate evidence from existing security tools and delivery systems, explain why findings matter in the context of a project, and help teams prioritize remediation. It should not attempt to recreate every specialist scanner.

**Product promise:** One understandable view of security and deployment risk from source code through build, infrastructure, Kubernetes and runtime signals.

The current product is a read-only Kubernetes manifest analyzer with SARIF import, a CLI, a composite GitHub Action, and an optional private/local FastAPI analyzer. All other modules in this document are planned.

## 2. Initial users and buyer hypothesis

Primary users are DevOps, Platform and SRE engineers; developers who own services and Kubernetes workloads; small engineering teams without a dedicated security function; and independent consultants reviewing client delivery configurations.

The initial buyer hypothesis is a small or mid-sized engineering organization that needs to connect existing scanners, reduce duplicate findings and make remediation ownership clear without adopting a large enterprise security program.

This is a hypothesis to validate through interviews and pilots, not evidence of market demand or willingness to pay.

## 3. Product principles

1. **Integrate before reinventing.** Use specialist scanners for detection; build value in orchestration, normalization, correlation and workflow.
2. **Explain every finding.** Show source, rule, asset, location, evidence, severity, limitations and next step.
3. **Preserve source truth.** Keep native scanner severity and score; identify platform ranking separately.
4. **Human control.** Initial integrations are read-only. Proposed fixes require explicit review and approval.
5. **Least privilege.** Each integration requests only permissions needed for its declared capability.
6. **Data minimization.** Do not persist source code, manifests, secrets or scan artifacts by default. Define retention before hosted storage.
7. **Honest assurance.** A configuration finding is not proof of exploitability. Control mappings are evidence aids, not certification.
8. **Ship in validated slices.** Planned modules must not be presented as working features.

## 4. Capability map

| Domain | Intended capability | First delivery approach | Status |
|---|---|---|---|
| Kubernetes configuration | Manifest analysis, workload hardening and explainable findings | Native deterministic rules | Existing foundation |
| Scanner ingestion | Import findings from external tools | SARIF 2.1.0 first; adapters for other formats | Partial / expanding |
| Application security | Source-code static-analysis findings | Integrate Semgrep and CodeQL reports | Planned |
| Dependency security | Vulnerable packages and dependency inventory | Integrate Trivy or OSV-compatible output | Planned |
| Secrets security | Leaked credential detection | Integrate Gitleaks; never store secret values | Planned |
| Container security | Image vulnerabilities and SBOM evidence | Integrate Trivy or equivalent; preserve image digest | Planned |
| Infrastructure as code | Terraform and cloud configuration findings | Integrate Checkov or Trivy | Planned |
| CI/CD security | Workflow permissions, action pinning and pipeline risk | Extend GitHub Actions checks | Partial / planned |
| Cloud posture | Cloud configuration and IAM findings | Read-only provider integrations | Planned |
| Runtime signals | Threat detections and workload drift | Ingest Falco/Tetragon or provider events | Planned |
| Policy and governance | Policies, exceptions, evidence and audit history | Versioned policy model | Planned |
| Team workflow | Projects, ownership, triage, tickets and reporting | GitHub first; other systems later | Planned |
| AI assistance | Explain findings and propose remediation | Human-approved suggestions | Future |

## 5. Functional requirements

### FR-01 — Project and asset model
A project groups repositories, applications, environments, cloud accounts, container images, clusters and workloads. Each asset has a stable identity and an explicit source of truth.

**Acceptance:** A scan cannot silently attach to a different project or asset because two resources share a display name.

### FR-02 — Scanner ingestion
Ingest standard SARIF 2.1.0 and later provide validated adapters for formats that cannot be represented accurately in SARIF.

**Acceptance:** Unsupported or malformed input is rejected clearly. Scanner identity, native severity, rule ID and artifact location are preserved where supplied.

### FR-03 — Canonical finding record
Each finding observation includes a stable identifier and fingerprint; project, asset and scan references; scanner name, version, format and source rule; native severity and score; separately normalized severity; bounded evidence and location; recommendation and validated documentation links; first/last seen timestamps; and lifecycle state.

**Acceptance:** Normalization never silently replaces the source scanner rating.

### FR-04 — Deduplication and correlation
Group repeated observations without merging distinct assets, rules or locations. Cross-scanner correlation retains links to every source observation.

**Acceptance:** Repeated observations can be recognized across scans while preserving source evidence and provenance.

### FR-05 — Risk prioritization
Prioritization may consider source severity, asset criticality, exposure, exploitability evidence, reachability and age only when available and trustworthy.

**Acceptance:** Missing context is displayed as unknown, not guessed. Native severity remains visible and priority changes are explained.

### FR-06 — CI/CD feedback
Report findings in build-friendly form, support configurable policy thresholds and stable exit codes.

**Acceptance:** Advisory mode does not fail a build. Enforcement mode fails only for explicitly configured policy violations. No deployment or remediation is performed.

### FR-07 — Remediation workflow
Users can assign owners, record dates, triage findings and attach reviewed remediation references. Future pull-request suggestions are opt-in.

**Acceptance:** State changes are attributable and auditable. No generated patch is automatically applied.

### FR-08 — Reporting and evidence
Provide project summaries, scan history, trends and exportable evidence while distinguishing detected findings from control mappings.

**Acceptance:** Reports identify scan timestamp, scanner sources, scope, limitations and missing integrations.

### FR-09 — Policy and exceptions
Policies are versioned and scoped. Exceptions require a reason, owner, scope and expiry.

**Acceptance:** Expired exceptions stop suppressing findings. Policy and exception changes are audited.

### FR-10 — Integration lifecycle
Show connection status, granted permissions, last successful run, data freshness and revocation state.

**Acceptance:** Disconnecting an integration stops future ingestion. Deletion and retention behavior are documented.

## 6. Non-functional requirements

### Security
- Least-privilege service identities and explicit permission scopes.
- Tenant isolation before multi-tenant hosting.
- Encrypted transport and managed secret storage for hosted services.
- Authentication, authorization and auditable administrative actions.
- Isolated, ephemeral scan workers for untrusted repositories and artifacts.
- Limits for file size, archive expansion, parser depth, result count, CPU, memory and execution time.
- No shell execution of untrusted manifest fields or scanner output.
- Safe output encoding; imported findings are never raw HTML.
- No public exposure of the existing unauthenticated FastAPI endpoint.

### Privacy and data lifecycle
- Local-first analysis remains available.
- Hosted scanning is opt-in with explicit data-flow disclosure.
- Default retention is minimized; per-data-type retention and deletion are defined before persistence ships.
- Secret detection stores location and rule metadata, not secret values.
- Logs exclude source contents, credentials and sensitive artifacts by default.

### Reliability and performance
- Scanner adapters have contract tests and versioned fixtures.
- Ingestion is idempotent and handles duplicate events.
- Failed scans are distinguishable from clean scans.
- Partial, stale and missing data is visible.
- Database migrations, backup and recovery are documented before hosted release.
- Performance claims are published only after representative benchmarks.

### Accessibility
Core workflows are keyboard-accessible, usable on laptop and desktop screens, and understandable without specialist security vocabulary.

## 7. User workflow

1. Create or select a project.
2. Connect a repository or import a local scan artifact.
3. Choose supported scanners and scan scope.
4. Review scan completion, errors and data freshness.
5. Open prioritized findings with source evidence and context.
6. Assign, triage, suppress with an expiring exception, or propose a reviewed fix.
7. Review trends, policy results and evidence exports.

The current local Kubernetes analyzer must remain usable without account creation or a cloud connection.

## 8. Delivery stages and gates

### Stage 0 — Trustworthy current foundation
Kubernetes analyzer, local browser workflow, CLI, GitHub Action, SARIF import, privacy tests and security documentation.

**Gate:** Tests pass on the exact candidate; supported-input and privacy claims match verified behavior.

### Stage 1 — Multi-scanner ingestion
Stabilize canonical finding schema; ingest real reports from at least one SAST, dependency, container and IaC scanner; preserve metadata; add contract and deduplication tests.

**Gate:** Real scanner-generated fixtures are ingested with source identity, rule IDs, severity, location and links preserved.

### Stage 2 — Developer workflow
GitHub integration, pull-request checks, project ownership, finding triage and opt-in policy gates.

**Gate:** Advisory and enforcement behavior are tested separately; permissions are reviewed.

### Stage 3 — Hosted team workspace
Authentication, tenant isolation, project inventory, isolated workers, persistence, retention, deletion, team roles and audit logs.

**Gate:** Threat model, privacy review, recovery plan, isolation tests and independent security testing pass.

### Stage 4 — Cloud and runtime context
Read-only cloud connectors, Kubernetes cluster context, runtime signal ingestion, asset criticality and cross-domain correlation.

**Gate:** Narrow scopes, credential revocation, source freshness and tenant boundaries are tested.

### Stage 5 — Governed assistance
Explain findings using source rule context; summarize related issues; propose patches as reviewable diffs or pull requests.

**Gate:** Human approval is mandatory. AI is not the source of truth for severity, policy or production changes.

## 9. Explicit initial non-goals

- Reimplement every specialist scanner.
- Privileged cluster agents or automatic runtime response.
- Automatic patching, deployment, rollback or remediation.
- Compliance certification or legal attestation.
- Multi-tenant SaaS before identity, isolation, retention and operations are ready.
- AI-generated severity decisions without deterministic evidence.

## 10. Business validation

Before investing heavily in hosting or billing:
- Conduct at least 10 interviews with target users.
- Run at least 3 design-partner pilots using synthetic or explicitly authorized data.
- Observe current scanner triage and identify the painful workflow.
- Measure usefulness, duplicate reduction and triage outcomes; publish no improvement claim until measured.
- Validate buyer, deployment model, willingness to pay and required integrations.

No revenue, customer, savings, market-share or valuation claim is justified until validated.

## 11. Definition of done

A capability is complete only when its code, tests, security boundary, documentation, failure behavior, data handling and operational ownership have been reviewed. A roadmap entry, mock screen or passing build alone is not evidence of a production capability.
