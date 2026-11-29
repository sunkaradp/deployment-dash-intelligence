# Deployment Dash — Platform Architecture

**Status:** Target architecture; staged implementation only  
**Current architecture:** Static React/Vite app, shared TypeScript analyzer/CLI/Composite Action, optional private/local FastAPI analyzer  
**Last updated:** 2026-11-29

## 1. Architectural direction

Start with a modular codebase and stable domain contracts. Do not begin with many microservices. The current repository is an early-stage manifest analyzer; hosted multi-scanner operation requires new security, identity, persistence and operational controls.

The architecture evolves in two steps:

1. **Local and CI integration:** scanning runs in the user's browser, repository workflow or local CLI. Standard SARIF and compatible artifacts are ingested without a hosted control plane.
2. **Hosted workspace:** only after demand is validated, add authenticated project management, controlled ingestion endpoints, isolated workers and secure persistence.

Separate the **control plane** (projects, policies, integrations and user workflow) from the **scan execution plane** (parsers and scanner workers).

## 2. Logical modules

### User experience
- Keep the local analyzer usable without account creation.
- Add an authenticated team workspace only in the hosted stage.
- Link findings to source scanner, asset, rule and scan.
- Display partial, stale and failed ingestion clearly; a failed scanner run must never look like a clean project.

### Scanner adapters
Each adapter has a versioned contract:
- Validate input and enforce bounds before processing.
- Parse source output into typed source observations.
- Report scanner identity, version, format and adapter version.
- Declare supported fields and known limitations.
- Include sanitized, reproducible contract-test fixtures.

Start with SARIF 2.1.0. Add dedicated adapters only when scanner output cannot be represented accurately through SARIF. Candidate tools include Semgrep/CodeQL, Trivy, Gitleaks, Checkov and Kubescape. Parsing one sample is not a complete integration; use real scanner-generated fixtures and version coverage.

### Canonical finding domain
A normalized observation should contain:

| Field | Purpose |
|---|---|
| observation ID | Unique immutable source observation |
| fingerprint | Stable, privacy-safe deduplication key |
| project and asset IDs | Ownership and context |
| scan ID | Provenance and timestamp |
| source tool and version | Scanner identity |
| source rule ID | Original scanner rule |
| source severity and score | Unmodified source rating |
| normalized severity | Platform mapping, clearly identified |
| location | Repository path, line, resource or configuration path |
| evidence | Bounded, sanitized excerpt or reference |
| recommendation | Source guidance or platform next step |
| references | Validated HTTPS documentation links |
| status | Open, triaged, accepted, resolved or reopened |
| first/last seen | Lifecycle and trend data |

Do not store secret values in evidence. Build fingerprints from stable non-secret metadata, not raw source values.

The first implementation can use a small typed TypeScript domain shared by browser, CLI and action. Test Python compatibility against fixtures. Introduce generated cross-language contracts only when the API must ingest more scanner families.

### Asset inventory
The target inventory includes Git repositories, services and environments, container images by immutable digest, IaC roots and cloud resources, Kubernetes clusters/namespaces/workloads, and cloud accounts/projects/identities.

Names alone are not globally unique. Use provider identifiers and source references where available, and record source timestamps and confidence.

### Correlation and prioritization
Keep four concepts separate:
1. Source scanner severity and score.
2. Platform severity normalization.
3. Context-based prioritization.
4. Policy decision: allow, warn, block or exception.

Never overwrite one with another. Unknown exposure, reachability or criticality remains unknown. Rules and decisions must be deterministic, explainable and versioned.

Deduplication uses a stable fingerprint built from source, rule, asset and location. Correlation retains underlying observations and provenance rather than deleting duplicates.

### Policy and workflow
- Versioned policies are scoped to projects, environments or repositories.
- CI has distinct advisory and enforcement modes.
- Exceptions require owner, rationale, scope and expiry.
- Remediation is a recommendation or reviewable diff.
- Every write operation is explicitly authorized and recorded.

## 3. Target hosted deployment model

Only build this after hosted demand is justified.

### Control plane
- Web UI and authenticated API.
- Identity provider, sessions and role-based authorization.
- Project, asset, integration, policy and audit services.
- PostgreSQL for normalized metadata and lifecycle state.
- Encrypted object storage only for artifacts whose retention is explicitly configured.
- Background queue for scan orchestration and ingestion.

### Scan execution plane
- Ephemeral, isolated workers per job or trust boundary.
- No ambient cloud credentials.
- Short-lived, narrowly scoped credentials only for explicitly configured integrations.
- CPU, memory, file-count, archive expansion and wall-clock limits.
- Network egress restricted by scanner capability and allowlist.
- No privileged Kubernetes access by default.
- Destroy workspaces after completion according to the retention contract.

Workers treat repositories, archives, manifests, SARIF, scanner output and logs as untrusted input.

### Hosted data flow
1. User authorizes an integration with minimum required scopes.
2. Control plane records identity and granted permissions.
3. Event or manual request creates a bounded scan job.
4. Isolated worker fetches only selected inputs and executes approved scanners.
5. Adapters validate and normalize results.
6. Correlation stores metadata and approved evidence references.
7. User reviews findings and chooses the next action.
8. Retention expires stored artifacts; deletion is auditable.

## 4. Security boundaries

| Boundary | Risk | Required controls before hosted release |
|---|---|---|
| Browser to network | Manifest disclosure | Local-first processing, opt-in remote calls, browser network tests |
| Repository to worker | Malicious source, archive traversal, poisoned scripts | Isolation, no untrusted scripts, limits, no ambient secrets |
| Scanner output to UI | XSS and parser exhaustion | Schema validation, bounded fields, safe text rendering, HTTPS links |
| Tenant to tenant | Cross-tenant exposure | Tenant-scoped authorization and isolation tests |
| API to queue | Resource exhaustion | Authentication, quotas, idempotency, timeouts, bounded jobs |
| Integration to provider | Over-broad access and credential leak | Least privilege, secret store, short-lived credentials, revocation |
| Policy to CI | Incorrect blocking or bypass | Versioned policy, deterministic evaluation, audit and clear advisory mode |
| AI to tools/data | Prompt injection and unauthorized mutation | Treat findings as untrusted, tool allowlists, read-only default, human approval |

## 5. API direction

The existing FastAPI endpoint is optional, unauthenticated and local/private. It must not be exposed publicly.

A future hosted API may introduce versioned resources for projects, scans, findings, policies and integrations. These are design examples, not existing endpoints. Authentication, tenant authorization, input contracts, idempotency, quotas and audit semantics must be defined first.

## 6. Integration strategy

| Integration | First implementation | Permission posture |
|---|---|---|
| GitHub Actions | Composite action and SARIF artifacts | Customer-controlled workflow |
| GitHub App | Read repositories and checks as needed | Least privilege; explicit consent |
| Semgrep / CodeQL | SARIF ingestion | Consume reports; no remote source fetch by default |
| Trivy | SARIF or validated JSON for image/filesystem/IaC | Customer-controlled CI first |
| Gitleaks | SARIF/report ingestion with redaction | Never persist secret material |
| Checkov | SARIF or validated JSON for IaC | Customer-controlled CI first |
| Kubescape | Existing manifest workflow and SARIF import | Manifest-only unless separately authorized |
| Falco / Tetragon | Future event ingestion | No privileged agent initially |

## 7. Operations before hosted production

- Document SLOs and measure on real workloads.
- Define backup, restore, disaster recovery and incident response.
- Provide structured logs and metrics without source contents or secrets.
- Use dependency pinning, vulnerability scanning and artifact provenance.
- Exercise migration, rollback and compatibility procedures.
- Test tenant isolation and authorization.
- Define retention, export and deletion.
- Show scan failures and data freshness to customers.
- Assign operational and security ownership.

## 8. Current state versus target state

### Existing in repository
- Browser-local Kubernetes YAML/JSON analysis.
- Deterministic TypeScript rules engine.
- Private/local FastAPI analyzer.
- Node CLI and composite GitHub Action.
- SARIF import and structural hardening.
- Kubescape manifest workflow.
- CI, tests, browser E2E, CodeQL and secret-scanning workflows.
- Security model, limitations and release checklist.

### Not implemented
- General scanner catalogue and versioned adapters.
- Durable project/asset inventory.
- Hosted authentication, tenant isolation and persistence.
- Scan queue and isolated hosted workers.
- Finding lifecycle, assignment and exceptions.
- Native SAST, SCA, secrets, image and Terraform integrations.
- Cloud posture and runtime ingestion.
- AI remediation workflow.

## 9. Architecture decision records

Create focused decision records as implementation begins:
- Canonical finding and observation schema.
- Scanner adapter and SARIF compatibility strategy.
- Local-first versus hosted execution boundaries.
- Project, asset and tenant identity model.
- Finding fingerprint and cross-scanner correlation.
- Policy evaluation and exception lifecycle.
- Artifact retention, redaction and deletion.
- GitHub App scopes and webhook trust model.

Each decision record documents context, decision, alternatives, security implications and migration impact.
