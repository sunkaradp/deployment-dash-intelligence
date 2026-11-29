# Delivery Roadmap

**Status:** Proposed sequence; dates intentionally not promised  
**Last updated:** 2026-11-29

This roadmap distinguishes the repository foundation from target capabilities. A phase is complete only after its acceptance criteria are implemented and verified on the exact candidate.

## Current baseline

The repository provides a read-only Kubernetes manifest analyzer, local browser workflow, Node CLI, composite GitHub Action, optional private/local FastAPI analyzer, SARIF ingestion and GitHub Actions security/testing workflows.

It is not yet a hosted multi-scanner DevSecOps platform. No customer demand, production use, commercial readiness or compliance certification is assumed.

## Track A — Trustworthy core

| Work item | Acceptance evidence | Status |
|---|---|---|
| Kubernetes deterministic rules | Rule catalogue, edge-case fixtures and backend/frontend parity | Existing foundation; continue coverage |
| CLI and GitHub Action | Smoke tests, exit-code tests and sanitized job summary | In progress |
| SARIF 2.1.0 import | Structural validation, bounded metadata and scanner-neutral fallback | In progress |
| Browser privacy | Synthetic canary absent from observed request URLs and bodies | Automated E2E added; manual deployed-site review remains |
| API safety | Authentication, authorization, rate limit and abuse controls | Not done; keep private/local |
| Release readiness | Clean dependency installs, license inventory, history and ownership review, independent security review | Not ready |

## Track B — Multi-scanner ingestion

1. Stabilize the canonical finding/observation schema.
2. Add adapter contracts and sanitized fixtures.
3. Add real SARIF fixtures from CodeQL and Semgrep.
4. Add Trivy for image and filesystem findings.
5. Add Gitleaks with secret-value redaction.
6. Add Checkov for Terraform/IaC findings.
7. Add cross-scanner deduplication and source provenance display.

**Exit gate:** Actual scanner-generated fixtures are ingested with source identity, rule IDs, severity, location and links preserved; malformed reports are safely rejected.

## Track C — Developer workflows

1. Improve GitHub Action outputs and policy inputs.
2. Add repository-level configuration and policy-as-code.
3. Add pull-request check summaries.
4. Add project ownership and finding triage.
5. Add opt-in reviewed remediation suggestions.

**Exit gate:** Advisory and enforcement semantics are tested separately. No write permissions are added without a feature-specific review.

## Track D — Hosted team workspace

1. Conduct design-partner interviews and pilot discovery.
2. Validate whether users require SaaS, self-hosted or customer-controlled execution.
3. Design authentication, authorization and tenant isolation.
4. Add project and asset inventory.
5. Add scan orchestration and isolated workers.
6. Add persistence, retention, deletion and audit logs.
7. Add team roles, assignment and reporting.

**Exit gate:** Threat model, privacy review, recovery plan, tenant-isolation tests and independent security review pass.

## Track E — Cloud and runtime context

1. Read-only cloud inventory and IAM findings.
2. Kubernetes cluster posture and configuration context.
3. Runtime finding ingestion from existing agents/tools.
4. Asset criticality, exposure and freshness signals.
5. Cross-domain correlation and prioritization.

**Exit gate:** Every connector has narrow scopes, explicit data flows, revocation and tests. Runtime detections retain source provenance.

## Track F — Governed AI assistance

1. Explain a finding using its source rule and evidence.
2. Summarize related findings within a project.
3. Propose a patch as a reviewable diff.
4. Generate a pull request only with explicit authorization.
5. Evaluate prompt injection, unsafe suggestions and data leakage.

**Exit gate:** Human review is mandatory. AI cannot silently modify risk scores, policies or production resources.

## Business validation gates

Before spending heavily on hosted infrastructure or billing:
- Conduct at least 10 discovery interviews.
- Run at least 3 design-partner pilots with authorized or synthetic inputs.
- Identify the painful workflow and incumbent tools to connect.
- Measure usefulness and duplicate-finding reduction.
- Validate deployment model and willingness to pay.
- Narrow the initial paying-user segment.

## Release naming

- **Developer preview:** useful local/CI capability with documented limitations.
- **Public pilot:** workflows tested by external users, still explicit about gaps.
- **Production release:** security, privacy, operations and support gates complete.
- **Commercial release:** demand and sustainable support model validated.

A phase is not complete because its heading or UI exists. Only implemented code, passing tests and evidence satisfy its exit gate.
