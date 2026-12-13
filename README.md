# Deployment Dash Intelligence

[![CI](https://github.com/sunkaradp/deployment-dash-intelligence/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sunkaradp/deployment-dash-intelligence/actions/workflows/ci.yml)

Checks Kubernetes YAML and JSON manifests for risky settings before they reach a cluster.

**[Live demo](https://sunkaradp.github.io/deployment-dash-intelligence/)**

kubectl will apply `privileged: true`, `hostNetwork: true` and `image: nginx:latest` without
complaint. This tool flags that kind of thing in the browser, on the command line or in a
GitHub Actions job. It never connects to a cluster or changes files.

## Checks

- replicas, CPU and memory requests, memory limits
- image set and pinned (no `:latest`)
- readiness and liveness probes
- privileged mode, privilege escalation, root user, UID 0
- read-only root filesystem, Linux capabilities, seccomp
- host namespaces, host network, host ports, hostPath volumes
- service account token automounting

Each finding has a severity, the path to the field and a suggested fix. The 0 to 100 risk score
is a sum of fixed rule weights, not a prediction. Checks are deterministic; no LLM is involved.

It also imports SARIF 2.1.0 reports, so Kubescape or Checkov results show up next to its own findings.

## CLI

~~~bash
cd frontend
npm ci
npm run deploydash -- ../path/to/manifests          # table output
npm run deploydash -- ../path/to/manifests --json   # machine-readable
~~~

Exit codes: `0` no findings, `1` findings, `2` input error.

## GitHub Action

~~~yaml
- uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
- uses: sunkaradp/deployment-dash-intelligence/.github/actions/deploydash@48933bca7a6bdf6a87be49f36a1c61a50e543294
  with:
    path: ./k8s
    fail-on-findings: "true"
~~~

Findings go to the job summary. Pin the action to a commit SHA.

## How it is built

| Part | Stack |
| --- | --- |
| Rules engine | TypeScript, js-yaml (shared by browser, CLI and Action) |
| Frontend | React, Vite, hosted on GitHub Pages |
| Optional API | Python, FastAPI (local only, no auth) |
| Tests | Node test runner, pytest, Playwright, Ruff |

The repo's own CI also runs Kubescape on pull requests and uploads SARIF to code scanning.

## Run the frontend locally

~~~bash
cd frontend
npm ci
npm run dev
~~~

## Limits

It only sees the manifests you give it: not cluster defaults, admission policies, image contents
or runtime state. A finding means "look at this", not "this is exploitable". Don't paste secrets
or customer manifests into the public demo. More in [LIMITATIONS.md](docs/LIMITATIONS.md) and
[THREAT_MODEL.md](THREAT_MODEL.md).

Apache 2.0 · Durga Prasad Sunkara
