# SecurePipe

**Automated DevSecOps and CI/CD security auditing.** SecurePipe audits a repository for vulnerable
dependencies, secrets leaked into git history, insecure Dockerfiles, risky GitHub Actions workflows
and misconfigured infrastructure-as-code, then scores the result, explains how to fix it, and can
fail your pipeline when a policy threshold is crossed.

It ships as a CLI, a REST API and a dark-themed web dashboard, and exports **JSON**, **HTML** and
**SARIF 2.1.0** reports plus a **CycloneDX 1.5 SBOM**. Everything runs locally; there are no paid
services and no required network calls.

![Overview](docs/screenshots/02-overview.png)

## Features

| Area | What it does |
| --- | --- |
| Dependency scanning | Parses `requirements*.txt`, `pyproject.toml`, `package.json`, `package-lock.json`; matches pinned versions against an OSV-style advisory database (PEP 440 and semver aware). Optional online lookup against OSV. |
| Git history secrets | Walks every commit on every ref (`git log -p --all`), flags removed-but-still-in-history secrets, says whether each is still present at `HEAD`, and never prints the secret (redacted, sha256-keyed). |
| Dockerfile audit | 15 rules: unpinned/`latest` base, root user, remote `ADD`, secrets in `ENV`/`ARG`, `curl \| sh`, `chmod 777`, TLS disabled, SSH exposed, missing `HEALTHCHECK`, apt hygiene... |
| Workflow analysis | 8 rules (plus a YAML-parse notice): unpinned actions, `pull_request_target` checking out PR code, script injection through `${{ github.event.* }}`, missing/broad `permissions`, `secrets: inherit`, `curl \| bash`, echoed secrets. |
| Infrastructure audit | Kubernetes (10 rules), docker-compose (6), Terraform (6): privileged containers, host namespaces, `hostPath`, Docker socket, open security groups, public buckets, hard-coded credentials, unencrypted storage. |
| Policies | Strict YAML: failure threshold, per-severity caps, minimum score, fail-on-regression, per-scanner toggles, rule disabling and severity overrides, path ignores, and **waivers with a mandatory reason and optional expiry**. Unknown keys are rejected. |
| Severity | Five levels. Dependency severity derives from CVSS bands; rules carry a fixed severity that policies can override (the original is retained). |
| Risk score | 0-100 (100 is best) with an A-F grade. Repeats of the same rule have diminishing weight so one noisy rule cannot zero a score by itself. |
| Remediation | Findings are grouped per rule and ranked by how many score points fixing them recovers. |
| Regression detection | Compare against a baseline report using stable fingerprints (scanner + rule + file + subject, **not** line number): new, fixed, worsened, unchanged, score delta. |
| Exports | JSON, self-contained HTML (everything escaped, no scripts, no external resources), SARIF 2.1.0 (`partialFingerprints`, `security-severity`, waived findings as suppressions), CycloneDX 1.5 SBOM with purls. |
| CI/CD | Exit codes for gates, a composite GitHub Action, SARIF upload to code scanning, baseline-based regression gating. |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

securepipe scan .                          # human summary, exit 1 if the gate fails
securepipe scan . --format sarif -o securepipe.sarif
securepipe serve                           # dashboard + API on http://127.0.0.1:8000
```

### CLI

```
securepipe scan PATH [--policy FILE] [--format text|json|html|sarif] [--output FILE]
                     [--sbom-out FILE] [--fail-on SEVERITY] [--min-score N]
                     [--baseline REPORT.json] [--fail-on-regression]
                     [--no-history] [--osv-online]
securepipe sbom PATH [--output FILE]
securepipe policy init            # print the default policy
securepipe policy validate FILE
securepipe history [--db URL]
securepipe serve [--host 127.0.0.1] [--port 8000]
```

Exit codes: `0` gate passed, `1` gate failed, `2` usage or runtime error.

### Regression workflow

```bash
securepipe scan . --format json -o baseline.json          # on main
securepipe scan . --baseline baseline.json --fail-on-regression   # on a PR
```

## Policy

```yaml
version: 1
fail_on: high               # critical | high | medium | low | info
max_findings: {medium: 5}   # per-severity caps (optional)
min_score: 70               # fail when the score is below this
fail_on_regression: true    # fail on new or worsened findings vs --baseline
scanners: {infrastructure: false}
rules:
  disable: ["SP-DF-009", "SP-K8S-*"]
  severity_overrides: {SP-GHA-001: low}
ignore_paths: ["vendor/**"]
allowlist:                  # waivers: visible in reports, excluded from score and gate
  - rule: "SP-DEMO-*"
    path: "legacy/**"
    reason: "upgrade scheduled for Q1"   # required
    expires: 2027-03-31                  # optional; expired waivers are ignored and reported
dependencies:
  ignore_vulns: []
  include_dev: true
  osv_online: false
  advisory_files: []        # extra OSV-style JSON files
secrets:
  history: true
  max_commits: 5000
  entropy_threshold: 4.2
  scan_working_tree: true
```

A line can also be excluded from secret scanning with an inline `securepipe:ignore` marker. Use
waivers when you need a recorded reason.

## REST API

`securepipe serve` exposes OpenAPI docs at `/api/docs`. Set `SECUREPIPE_API_KEY` to require an
`X-API-Key` header on everything except `/api/health`.

| Method and path | Purpose |
| --- | --- |
| `POST /api/scans` | Multipart upload of a `.zip` (`file`, optional `policy`, `baseline_id`). |
| `POST /api/scans/path` | Scan a server-side directory. **Disabled** unless `SECUREPIPE_ALLOWED_ROOTS` is set; paths are resolved and must stay inside an allowed root. |
| `GET /api/scans`, `GET/DELETE /api/scans/{id}` | History, detail, delete. History keeps the newest `SECUREPIPE_MAX_SCANS`. |
| `GET /api/scans/{id}/report.{json,html,sarif}` | Report exports. |
| `GET /api/scans/{id}/sbom` | CycloneDX SBOM. |
| `GET /api/compare?base=&head=` | New / fixed / worsened findings between two scans. |
| `GET /api/policy/default`, `POST /api/policy/validate` | Policy helpers. |
| `GET /api/health` | Liveness. |

Uploads are extracted into a throw-away directory with zip-slip, symlink, encrypted-entry,
file-count, size and compression-ratio protections, and removed afterwards.

## Dashboard

| | |
| --- | --- |
| ![Findings](docs/screenshots/03-findings.png) | ![Compare](docs/screenshots/05-compare.png) |
| ![History](docs/screenshots/07-history.png) | ![Policy](docs/screenshots/06-policy.png) |

The UI is vanilla ES modules with no build step. DOM is created through a small `h()` helper (no
HTML strings, no inline styles), so content from a scanned repository can only ever be rendered as
text under a strict CSP (`script-src 'self'; style-src 'self'`). Other screenshots:
[new scan](docs/screenshots/01-new-scan.png), [SBOM](docs/screenshots/04-sbom.png). Regenerate
them with `python scripts/capture_screenshots.py`.

## CI/CD integration

Composite action (see [action.yml](action.yml)):

```yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 0}          # full history for the secret scanner
- uses: ./                        # or owner/securepipe@<sha> once published
  with:
    fail-on: high
    policy: securepipe.policy.yml
    baseline: baseline.json       # optional: enables regression gating
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: {sarif_file: securepipe.sarif}
```

This repository's own pipeline ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the
tests on Python 3.11 and 3.12, bandit, pip-audit and a **self-audit** with
[securepipe.policy.yml](securepipe.policy.yml), and builds the Docker image.

## Architecture

```mermaid
flowchart LR
    CLI[CLI] --> E[engine.run_audit]
    API[FastAPI REST API] --> S[service] --> E
    UI[Dashboard] --> API
    S --> A[archive: safe zip extraction]
    S --> DB[(SQLite / SQLAlchemy)]
    E --> D[dependencies] & SE[secrets: tree + git history] & DF[dockerfile] & GH[workflows] & IN[infrastructure]
    D --- ADV[(advisories.json / OSV)]
    E --> P[policy: waivers, overrides, gate]
    E --> SC[scoring + recommendations]
    E --> RG[regression vs baseline]
    E --> R[reports: JSON, HTML, SARIF] & SB[sbom: CycloneDX]
```

```
securepipe/
  models.py      Severity, Finding (stable fingerprints), Report
  policy.py      strict YAML policy, waivers, gate evaluation
  engine.py      orchestration; a crashing scanner is isolated and reported
  scanners/      dependencies, manifests, secrets, dockerfile, workflows, infrastructure
  scoring.py  regression.py  sbom.py  reports.py
  archive.py     hardened zip extraction
  db.py service.py api.py cli.py config.py
  static/        dashboard (HTML, CSS, ES module)    data/advisories.json
```

## Testing

* **165 tests**, all passing on Python 3.12.10 / Windows 11 (152 unit, integration and performance
  tests; 13 headless-Chromium end-to-end tests, run three times in a row to check for flakiness).
* Unit tests per scanner, the policy engine, scoring, regression, SBOM and exporters; integration
  tests over the API and CLI; **throw-away git repositories** for history scanning (fake secrets
  only); malformed-input, zip-slip, zip-bomb and hostile-HTML cases; a browser test that proves
  the CSP blocks injected inline scripts.
* Performance (`python scripts/load_test.py`, 2,000-commit history): about 0.8 s (roughly 2,500
  commits/s). 3,000 files: about 1,200 files/s warm; the first read of freshly written files was
  about 90 files/s on the Windows development machine, where the time is spent in the operating
  system's file open, not in SecurePipe (scanner CPU throughput is about 6,000 files/s in memory).
* Quality gates: `ruff format` and `ruff check` clean; **bandit: no issues**; **pip-audit on
  `requirements.lock`: no known vulnerabilities**; the repository audits itself at 100/A.

```bash
pip install -e ".[dev,e2e]" && python -m playwright install chromium
pytest                    # everything
pytest -m "not e2e"       # skip the browser tests
pytest -m slow            # performance checks only
```

## Security notes

* Secrets are never stored or exported: findings carry a redacted preview and a hash; tests assert
  that the raw value is absent from JSON, HTML and SARIF output.
* Scanning an untrusted repository runs `git log` on its `.git` directory. SecurePipe disables
  external diff drivers, textconv and fsmonitor and uses a fixed argv without a shell, but a git
  repository you do not trust is still untrusted input: run SecurePipe in a container or CI runner,
  not as a privileged user.
* The HTML report is served with `default-src 'none'; sandbox`. Errors return a generic message,
  never internals. API-key comparison is constant-time.
* The container image runs as a non-root user with a health check; the compose file drops all
  capabilities and uses a read-only root filesystem.

## Known limitations

Please read these before relying on SecurePipe.

* **The bundled advisory database is synthetic** (`SP-DEMO-*` IDs for made-up packages) so tests are
  deterministic and nothing is fabricated as a real CVE. For real coverage use `--osv-online` (the
  OSV query path is only tested against a mock transport, never against the live service) or load
  your own data through `dependencies.advisory_files`.
* Dependency matching needs **pinned or locked versions** (`==` pins, lockfiles). Version ranges are
  listed in the SBOM but not resolved or matched. Only PyPI and npm manifests are parsed (no
  poetry/pipenv/yarn/pnpm lockfiles, Go, Maven, ...).
* Dockerfile, workflow, Kubernetes, compose and Terraform checks are **pattern-based heuristics**,
  not full parsers: Terraform is regex-based, Helm/Kustomize are not rendered, and the Dockerfile
  root-user rule looks at the last `USER` in the file rather than per build stage.
* Secret detection is regex plus entropy; expect both false positives and misses. History scanning
  covers added lines on all refs up to `max_commits` and skips binary, oversized (> 2 MB) files.
* SARIF and CycloneDX output are checked **structurally by tests**, not validated against the
  official JSON schemas.
* **Not exercised:** the Docker image was never built and compose never run (Docker was
  intentionally left untouched); the GitHub Actions workflow and composite action have never run on
  GitHub, and the pinned action SHAs were written from memory and are unverified; PostgreSQL
  (`.[postgres]`) is untested; the Python 3.11 CI leg and Linux/macOS are unexercised (development
  and all test runs were Python 3.12 on Windows).
* Authentication is a single shared API key; there are no users, roles or multi-tenancy. Path
  scanning is off by default for that reason. Scans run synchronously inside the request.

## Roadmap

More ecosystems (Go, Maven, Cargo, lockfiles for poetry/yarn/pnpm), Helm/Kustomize rendering,
per-stage Dockerfile analysis, schema validation of SARIF/CycloneDX in CI, background scan queue,
OIDC or per-user auth, and a signed advisory feed.

## License

MIT, see [LICENSE](LICENSE).
