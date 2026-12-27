# Contributing to TrustGate

Thanks for helping make CI-to-cloud identity trust easier to audit safely.

## Safety invariants (non-negotiable)

- `scan`, `explain`, `graph`, `fix` and `doctor` must stay **offline**. Only three separate commands may use the network, all read-only: `context` (GET to the configured GitHub API base URL), `collect aws` and `drift --live` (POST form-encoded IAM `List*`/`Get*` calls to the configured IAM endpoint, signed with SigV4).
- Never execute code, HCL functions beyond the pure `jsonencode` helper, CEL expressions, shell commands, hooks or binaries from scanned repository content.
- Never require, request or persist AWS credentials, GitHub tokens or secrets for scanning. `context` reads `GITHUB_TOKEN`/`GH_TOKEN` from the environment; `collect aws`/`drift --live` read `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`/`AWS_REGION` from the environment only. Credentials are sent only to the configured endpoint, never written to snapshots, reports, logs or errors.
- Never edit scanned repository files automatically; `fix` output is review-only text/JSON. `collect aws` must remain read-only (no mutating IAM actions).
- Keep size limits (workflow 1 MiB, Terraform/CloudFormation 2 MiB), YAML alias budget/depth limits, GitHub API page/body caps, IAM pagination/body/timeout caps and bounded chain enumeration.
- Local git metadata for branch discovery is used only when the scan root is the git top level; `--changed-only` may run in a nested directory inside a git work tree and rejects option-like `--since` refs, control characters, bare repositories and filesystem roots. Never fetch or run shell-interpolated content.
- Tests must use temp directories, synthetic fixtures and `httptest` servers only. **No test or CI job may contact public internet targets, GitHub APIs or real cloud accounts.**
- Never commit real context files, workflow secrets, cloud account inventories, customer names or credentials. Use documentation account IDs (`111122223333`, `222233334444`, `333344445555`) and synthetic domains/repositories.

PRs that weaken these invariants will be rejected.

## Development setup

Requires Go **1.27.5+**. Direct dependencies: `github.com/hashicorp/hcl/v2`, `github.com/zclconf/go-cty` and `gopkg.in/yaml.v3`.

```sh
git clone https://github.com/Amirhosseing/trustgate.git
cd trustgate

go test ./...
go vet ./...
go run ./cmd/trustgate doctor
```

`go test ./...` also validates the committed example reports in `schemas/examples/` against the published JSON Schema `schemas/trustgate.report.v1.schema.json` through the stdlib-only validator in `internal/schemacheck`. If you change the JSON report format, update the schema and regenerate the examples (see [`schemas/README.md`](schemas/README.md)) in the same pull request.

`doctor` runs the offline self-test: synthetic Terraform (AWS IAM + GCP WIF + Azure federated credentials) + four workflows that must trigger all 13 checks with exactly 14 findings (5 critical, 4 high, 3 medium, 2 low), plus a benign fixture that must produce zero findings.

`go test ./...` also validates `examples/aws-import/snapshot.json` against `schemas/trustgate.aws-import.v1.schema.json`, the drift example against `schemas/trustgate.drift.v1.schema.json`, and the embedded-model baseline against `schemas/trustgate.report.v1.schema.json`. Git-dependent tests create temporary repositories with `git init`; live AWS tests use `httptest` servers only.

### Scripts and workflows

- `scripts/make-sbom.py` generates CycloneDX 1.5 JSON SBOMs for release archives and rewrites `checksums.txt`; it must stay standard-library-only. Smoke-test it with `python -X utf8 -m py_compile scripts/make-sbom.py` and by running it against a temporary `dist/` directory containing small `.tar.gz`/`.zip` archives (verify valid JSON, deterministic output on a second run, and `sha256sum -c checksums.txt`).
- Workflow files under `.github/workflows/` must keep actions pinned to full commit SHAs with a version comment; validate YAML syntax (for example with PyYAML) before pushing.

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/trustgate/` | CLI, flags, exit codes |
| `internal/model/` | Normalized facts + IAM policy JSON parser |
| `internal/parse/github/` | GitHub Actions workflow parser |
| `internal/parse/terraform/` | HCL parser (roles, policies, data policy documents) |
| `internal/parse/cloudformation/` | CloudFormation JSON/YAML IAM parser |
| `internal/oidc/` | Claims, operators, glob matching, subjects |
| `internal/graph/` | Reachability, account resolution, role chains, serializable graph |
| `internal/checks/` | `TG-001` … `TG-013`, findings, policy profiles (`profile.go`), GCP/Azure federation checks (`federation.go`) |
| `internal/fix/` | Least-privilege policy generator + unified diff |
| `internal/report/` | Text, JSON, SARIF, Markdown, Mermaid renderers |
| `internal/awsimport/` | `trustgate.aws-import/v1` model, SigV4 signer, read-only IAM client |
| `internal/drift/` | Baseline report vs AWS snapshot diff (`trustgate.drift/v1`) |
| `internal/scancontext/` | Context file + read-only GitHub context fetcher |
| `internal/scan/` | Offline pipeline + `--changed-only` git filter |
| `internal/selftest/` | Doctor fixtures |
| `internal/schemacheck/` | Stdlib JSON Schema validator + report/import/drift example tests |
| `examples/` | Vulnerable demo repositories with expected findings; `aws-import/` drift fixture |
| `schemas/` | `trustgate.report/v1`, `trustgate.aws-import/v1`, `trustgate.drift/v1` JSON Schemas, docs and example reports |
| `docs/` | Checks, context, architecture, threat model, benchmark, comparison |
| `scripts/` | `build-release.sh`, `make-sbom.py`, `update_packaging.py` |
| `.github/workflows/` | CI, CodeQL, OpenSSF Scorecard, release |
| `action.yml` | Composite GitHub Action |

## Adding a check

1. Add rule metadata to `rules` in `internal/checks/rules.go` with the next `TG-0NN` ID, default severity, description, recommendation and tags.
2. Implement detection in `internal/checks/checks.go` over the normalized model + `graph.Result` + optional context only (no network/filesystem). Include `Role`, `RoleARN`, `Workflow`, `Job`, `Evidence` and an explainable `Path` where applicable.
3. Use deterministic keys for `newID(ruleID, key)`; findings are sorted automatically.
4. Add positive and benign tests in `internal/checks/checks_test.go`.
5. Update `internal/selftest/selftest.go` so the rule fires in doctor's self-test (adjust expected total/severities only if the rule set changed) and update the benign fixture if relevant.
6. Update `docs/checks.md`, README check table and `CHANGELOG.md`.
7. Run `go test ./...`, `go vet ./...`, `go run ./cmd/trustgate doctor`.

## Adding or extending a parser

- Keep parsing as data only; no execution, no file functions in HCL evaluation, no unbounded reads.
- Add warnings for constructs you cannot evaluate reliably (`TrustError` on a role when its trust policy cannot be parsed).
- Preserve source locations (`file: resource`) for SARIF physical locations.
- Add fixture-based tests under the parser package and, if the change affects reachability, an end-to-end test in `internal/scan`.
- Maintain deterministic ordering (sort map-derived slices).

## Modifying fix generation

- Never remove non-GitHub statements from a trust policy suggestion.
- Keep the `StringEquals` + exact `sub` + `aud` default; if a subject still contains a wildcard, keep it visible with `StringLike` and a note.
- Mention unknown-account placeholders instead of guessing accounts.
- Add tests for the diff and Markdown/JSON outputs in `internal/fix/fix_test.go`.

## Examples and CI

`examples/` contains intentionally vulnerable configurations. CI asserts the exact expected findings/severities for each example and fails if warnings appear without a context gap being intentional. Update the CI assertions and example README when adding examples.

## Code style

- `gofmt -w cmd internal`, `go vet ./...`, `go test ./...`.
- Deterministic output: sorted slices, no map-order dependence, `--now` for fixed timestamps in tests.
- Avoid new dependencies unless clearly justified; keep the offline scan packages free of network imports.
- Conventional commits encouraged: `feat(checks):`, `feat(parse):`, `fix(graph):`, `docs:`, `test:`, `ci:`.

## Pull request checklist

- [ ] `go test ./...` passes.
- [ ] `go vet ./...` passes.
- [ ] `go run ./cmd/trustgate doctor` reports 13/13 coverage, benign fixture 0 findings, `status: OK`.
- [ ] Example assertions still pass; docs (`README`, `docs/checks.md`, `docs/context.md`, `docs/architecture.md`, `docs/threat-model.md`, `docs/benchmark.md`, `CHANGELOG`) updated.
- [ ] Schema changes are additive within `v1` and `internal/schemacheck` tests cover new fields; example reports regenerated with `--now`.
- [ ] No real workflow data, secrets, cloud account inventories, tokens or customer names in the PR.
- [ ] New parsing behavior has a warning or test for malformed/unsupported input.

## Community expectations

Be precise and kind. Security tooling is only useful when its claims match its behavior; document limits explicitly and prefer a warning over a silent guess.
