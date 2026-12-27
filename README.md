# TrustGate

**Map every path from a CI workflow to cloud privilege — then generate the least-privilege fix.**

[![CI](https://github.com/Amirhosseing/trustgate/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/trustgate/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Amirhosseing/trustgate/actions/workflows/codeql.yml/badge.svg)](https://github.com/Amirhosseing/trustgate/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/trustgate/badge)](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/trustgate)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/trustgate)](https://github.com/Amirhosseing/trustgate/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#limits-and-roadmap)

> zizmor checks the workflow. TrustGate follows the identity into AWS.

TrustGate is an offline, read-only static analyzer for GitHub Actions → cloud OIDC trust: AWS IAM roles, GCP Workload Identity Federation providers and Azure federated identity credentials. It parses your workflows, Terraform HCL and CloudFormation templates, joins them through the OIDC claims GitHub actually issues, and answers:

- Which workflow job can assume which AWS role (or GCP/Azure federated identity), through which subject and audience?
- What can that role do, and can it chain into another role or account?
- Which trust-policy and workflow-permission changes make it least-privilege?

No AWS credentials, no GitHub token and no network access are required for `scan`, `explain`, `graph`, `fix` or `doctor`. The only commands that use the network are `context` (read-only GitHub GET), `collect aws` (read-only AWS IAM List/Get with environment credentials) and `drift --live` (same read-only collection).

**Documentation:** [Checks reference](docs/checks.md) · [Context evidence](docs/context.md) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Benchmark and evidence](docs/benchmark.md) · [Comparison](docs/comparison.md) · [Schemas](schemas/README.md) · [Examples](examples/README.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

---

## What it does

| Capability | Details |
|---|---|
| **GitHub Actions parser** | `on` triggers, branch/tag filters, workflow/job `permissions`, `environment`, steps, `id-token: write`, `aws-actions/configure-aws-credentials`, `role-to-assume`, custom `audience`, `assume-role-with-web-identity` scripts; same-repository reusable workflow calls (`./.github/workflows/...` and `$/.github/workflows/...`) resolved with nested calls, permission downgrade checks and cycle detection; cross-repo callees warned |
| **Terraform HCL parser** | `aws_iam_role`, `jsonencode(...)`, heredocs, common `data.aws_iam_policy_document` blocks, `aws_iam_policy`, inline `aws_iam_role_policy`, role/policy attachments, managed policy ARNs, resource-reference resolution; top-level `variable` defaults and `locals` resolved across files, including `var.x`, `local.y` and string interpolation. Also parses GCP WIF (`google_iam_workload_identity_pool`, `google_iam_workload_identity_pool_provider`, `google_service_account`, `google_service_account_iam_member`/`_binding`) and Azure (`azurerm_user_assigned_identity`, `azurerm_federated_identity_credential`, `azurerm_role_assignment`) resources |
| **CloudFormation parser** | JSON and YAML templates with `AWS::IAM::Role`, `AWS::IAM::Policy`, `AWS::IAM::RolePolicy`, `AWS::IAM::ManagedPolicy`; `Ref`/`Fn::GetAtt` resolution plus `Fn::Sub` (string or `[template, mapping]`, parameter defaults, resource refs/common attributes, `${!Literal}` escape) in policy documents, including YAML `!Sub`/`!Ref`/`!GetAtt` short forms |
| **OIDC claim model** | GitHub `sub` formats (`ref:refs/heads/...`, `tags`, `environment`, `pull_request`), `aud`, condition operators (`StringEquals`, `StringLike`, ignore-case and `ForAnyValue`/`ForAllValues`/`IfExists` forms), wildcard-aware matching and glob intersection |
| **Reachability graph** | repository → workflow → job → subject → role → policy, plus role → role `sts:AssumeRole` chains; Mermaid or JSON output |
| **13 identity checks** | `TG-001` … `TG-010` for AWS, `TG-011` GCP WIF provider condition, `TG-012` Azure federated credential, `TG-013` pull-request reachability into GCP/Azure federated identities (see [docs/checks.md](docs/checks.md)) with evidence and an explainable path for every finding |
| **Policy profiles** | `scan --profile permissive\|balanced\|strict` remaps severities (and drops `TG-004`/`TG-009` in `permissive`) without changing finding IDs; recorded as `"profile"` in the report |
| **Changed-only scans** | `scan --changed-only [--since REF]` keeps only findings whose workflow or IaC file changed (local git diff + untracked files); report adds `changed_only: {since, files, dropped_findings}` |
| **Least-privilege fixes** | Per-role unified diff of the trust policy (preserving non-GitHub statements) and job-level `id-token: write` permission guidance; review-only, never edits files |
| **Reports** | Text, JSON (`trustgate.report/v1`), SARIF 2.1.0 with stable `partialFingerprints`, Markdown, Mermaid; `--baseline` diff marks existing findings and fails only on new ones |
| **Optional evidence context** | Read-only `context` command fetches branches and environment protection rules via the GitHub API; `context.json` can also be written by hand |
| **Read-only AWS import** | `collect aws --region R` uses a stdlib-only SigV4 client (environment credentials only; IAM `List*`/`Get*` calls) to write a `trustgate.aws-import/v1` snapshot; `scan --aws-import FILE` adds its roles as an extra IAM source |
| **Drift detection** | `drift --baseline report.json --import snapshot.json` (or `--live`) prints added/removed/changed roles, trust policies and permission policies (`trustgate.drift/v1`; exit 2 on drift) |
| **GitHub Action** | Composite action in [`action.yml`](action.yml) with SARIF output for code scanning and inputs for `profile`, `changed-only`, `since` and `aws-import` |

Findings are static identity-reachability leads, not proof of exploitability: `scan` does not call cloud APIs, does not evaluate SCPs or permission boundaries, and does not replace zizmor, Scorecard or a cloud CSPM. See [Limits and roadmap](#limits-and-roadmap).

---

## Quick start

Requires Go **1.27.5+**. The only direct dependencies are HashiCorp HCL and `yaml.v3`.

```sh
# Build from source
git clone https://github.com/Amirhosseing/trustgate.git
cd trustgate
go build -o bin/trustgate ./cmd/trustgate

# Offline self-test: all 13 checks on synthetic fixtures + a benign fixture
./bin/trustgate doctor

# Audit one of the included vulnerable examples
./bin/trustgate scan examples/fork-pr-admin --repo acme/payments \
  --context examples/fork-pr-admin/context.json

# Explain a finding (IDs are deterministic; TG-003-f122fe59 is this example's pull_request_target finding)
./bin/trustgate explain TG-003-f122fe59 --root examples/fork-pr-admin \
  --repo acme/payments --context examples/fork-pr-admin/context.json

# Generate reviewable least-privilege changes
./bin/trustgate fix examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json

# Print the reachability graph
./bin/trustgate graph examples/cross-account-chain --repo acme/payments \
  --context examples/cross-account-chain/context.json

# Compare against a previous JSON report: existing findings no longer fail the scan
./bin/trustgate scan examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json --out json --output baseline.json --fail-on none
./bin/trustgate scan examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json --baseline baseline.json --fail-on high

# Built-in policy profiles: strict raises medium/low findings; permissive lowers them
./bin/trustgate scan examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json --profile strict --fail-on none

# Changed-only scan inside a git checkout (only findings in changed/untracked files)
./bin/trustgate scan . --repo acme/payments --changed-only --since origin/main

# GCP Workload Identity + Azure federated credentials example
./bin/trustgate scan examples/gcp-azure-federation --repo acme/payments \
  --context examples/gcp-azure-federation/context.json --fail-on none

# Offline AWS snapshot import and drift (synthetic fixture; no AWS credentials or network)
./bin/trustgate scan examples/aws-import/iac --repo acme/payments --out json \
  --fail-on none --now 2026-12-27T00:00:00Z --embed-model --output /tmp/drift-baseline.json
./bin/trustgate drift --baseline /tmp/drift-baseline.json \
  --import examples/aws-import/snapshot.json
```

Prebuilt binaries for Linux, macOS and Windows (amd64/arm64) are attached to each [GitHub Release](https://github.com/Amirhosseing/trustgate/releases), together with `checksums.txt`, a CycloneDX 1.5 SBOM (`*.cdx.json`) for every archive, GitHub build-provenance attestations and keyless cosign signatures (`*.sigstore.json`). See [Verifying releases](#verifying-releases).

The repository doubles as a Homebrew tap and a Scoop bucket for the latest release:

```sh
# macOS / Linux (Homebrew)
brew tap Amirhosseing/trustgate https://github.com/Amirhosseing/trustgate && brew install trustgate

# Windows (Scoop)
scoop bucket add trustgate https://github.com/Amirhosseing/trustgate && scoop install trustgate

# Any platform with Go 1.27.5+
go install github.com/Amirhosseing/trustgate/cmd/trustgate@latest
```

For winget, the package manifest is maintained at [`packaging/winget/Amirhosseing.TrustGate.yaml`](packaging/winget/Amirhosseing.TrustGate.yaml). Winget catalog submission is manual (for example `wingetcreate submit` with that manifest) and is not automated by the release workflow. After each release, `scripts/update_packaging.py` refreshes the version, URLs and SHA-256 hashes in `Formula/trustgate.rb`, `bucket/trustgate.json` and the winget manifest.

### Verifying releases

Every release asset (each archive, its `*.cdx.json` SBOM and `checksums.txt`) carries a GitHub build-provenance attestation and a keyless cosign signature bundle named `<asset>.sigstore.json`. Download the asset you want to use plus `checksums.txt` and the matching `.sigstore.json` bundle, then verify:

```sh
sha256sum -c checksums.txt --ignore-missing

gh attestation verify <archive> --repo Amirhosseing/trustgate

cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/trustgate/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

Replace `<archive>` with the downloaded file (for example `trustgate_0.3.0_linux_amd64.tar.gz`) and `<tag>` with the release tag (for example `v0.3.0`). The same commands verify the SBOM (`trustgate_0.3.0_linux_amd64.cdx.json`) and `checksums.txt` with their own `.sigstore.json` bundles. `gh attestation verify` requires the GitHub CLI; `cosign` v2.2+ or v3 is required. These protections are active now: the release workflow generates the SBOMs, attests provenance, signs every asset, and verifies provenance and signatures before publishing. [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/trustgate) and [CodeQL](https://github.com/Amirhosseing/trustgate/actions/workflows/codeql.yml) also run in CI.

For your own repository:

```sh
cd /path/to/your/repo
trustgate scan . --repo OWNER/REPO
```

`--repo` (or a GitHub `origin` remote at the scan root, or a context file) is needed so OIDC subjects use the real `repo:OWNER/REPO:...` prefix. If the owner/name cannot be inferred, TrustGate warns and uses the directory name, so trust policies will not match.

---

## Commands

```text
trustgate scan [flags] [path]         Audit workflows + Terraform/CloudFormation IAM (default path: .)
trustgate explain <finding-id> [flags] Explain a finding's identity path and evidence
trustgate graph [flags] [path]        Print the workflow -> subject -> role graph (mermaid | json)
trustgate fix [flags] [path]          Least-privilege trust-policy diffs and permission guidance (md | json)
trustgate context --repo OWNER/REPO   Read branches + environment protection from GitHub API into context.json
trustgate collect aws --region R      Read-only AWS IAM inventory (SigV4 List/Get) into trustgate.aws-import/v1 JSON
trustgate drift --baseline FILE (--import FILE | --live)
                                      Compare an AWS snapshot with a baseline report (added/removed/changed)
trustgate checks [--json] [--profile NAME]
                                      List TG-001 .. TG-013 (optionally with profile severities)
trustgate doctor                      Offline self-test (all 13 checks, synthetic fixtures, no network)
trustgate version [--json]            Print version
```

Common flags for `scan`, `explain`, `graph`, `fix`:

| Flag | Purpose |
|---|---|
| `--repo OWNER/REPO` | Repository identity for OIDC subjects (else context, else `origin` remote at the scan root, else a warning) |
| `--context FILE` | Evidence JSON from `trustgate context` (branches, environment protection, role accounts) |
| `--now RFC3339` | Fixed timestamp for deterministic reports and tests |
| `--root PATH` | (`explain` only) scan root; other commands take an optional positional path |

`scan` flags:

| Flag | Default | Purpose |
|---|---|---|
| `--out FORMAT` | `text` | `text`, `json`, `sarif`, `md`, `mermaid` |
| `--output FILE` | stdout | Write report to a file |
| `--fail-on LEVEL` | `high` | `critical`, `high`, `medium`, `low`, `none` |
| `--baseline FILE` | none | Previous trustgate JSON report; findings already present are marked `baseline: true` / `status: "existing"` and excluded from the `--fail-on` threshold, while new findings determine the exit code |
| `--profile NAME` | none | Built-in policy profile: `permissive`, `balanced` or `strict` (see [Policy profiles](#policy-profiles)); recorded as `"profile"` in the report |
| `--changed-only` | off | Keep only findings whose workflow or IaC file changed in git (requires the scan root inside a git work tree); report adds `changed_only: {since, files, dropped_findings}` |
| `--since REF` | working tree | Git base ref for `--changed-only`; refs starting with `-` or containing control characters/whitespace are rejected |
| `--aws-import FILE` | none | Add roles from a `trustgate.aws-import/v1` snapshot (from `trustgate collect aws`) as an extra IAM source |
| `--embed-model` | off | Embed the normalized model in the JSON report (used by `drift --baseline` to compare trust/policy documents) |

Exit codes: `0` success or no new finding at/above `--fail-on`, `1` error (including an unreadable/invalid baseline, invalid `--profile`, or `--changed-only` outside git), `2` new findings at/above threshold. Flags may appear before or after the path.

JSON reports use schema `trustgate.report/v1`, described by the published JSON Schema [`schemas/trustgate.report.v1.schema.json`](schemas/trustgate.report.v1.schema.json) (see [`schemas/README.md`](schemas/README.md)); `go test ./...` validates real example reports against it. Context files use `trustgate.context/v1`, AWS snapshots use `trustgate.aws-import/v1` ([schema](schemas/trustgate.aws-import.v1.schema.json)) and drift output uses `trustgate.drift/v1` ([schema](schemas/trustgate.drift.v1.schema.json)). Finding IDs are deterministic (`TG-00N-<8 hex>` from the rule and finding key) and are the baseline match key. Summary counts include `new_findings` and `existing_findings`; with `--baseline` the report also carries a `baseline` object (`new`, `existing`, `baseline_total`); with `--profile` a `profile` string; with `--changed-only` a `changed_only` object; provider findings carry `provider`. All additions are backward compatible; existing fields keep their meaning.

### Example output

```text
TrustGate 0.3.0 — CI-to-cloud identity trust audit
Repository: acme/payments (default branch: main)
Context: provided
Summary: workflows=1 jobs=1 oidc_jobs=1 roles=1 oidc_reachable_roles=1 reachability_paths=1 findings=2 new=2 existing=0 (critical=2 high=0 medium=0 low=0)

Findings:
  [CRITICAL] TG-003-f122fe59  Fork pull request can assume a cloud role
    pull_request_target job deploy-preview in .github/workflows/pr.yml can obtain a subject that role arn:aws:iam::111122223333:role/pr-admin trusts (repo:acme/payments:pull_request)
    Path: repo:acme/payments -> workflow:.github/workflows/pr.yml -> job:deploy-preview -> subject:repo:acme/payments:pull_request (pull_request_target) -> role:arn:aws:iam::111122223333:role/pr-admin (trust statement #1)
    Evidence: trigger: pull_request_target
    Evidence: matched subject: repo:acme/payments:pull_request (pull_request_target)
    Evidence: audience: sts.amazonaws.com
    Evidence: role: arn:aws:iam::111122223333:role/pr-admin
    Evidence: trust statement #1
    Recommendation: Do not combine pull_request_target with OIDC role assumption. ...
```

---

## Checks

| ID | Default severity | Title | What triggers it |
|---|---|---|---|
| [`TG-001`](docs/checks.md#tg-001) | high | Wildcard OIDC subject in role trust policy | No `sub` condition, wildcard `sub` (e.g. `repo:org/*`), or wildcard principal with web-identity action |
| [`TG-002`](docs/checks.md#tg-002) | medium | Missing or misconfigured OIDC audience condition | No positive `aud` condition, wildcard `aud`, or `aud` that does not allow `sts.amazonaws.com` and is not used by a reachable custom-audience job |
| [`TG-003`](docs/checks.md#tg-003) | critical / high | Fork pull request can assume a cloud role | PR job (`pull_request_target` → critical, `pull_request` → high) with OIDC write + role assumption matching a `pull_request` subject |
| [`TG-004`](docs/checks.md#tg-004) | low | id-token: write granted without OIDC role assumption | Job with effective `id-token: write` and no recognized OIDC step (reusable-workflow caller jobs are skipped by this rule; same-repo callee usage is resolved for reachability/TG-003 and cross-repo callees warn) |
| [`TG-005`](docs/checks.md#tg-005) | medium / high | Over-broad role policy permissions | Attached policy with wildcard actions/resources (excluding full-admin statements reported by `TG-010`); known broad managed policies such as `PowerUserAccess` and `IAMFullAccess` |
| [`TG-006`](docs/checks.md#tg-006) | high / critical | CI-reachable role can chain to another role | OIDC-reachable role's identity policy allows `sts:AssumeRole` and the target trust permits the source role; critical if a chain reaches an administrator role |
| [`TG-007`](docs/checks.md#tg-007) | medium | Cross-account trust relationship | Trust principal (AWS/federated ARN) belongs to an account other than the role's resolved account |
| [`TG-008`](docs/checks.md#tg-008) | high | OIDC role trusts an unprotected environment | Reachable environment subject where context reports the environment has no protection rules or deployment branch policy |
| [`TG-009`](docs/checks.md#tg-009) | low | Stale trust to a branch that no longer exists | Trust `sub` references `refs/heads/<branch>` (or a pattern) not present in the known branch list |
| [`TG-010`](docs/checks.md#tg-010) | high / critical | Administrator policy attached to role | `AdministratorAccess` or an Allow statement with `Action: *` and `Resource: *`; critical when the role is OIDC-reachable |
| [`TG-011`](docs/checks.md#tg-011) | high | GCP Workload Identity provider allows broad or unconstrained GitHub subjects | `google_iam_workload_identity_pool_provider` (GitHub issuer) with no `attribute_condition`, no/negated `assertion.sub` comparison, wildcard/prefix/regex sub match, or an offline-unresolvable condition (medium) |
| [`TG-012`](docs/checks.md#tg-012) | high | Azure federated identity credential trusts a broad or mismatched GitHub subject | `azurerm_federated_identity_credential` with wrong/empty issuer or audience, empty/wildcard/repo-only/`pull_request`/unknown-claim subject |
| [`TG-013`](docs/checks.md#tg-013) | critical / high | Federated cloud identity is reachable from a pull_request workflow | `pull_request_target` (critical) or `pull_request` (high) job with `id-token: write` + GCP/Azure OIDC login whose `pull_request` subject a provider condition/binding or Azure federated credential trusts |

Full trigger logic, evidence, false-positive notes and recommendations are in [docs/checks.md](docs/checks.md).

---

## Policy profiles

`trustgate scan --profile permissive|balanced|strict` changes how findings are reported without changing which checks run or the deterministic finding IDs (so `--baseline` keeps matching). `--fail-on` is evaluated after the profile is applied, and the report records `"profile": "<name>"`.

| Rule | Default | `permissive` | `strict` |
|---|---|---|---|
| `TG-001` wildcard OIDC subject | high | medium | critical |
| `TG-002` audience condition | medium | low | high |
| `TG-003` fork PR assumes role | critical / high | high | critical |
| `TG-004` unused `id-token: write` | low | *dropped* | medium |
| `TG-005` over-broad policy | medium / high | low | high |
| `TG-006` role chaining | high / critical | medium | critical |
| `TG-007` cross-account trust | medium | low | high |
| `TG-008` unprotected environment | high | medium | critical |
| `TG-009` stale branch trust | low | *dropped* | medium |
| `TG-010` administrator policy | high / critical | high | critical |
| `TG-011` GCP WIF provider condition | high | medium | critical |
| `TG-012` Azure federated credential | high | low | high |
| `TG-013` PR → federated cloud identity | critical / high | high | critical |

- **`permissive`** — triage profile for first-pass inventories and brownfield adoption: only `TG-010` stays at high, hygiene rules `TG-004`/`TG-009` are omitted, everything else is lowered.
- **`balanced`** — the default thresholds; passing `--profile balanced` is explicit but changes nothing.
- **`strict`** — release-gate profile: medium findings become high (low → medium, info → low), and audience (`TG-002`), unprotected-environment (`TG-008`), GCP provider (`TG-011`) and chain/admin (`TG-006`/`TG-010`) findings are raised to high/critical. With the default `--fail-on high`, medium findings now fail the scan.

No profile (the default) leaves behavior and JSON output unchanged.

---

## Changed-only scans

`trustgate scan --changed-only [--since REF]` keeps only findings whose workflow file or IaC source file (Terraform/CloudFormation, GCP/Azure provider files, or imported AWS snapshot roles) changed, using local git only:

- tracked changes: `git diff --name-only --relative [--cached] <since>` (without `--since`: working tree + index vs `HEAD`, or the empty tree in a repo with no commits yet);
- untracked files: `git ls-files --others --exclude-standard`;
- findings without a workflow or IaC file are always kept.

The scan root must be inside a git work tree (a nested directory is fine; paths are relative to the scan root). Bare repositories, filesystem roots, `--since` refs starting with `-` or containing control characters/whitespace, and unknown refs are rejected with exit code 1. The report adds `changed_only: {since, files, dropped_findings}`. `--changed-only` is a diff filter, not a replacement for `--baseline`: existing findings in unchanged files are simply dropped from the report.

---

## Read-only AWS import and drift

`trustgate collect aws --region R [--profile P]` performs a **read-only** AWS IAM inventory using a stdlib-only SigV4 client (no AWS SDK, no new dependencies):

- Credentials come only from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN` and `AWS_REGION`/`AWS_DEFAULT_REGION`. No credential files, SSO caches or instance metadata are read; `--profile` is accepted for logging clarity only and is documented as informational.
- Calls are form-encoded `POST` requests for IAM `ListRoles`, `GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `GetPolicy`, `GetPolicyVersion`, `ListOpenIDConnectProviders` and `GetOpenIDConnectProvider`. Pagination is bounded (20 pages per list call), responses are capped at 8 MiB, and every request has a 20-second timeout.
- Credentials are never written to the snapshot, errors, logs or warnings; only error codes/messages from IAM are surfaced.
- The output is a `trustgate.aws-import/v1` snapshot (schema: [`schemas/trustgate.aws-import.v1.schema.json`](schemas/trustgate.aws-import.v1.schema.json)).

Use a snapshot offline as an extra IAM source or as drift input:

```sh
# Offline: add live roles to a scan of your repo (no network, no credentials)
trustgate scan . --repo OWNER/REPO --aws-import aws-import.json

# Offline: compare a snapshot with a baseline report (exit 2 when drift exists)
trustgate scan . --repo OWNER/REPO --out json --fail-on none --embed-model --output baseline.json
trustgate drift --baseline baseline.json --import aws-import.json --out text   # or --out json

# Live: collect and compare in one read-only command (needs AWS credentials + network)
trustgate drift --baseline baseline.json --live --region us-east-1
```

`drift` reports **added**, **removed** and **changed** roles, trust policies and permission policies (`trustgate.drift/v1`, schema [`schemas/trustgate.drift.v1.schema.json`](schemas/trustgate.drift.v1.schema.json)). Trust/policy document-level changes require a baseline produced with `--embed-model` (otherwise only role existence and policy names/attachments are compared). Exit codes: `0` no drift, `2` drift detected, `1` error. The synthetic fixture in [`examples/aws-import/`](examples/aws-import/) demonstrates drift entirely offline.

---

## Examples

Five intentionally vulnerable, self-contained examples live in [`examples/`](examples/):

| Example | Scenario | Expected findings |
|---|---|---|
| [`fork-pr-admin`](examples/fork-pr-admin/) | `pull_request_target` + `id-token: write` can assume an administrator role trusted for `pull_request` | `TG-003` critical, `TG-010` critical |
| [`wildcard-sub`](examples/wildcard-sub/) | Push deploy with `StringLike repo:acme/payments:*`, missing `aud`, `s3:*`, unused `id-token` job, unprotected `prod` environment | `TG-001` high, `TG-002` medium, `TG-004` low, `TG-005` medium, `TG-008` high |
| [`cross-account-chain`](examples/cross-account-chain/) | CI role in account `111122223333` assumes `prod-admin` in `222233334444` with `AdministratorAccess` | `TG-006` critical, `TG-007` medium, `TG-010` high |
| [`gcp-azure-federation`](examples/gcp-azure-federation/) | `pull_request_target` logs in to GCP WIF and Azure with wildcard-subject providers | `TG-011` high (gcp), `TG-012` high (azure), `TG-013` critical ×2 |
| [`aws-import`](examples/aws-import/) | Synthetic `trustgate.aws-import/v1` snapshot + Terraform baseline + embedded-model baseline report for offline `drift` | drift: 2 added, 2 removed, 2 changed |

Every scan example includes its own `context.json`, expected-findings README and a fix/graph walkthrough. CI asserts these exact counts on every push.

---

## Evidence context: branches and environment protection

Branches and GitHub environment protection rules are not stored in repository files. Two checks depend on that evidence:

- `TG-008` (unprotected environment) runs only when environment data is present.
- `TG-009` (stale branch trust) runs only when a branch list is available.

When the evidence is unavailable, the checks are **skipped with a warning** instead of guessing.

Create a context file with the read-only `context` command:

```sh
# Optional: set GITHUB_TOKEN or GH_TOKEN for private repositories / higher rate limits.
# Only GET requests are made to the GitHub API; the token is never written to the file.
trustgate context --repo OWNER/REPO --output context.json
trustgate scan . --context context.json
```

The fetcher reads repository metadata, branches and environments, then marks an environment protected when it has any protection rule or a deployment branch policy. `scan` itself never touches the network. If no context is supplied, TrustGate can still read branches from a local git clone **only when the scan root itself is the repository top level** (never from an unrelated parent repository).

Context schema (`trustgate.context/v1`):

```json
{
  "schema": "trustgate.context/v1",
  "repository": "acme/payments",
  "default_branch": "main",
  "branches": ["main", "release/v1"],
  "branches_collected": true,
  "environments": {
    "prod": {"protected": true, "rules": ["required_reviewers"]}
  },
  "environments_collected": true,
  "role_accounts": {
    "prod-admin": "222233334444"
  },
  "fetched_at": "2026-12-17T00:00:00Z"
}
```

`role_accounts` supplies AWS account IDs for roles whose account cannot be inferred from a GitHub OIDC provider ARN in the same trust policy or from a workflow `role-to-assume` ARN. See [docs/context.md](docs/context.md) for details and token guidance.

---

## Least-privilege fixes

`trustgate fix` (or `trustgate fix --out json`) emits review-only suggestions for every role reachable from a workflow:

- **Trust-policy unified diff** — keeps non-GitHub statements (for example EC2 service principals), removes broad GitHub web-identity statements, and adds `StringEquals` statements for exact reachable subjects plus `aud` = the job's audience. If a subject pattern still contains a wildcard (for example from unfiltered `push` triggers), it is emitted with `StringLike` and a note to narrow triggers/context; TrustGate never hides that remaining wildcard.
- **Workflow permission guidance** — grants `id-token: write` at job level only for jobs that actually assume a role, removes it from jobs without an OIDC step, and flags top-level `id-token: write`.

TrustGate never edits repository files. Apply suggestions through a pull request and re-run `trustgate scan`.

---

## GitHub Action

```yaml
name: trustgate

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # for upload-sarif

jobs:
  trustgate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - name: TrustGate scan
        uses: Amirhosseing/trustgate@v0.3.0
        with:
          path: .
          out: sarif
          output: trustgate.sarif
          fail-on: high
          # repo: ${{ github.repository }}
          # context: context.json
          # baseline: previous-trustgate-report.json
          # profile: strict
          # changed-only: true
          # since: origin/main
          # aws-import: aws-import.json

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@107d1bed955603d0450c957e04541fd3660ec063 # v3
        with:
          sarif_file: trustgate.sarif
```

The composite action sets up Go, builds TrustGate from the tagged action source, and runs an offline scan in your workspace. It does not need cloud credentials. If you want `TG-008`/`TG-009`, generate `context.json` in an earlier step with `GITHUB_TOKEN` and pass `context:`.

---

## What TrustGate does not replace

- **zizmor / actionlint / Scorecard** — workflow hygiene, injection and supply-chain linters. TrustGate consumes workflow permissions and OIDC steps but focuses on the identity path into cloud IAM/federated identities.
- **AWS IAM Access Analyzer / CSPM** — TrustGate models only a subset of AWS policy semantics needed for reachability. It does not simulate SCPs, permission boundaries, session policies, resource policies or conditions other than OIDC `sub`/`aud`. `collect aws`/`drift` read IAM roles, trust policies and attached/inline policy documents only; they are not a continuous CSPM inventory and do not call CloudTrail, S3, KMS or other services.
- **Live cloud inventory / drift** — `scan` itself never calls cloud APIs; Terraform/CloudFormation files are the source of truth. `collect aws` + `drift` provide an explicit, read-only, point-in-time IAM snapshot comparison, not continuous monitoring, and only for AWS IAM (not GCP/Azure live state).
- **Exploit verification** — findings are static reachability leads to review with the account owner. No tokens are requested and no cloud API is called by `scan`.

---

## Architecture

```text
.github/workflows/*.yml         Terraform *.tf            CloudFormation *.json/*.yaml
        │                             │                              │
        ▼                             ▼                              ▼
  GitHub parser                 HCL parser                    CFN parser
  triggers, jobs,               roles, trust/policies,        roles, trust/policies,
  permissions, OIDC steps       data.aws_iam_policy_document  inline/managed policies
        │                             │                              │
        └─────────────────────────────┼──────────────────────────────┘
                                      ▼
                              normalized model
               workflows/jobs/subjects + roles/trust/policies/attachments
                                      │
           ┌──────────────────────────┼──────────────────────────┐
           ▼                          ▼                          ▼
   OIDC subject/audience     reachability graph          role-chain edges
   glob matching             job → subject → role → policy  sts:AssumeRole
           │                          │                          │
           └──────────────────────────┼──────────────────────────┘
                                      ▼
                         TG-001 … TG-013 findings (path + evidence)
                                      │
             ┌────────────────────────┼────────────────────────┐
             ▼                        ▼                        ▼
      fix generator            text/JSON/SARIF/MD         Mermaid graph
  trust-policy diff +          reports + explain
  permissions guidance
                                      ▲
        profile remap / --changed-only filter (scan flags)
```

Optional side paths (explicit, separate from `scan`): `collect aws` → `trustgate.aws-import/v1` snapshot → `scan --aws-import` and/or `drift --baseline` (`trustgate.drift/v1`).

Repository layout:

```text
trustgate/
├── cmd/trustgate/                 # CLI, flags, exit codes (+ collect aws, drift)
├── internal/
│   ├── model/                     # normalized facts + IAM policy parser + GCP/Azure facts
│   ├── parse/github/              # GitHub Actions workflows (+ GCP/Azure login steps)
│   ├── parse/terraform/           # HCL + data.aws_iam_policy_document + GCP WIF / Azure federation
│   ├── parse/cloudformation/      # JSON/YAML IAM templates
│   ├── oidc/                      # claims, operators, glob matching, subjects
│   ├── graph/                     # reachability, account resolution, role chains
│   ├── checks/                    # TG-001 .. TG-013, policy profiles, finding metadata
│   ├── fix/                       # least-privilege generator + unified diff
│   ├── report/                    # text, JSON, SARIF, Markdown, Mermaid
│   ├── baseline/                  # previous-report baseline matching and marking
│   ├── awsimport/                 # SigV4 read-only IAM client + aws-import snapshot model
│   ├── drift/                     # baseline report vs AWS snapshot diff
│   ├── scancontext/               # context file + read-only GitHub context fetcher
│   ├── scan/                      # offline pipeline orchestration + changed-only git filter
│   ├── selftest/                  # doctor fixtures
│   ├── schemacheck/               # stdlib JSON Schema validator + report tests
│   └── version/
├── examples/                      # fork-pr-admin, wildcard-sub, cross-account-chain,
│                                  # gcp-azure-federation, aws-import (drift fixture)
├── schemas/                       # report / aws-import / drift JSON Schemas + example reports
├── docs/                          # checks, context, architecture, threat model, benchmark, comparison
├── action.yml
├── scripts/
│   ├── build-release.sh
│   └── make-sbom.py               # CycloneDX 1.5 SBOM generator (stdlib only)
```

More detail in [docs/architecture.md](docs/architecture.md) and the parser/CI trust assumptions in [docs/threat-model.md](docs/threat-model.md).

---

## Limits and roadmap

**Current limits (v0.3.0)**

- GitHub Actions workflows only. AWS IAM roles are analyzed deeply (trust policies, inline/attached policies, chains). GCP Workload Identity Federation and Azure federated credentials are analyzed for Terraform-declared providers/credentials and their GitHub OIDC conditions (`TG-011`/`TG-012`) plus pull-request reachability from workflows that use `google-github-actions/auth` / `azure/login` (`TG-013`); GCP service-account IAM policies other than `workloadIdentityUser` bindings, Azure RBAC semantics and CloudFormation/Azure Bicep or GCP Deployment Manager templates are not modeled. GitLab CI and Vault JWT auth are not implemented.
- Offline IaC by default: Terraform `.tf` and CloudFormation; no Terraform state, no modules and no `.tf.json`. Live AWS IAM data enters only through `trustgate collect aws` (read-only IAM `List*`/`Get*`, environment credentials) and `drift`; GCP/Azure live state is not collected.
- `drift` compares role existence, trust policies and inline/attached policy documents between a baseline report and an AWS snapshot. Document-level trust/policy diffs need `--embed-model` on the baseline; without it only roles and policy names/attachments are compared. `drift` is a point-in-time comparison, not continuous monitoring, and does not evaluate effective permissions.
- Terraform evaluation resolves top-level `variable` defaults and `locals` blocks across files, `var.x`/`local.y` references and string interpolation inside trust/identity policies and `data.aws_iam_policy_document`. Expressions that depend on resources, unknown variables (no default), modules or Terraform functions other than `jsonencode` remain unresolved and fail closed with warnings/`TrustError`; variables without defaults are not guessed. Locals are evaluated iteratively and unresolved ones are omitted.
- CloudFormation `Fn::Sub` is evaluated inside IAM policy documents for string and `[template, mapping]` forms, parameter defaults, mapping values, `${Resource}`/common `${Resource.Attr}` values (IAM role `Arn`, S3 bucket `Arn`/`DomainName`, with `<unknown-account>` as the account placeholder), the `${!Literal}` escape and deterministic `AWS::Partition`/`AWS::URLSuffix`. `AWS::AccountId`, `AWS::Region`, stack pseudo parameters and other intrinsics (`Fn::Join`, `Fn::FindInMap`, `Fn::If`, etc.) are not resolved; unresolved placeholders stay literal and are warned about. YAML short forms `!Ref`, `!GetAtt`, `!Sub` and other tags are normalized to long-form intrinsics. Role ARNs synthesized from `${Role.Arn}` therefore keep TrustGate's unknown-account convention and do not provide cross-account evidence; use context `role_accounts` when needed.
- GitHub Actions job `if:` conditions, path filters, `needs` and repository rulesets/required reviewers are not modeled; `${{ ... }}` expressions such as `${{ vars.ROLE }}` are not evaluated (warned).
- Same-repository reusable workflow calls (`./.github/workflows/...` and `$/.github/workflows/...`) are resolved up to 10 levels with cycle detection, including callee job environments and permission downgrades. A calling job must grant `id-token: write` (explicit caller job/workflow permission) and a callee's explicit `permissions` block can only maintain or downgrade it; if the callee has no explicit permissions block it inherits the caller grant. Cross-repository calls (`owner/repo/.github/workflows/x.yml@ref`) are not resolved and produce a warning. Reusable workflows are also still parsed as standalone files with their own `workflow_call` trigger, which contributes an over-approximate `repo:OWNER/REPO:*` subject; inputs/`with:` values and `if:` conditions are not evaluated.
- Baseline matching (`--baseline`) compares the deterministic finding ID (`TG-00N-<hash of rule + finding key>`). If a policy statement index, role ARN/workflow/job or other key ingredient changes, the finding gets a new ID and is treated as new; baseline files must be `trustgate.report/v1` JSON. Baseline marking affects TrustGate's own exit code/output, not GitHub code-scanning alert state; SARIF carries stable `partialFingerprints` (`trustgateFindingId`, `trustgateFindingKey`) for downstream deduplication.
- Policy profiles only remap severities and drop `TG-004`/`TG-009` in `permissive`; they do not add organization-specific policy. `--changed-only` is a local git diff filter: it needs a git work tree, does not evaluate PR diffs against a base branch for you (pass `--since origin/main`), and is independent of `--baseline`.
- `TG-004` (unused `id-token: write`) recognizes AWS role-assumption steps and GCP (`google-github-actions/auth`) / Azure (`azure/login`) login steps. A job that requests `id-token: write` only for other non-AWS OIDC consumers (for example keyless signing or attestations) is still reported as `TG-004`; this is a known false-positive class for non-AWS OIDC use.
- AWS managed policies are treated as opaque except for known names (`AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess`) unless their default version document was captured in an AWS import snapshot or IaC.
- GCP `TG-011` analysis is a conservative lexical CEL check for `assertion.sub` comparisons (`==`, `!=`, `startsWith`, `contains`, `endsWith`, `matches`); other CEL functions (`in`, `exists`, `size`, variables) are not evaluated and an unrecognized condition that never mentions `assertion.sub` is reported as unconstrained. Azure `TG-012` validates issuer, audience and subject shape for GitHub subjects; it does not check Azure RBAC roles. `TG-013` only recognizes `google-github-actions/auth` and `azure/login` steps (including via same-repository reusable workflows); custom scripts that exchange OIDC tokens manually are not detected.
- Account resolution uses context, workflow ARNs or OIDC provider ARNs; a role with none of those has an unknown account and cross-account checks are skipped for it.
- Non-GitHub OIDC providers, `NotAction`/`NotResource` and negated conditions are not modeled as allow paths; findings are reachability leads, not an IAM policy simulator.

**Planned**

- Cross-repository reusable workflow resolution (ref/SHA pinned), workflow input/expression evaluation and `workflow_call` subject refinement.
- GitLab CI and Vault JWT auth providers; GCP/Azure live read-only inventory.
- SCP/permission-boundary reasoning and privilege-escalation paths.
- OPA/Rego policy pack, autofix pull requests with signed evidence, policy packs (SLSA, golden paths).
- Additional Terraform/CloudFormation coverage (`.tf.json`, modules, more intrinsics and computed attributes).

See [CHANGELOG.md](CHANGELOG.md).

---

## Agent Security Stack

TrustGate is the **CI-to-cloud identity trust** layer of a seven-project open-source stack for securing AI agents and MCP:

| Layer | Project | Purpose |
|---|---|---|
| Prevent | [preflight](https://github.com/Amirhosseing/preflight) | Runtime-aware configuration preflight for self-hosted security stacks |
| Prevent | [agent-preflight](https://github.com/Amirhosseing/agent-preflight) | Offline, zero-execution preflight for AI coding agents and MCP configuration |
| **Prevent (CI→cloud identity)** | **[trustgate](https://github.com/Amirhosseing/trustgate)** | **Map CI workflow OIDC trust into AWS roles, find privilege paths and generate least-privilege fixes** |
| Detect | [preflight-detect](https://github.com/Amirhosseing/preflight-detect) | Testable detections, fixture replay and SIEM conversion for agent/MCP telemetry |
| Map identity | [agent-identity-graph](https://github.com/Amirhosseing/agent-identity-graph) | Blast-radius paths from agents to credentials, roles and resources |
| Respond | [agentir](https://github.com/Amirhosseing/agentir) | Offline DFIR, evidence vault and timeline reconstruction for coding agents |
| External ASM | [mcpmap](https://github.com/Amirhosseing/mcpmap) | Authorized, passive-first discovery of external MCP, A2A and OAuth endpoints |

Portfolio hub: [@Amirhosseing](https://github.com/Amirhosseing)

---

## Contributing & security

Contributions are welcome: additional OIDC providers, Terraform/CloudFormation coverage, checks with positive and benign tests, SARIF/Markdown improvements and docs. Read [CONTRIBUTING.md](CONTRIBUTING.md) first.

For vulnerability reports, follow [SECURITY.md](SECURITY.md) and include a reproduction with synthetic files only. Never include real workflow secrets, cloud account data or credentials in issues, fixtures or pull requests.

## License

Apache-2.0. See [LICENSE](LICENSE).
