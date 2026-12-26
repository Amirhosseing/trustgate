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

TrustGate is an offline, read-only static analyzer for GitHub Actions → AWS OIDC trust. It parses your workflows, Terraform HCL and CloudFormation templates, joins them through the OIDC claims GitHub actually issues, and answers:

- Which workflow job can assume which AWS role, through which subject and audience?
- What can that role do, and can it chain into another role or account?
- Which trust-policy and workflow-permission changes make it least-privilege?

No AWS credentials, no GitHub token and no network access are required for `scan`, `explain`, `graph`, `fix` or `doctor`.

---

## What it does

| Capability | Details |
|---|---|
| **GitHub Actions parser** | `on` triggers, branch/tag filters, workflow/job `permissions`, `environment`, steps, `id-token: write`, `aws-actions/configure-aws-credentials`, `role-to-assume`, custom `audience`, `assume-role-with-web-identity` scripts; same-repository reusable workflow calls (`./.github/workflows/...` and `$/.github/workflows/...`) resolved with nested calls, permission downgrade checks and cycle detection; cross-repo callees warned |
| **Terraform HCL parser** | `aws_iam_role`, `jsonencode(...)`, heredocs, common `data.aws_iam_policy_document` blocks, `aws_iam_policy`, inline `aws_iam_role_policy`, role/policy attachments, managed policy ARNs, resource-reference resolution; top-level `variable` defaults and `locals` resolved across files, including `var.x`, `local.y` and string interpolation |
| **CloudFormation parser** | JSON and YAML templates with `AWS::IAM::Role`, `AWS::IAM::Policy`, `AWS::IAM::RolePolicy`, `AWS::IAM::ManagedPolicy`; `Ref`/`Fn::GetAtt` resolution plus `Fn::Sub` (string or `[template, mapping]`, parameter defaults, resource refs/common attributes, `${!Literal}` escape) in policy documents, including YAML `!Sub`/`!Ref`/`!GetAtt` short forms |
| **OIDC claim model** | GitHub `sub` formats (`ref:refs/heads/...`, `tags`, `environment`, `pull_request`), `aud`, condition operators (`StringEquals`, `StringLike`, ignore-case and `ForAnyValue`/`ForAllValues`/`IfExists` forms), wildcard-aware matching and glob intersection |
| **Reachability graph** | repository → workflow → job → subject → role → policy, plus role → role `sts:AssumeRole` chains; Mermaid or JSON output |
| **10 identity checks** | `TG-001` … `TG-010` (see [docs/checks.md](docs/checks.md)) with evidence and an explainable path for every finding |
| **Least-privilege fixes** | Per-role unified diff of the trust policy (preserving non-GitHub statements) and job-level `id-token: write` permission guidance; review-only, never edits files |
| **Reports** | Text, JSON (`trustgate.report/v1`), SARIF 2.1.0 with stable `partialFingerprints`, Markdown, Mermaid; `--baseline` diff marks existing findings and fails only on new ones |
| **Optional evidence context** | Read-only `context` command fetches branches and environment protection rules via the GitHub API; `context.json` can also be written by hand |
| **GitHub Action** | Composite action in [`action.yml`](action.yml) with SARIF output for code scanning |

Findings are static identity-reachability leads, not proof of exploitability: TrustGate does not call AWS, does not evaluate SCPs or permission boundaries, and does not replace zizmor, Scorecard or a cloud CSPM. See [Limits and roadmap](#limits-and-roadmap).

---

## Quick start

Requires Go **1.27.5+**. The only direct dependencies are HashiCorp HCL and `yaml.v3`.

```sh
# Build from source
git clone https://github.com/Amirhosseing/trustgate.git
cd trustgate
go build -o bin/trustgate ./cmd/trustgate

# Offline self-test: all 10 checks on synthetic fixtures + a benign fixture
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

Replace `<archive>` with the downloaded file (for example `trustgate_0.2.1_linux_amd64.tar.gz`) and `<tag>` with the release tag (for example `v0.2.1`). The same commands verify the SBOM (`trustgate_0.2.1_linux_amd64.cdx.json`) and `checksums.txt` with their own `.sigstore.json` bundles. `gh attestation verify` requires the GitHub CLI; `cosign` v2.2+ or v3 is required. These protections are active now: the release workflow generates the SBOMs, attests provenance, signs every asset, and verifies provenance and signatures before publishing. [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/trustgate) and [CodeQL](https://github.com/Amirhosseing/trustgate/actions/workflows/codeql.yml) also run in CI.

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
trustgate checks [--json]             List TG-001 .. TG-010
trustgate doctor                      Offline self-test (all 10 checks, synthetic fixtures, no network)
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

Exit codes: `0` success or no new finding at/above `--fail-on`, `1` error (including an unreadable/invalid baseline), `2` new findings at/above threshold. Flags may appear before or after the path.

JSON reports use schema `trustgate.report/v1`, described by the published JSON Schema [`schemas/trustgate.report.v1.schema.json`](schemas/trustgate.report.v1.schema.json) (see [`schemas/README.md`](schemas/README.md)); `go test ./...` validates real example reports against it. Context files use `trustgate.context/v1`. Finding IDs are deterministic (`TG-00N-<8 hex>` from the rule and finding key) and are the baseline match key. Summary counts include `new_findings` and `existing_findings`; with `--baseline` the report also carries a `baseline` object (`new`, `existing`, `baseline_total`). All additions are backward compatible; existing fields keep their meaning.

### Example output

```text
TrustGate 0.2.1 — CI-to-cloud identity trust audit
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

Full trigger logic, evidence, false-positive notes and recommendations are in [docs/checks.md](docs/checks.md).

---

## Examples

Three intentionally vulnerable, self-contained examples live in [`examples/`](examples/):

| Example | Scenario | Expected findings |
|---|---|---|
| [`fork-pr-admin`](examples/fork-pr-admin/) | `pull_request_target` + `id-token: write` can assume an administrator role trusted for `pull_request` | `TG-003` critical, `TG-010` critical |
| [`wildcard-sub`](examples/wildcard-sub/) | Push deploy with `StringLike repo:acme/payments:*`, missing `aud`, `s3:*`, unused `id-token` job, unprotected `prod` environment | `TG-001` high, `TG-002` medium, `TG-004` low, `TG-005` medium, `TG-008` high |
| [`cross-account-chain`](examples/cross-account-chain/) | CI role in account `111122223333` assumes `prod-admin` in `222233334444` with `AdministratorAccess` | `TG-006` critical, `TG-007` medium, `TG-010` high |

Every example includes its own `context.json`, expected-findings README and a fix/graph walkthrough. CI asserts these exact counts on every push.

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
        uses: Amirhosseing/trustgate@v0.2.1
        with:
          path: .
          out: sarif
          output: trustgate.sarif
          fail-on: high
          # repo: ${{ github.repository }}
          # context: context.json
          # baseline: previous-trustgate-report.json

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@107d1bed955603d0450c957e04541fd3660ec063 # v3
        with:
          sarif_file: trustgate.sarif
```

The composite action sets up Go, builds TrustGate from the tagged action source, and runs an offline scan in your workspace. It does not need cloud credentials. If you want `TG-008`/`TG-009`, generate `context.json` in an earlier step with `GITHUB_TOKEN` and pass `context:`.

---

## What TrustGate does not replace

- **zizmor / actionlint / Scorecard** — workflow hygiene, injection and supply-chain linters. TrustGate consumes workflow permissions and OIDC steps but focuses on the identity path into cloud IAM.
- **AWS IAM Access Analyzer / CSPM** — TrustGate models only a subset of AWS policy semantics needed for reachability. It does not simulate SCPs, permission boundaries, session policies, resource policies or conditions other than OIDC `sub`/`aud`.
- **Runtime / live cloud inventory** — no AWS API calls, no drift detection yet. Terraform/CloudFormation files are the source of truth.
- **Exploit verification** — findings are static reachability leads to review with the account owner. No tokens are requested and no cloud API is called.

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
                         TG-001 … TG-010 findings (path + evidence)
                                      │
             ┌────────────────────────┼────────────────────────┐
             ▼                        ▼                        ▼
      fix generator            text/JSON/SARIF/MD         Mermaid graph
  trust-policy diff +          reports + explain
  permissions guidance
```

Repository layout:

```text
trustgate/
├── cmd/trustgate/                 # CLI, flags, exit codes
├── internal/
│   ├── model/                     # normalized facts + IAM policy parser
│   ├── parse/github/              # GitHub Actions workflows
│   ├── parse/terraform/           # HCL + data.aws_iam_policy_document subset
│   ├── parse/cloudformation/      # JSON/YAML IAM templates
│   ├── oidc/                      # claims, operators, glob matching, subjects
│   ├── graph/                     # reachability, account resolution, role chains
│   ├── checks/                    # TG-001 .. TG-010 + finding metadata
│   ├── fix/                       # least-privilege generator + unified diff
│   ├── report/                    # text, JSON, SARIF, Markdown, Mermaid
│   ├── baseline/                  # previous-report baseline matching and marking
│   ├── scancontext/               # context file + read-only GitHub context fetcher
│   ├── scan/                      # offline pipeline orchestration
│   ├── selftest/                  # doctor fixtures
│   ├── schemacheck/               # stdlib JSON Schema validator + report tests
│   └── version/
├── examples/                      # fork-pr-admin, wildcard-sub, cross-account-chain
├── schemas/                       # trustgate.report/v1 JSON Schema + example reports
├── docs/                          # checks, context, architecture, threat model
├── action.yml
├── scripts/
│   ├── build-release.sh
│   └── make-sbom.py               # CycloneDX 1.5 SBOM generator (stdlib only)
```

More detail in [docs/architecture.md](docs/architecture.md) and the parser/CI trust assumptions in [docs/threat-model.md](docs/threat-model.md).

---

## Limits and roadmap

**Current limits (v0.2.1)**

- GitHub Actions and AWS IAM (GitHub OIDC provider) only. GitLab CI, GCP Workload Identity Federation, Azure federated credentials and Vault JWT auth are not implemented.
- Offline IaC only: Terraform `.tf` and CloudFormation; no live AWS import, no drift detection, no Terraform state, no modules and no `.tf.json`.
- Terraform evaluation resolves top-level `variable` defaults and `locals` blocks across files, `var.x`/`local.y` references and string interpolation inside trust/identity policies and `data.aws_iam_policy_document`. Expressions that depend on resources, unknown variables (no default), modules or Terraform functions other than `jsonencode` remain unresolved and fail closed with warnings/`TrustError`; variables without defaults are not guessed. Locals are evaluated iteratively and unresolved ones are omitted.
- CloudFormation `Fn::Sub` is evaluated inside IAM policy documents for string and `[template, mapping]` forms, parameter defaults, mapping values, `${Resource}`/common `${Resource.Attr}` values (IAM role `Arn`, S3 bucket `Arn`/`DomainName`, with `<unknown-account>` as the account placeholder), the `${!Literal}` escape and deterministic `AWS::Partition`/`AWS::URLSuffix`. `AWS::AccountId`, `AWS::Region`, stack pseudo parameters and other intrinsics (`Fn::Join`, `Fn::FindInMap`, `Fn::If`, etc.) are not resolved; unresolved placeholders stay literal and are warned about. YAML short forms `!Ref`, `!GetAtt`, `!Sub` and other tags are normalized to long-form intrinsics. Role ARNs synthesized from `${Role.Arn}` therefore keep TrustGate's unknown-account convention and do not provide cross-account evidence; use context `role_accounts` when needed.
- GitHub Actions job `if:` conditions, path filters, `needs` and repository rulesets/required reviewers are not modeled; `${{ ... }}` expressions such as `${{ vars.ROLE }}` are not evaluated (warned).
- Same-repository reusable workflow calls (`./.github/workflows/...` and `$/.github/workflows/...`) are resolved up to 10 levels with cycle detection, including callee job environments and permission downgrades. A calling job must grant `id-token: write` (explicit caller job/workflow permission) and a callee's explicit `permissions` block can only maintain or downgrade it; if the callee has no explicit permissions block it inherits the caller grant. Cross-repository calls (`owner/repo/.github/workflows/x.yml@ref`) are not resolved and produce a warning. Reusable workflows are also still parsed as standalone files with their own `workflow_call` trigger, which contributes an over-approximate `repo:OWNER/REPO:*` subject; inputs/`with:` values and `if:` conditions are not evaluated.
- Baseline matching (`--baseline`) compares the deterministic finding ID (`TG-00N-<hash of rule + finding key>`). If a policy statement index, role ARN/workflow/job or other key ingredient changes, the finding gets a new ID and is treated as new; baseline files must be `trustgate.report/v1` JSON. Baseline marking affects TrustGate's own exit code/output, not GitHub code-scanning alert state; SARIF carries stable `partialFingerprints` (`trustgateFindingId`, `trustgateFindingKey`) for downstream deduplication.
- Built-in policy profiles and a `--changed-only` git diff mode are not implemented yet (see Planned).
- AWS managed policies are treated as opaque except for known names (`AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess`).
- Account resolution uses context, workflow ARNs or OIDC provider ARNs; a role with none of those has an unknown account and cross-account checks are skipped for it.
- Non-GitHub OIDC providers, `NotAction`/`NotResource` and negated conditions are not modeled as allow paths; findings are reachability leads, not an IAM policy simulator.

**Planned**

- Built-in policy profiles (for example strict CI-to-cloud packs) and a `--changed-only` git diff scan mode.
- Cross-repository reusable workflow resolution (ref/SHA pinned), workflow input/expression evaluation and `workflow_call` subject refinement.
- GitLab CI and GCP/Azure/Vault OIDC providers.
- Live read-only AWS import and drift detection.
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
