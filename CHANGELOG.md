# Changelog

All notable changes to TrustGate are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Repository CODEOWNERS, issue/PR templates and CITATION.cff.

### Fixed

- `TG-004` no longer reports jobs that use `id-token: write` for signing, build attestations, GitHub Pages or trusted publishing. `trustgate fix` no longer calls those jobs, or jobs with a GCP or Azure login, unused.

### Planned

- Cross-repository reusable workflow resolution (ref/SHA pinned) and workflow input/expression evaluation.
- GitLab CI and Vault JWT auth providers; live read-only GCP/Azure inventory.
- SCP and permission-boundary reasoning, broader privilege-escalation paths.
- OPA/Rego policy pack, autofix pull requests with signed evidence, policy packs (SLSA, golden paths).
- Wider Terraform/CloudFormation coverage (`.tf.json`, modules, computed attributes, more intrinsics).

## [0.3.0] - 2026-12-27

### Added

- **Built-in policy profiles** (`scan --profile permissive|balanced|strict`): profiles remap finding severities (and `permissive` drops low-signal `TG-004`/`TG-009`) without changing which checks run or deterministic finding IDs, so `--baseline` keeps matching. `balanced` equals the default; `strict` raises medium/low findings and escalates audience (`TG-002`), unprotected-environment (`TG-008`), GCP provider (`TG-011`) and chain/admin (`TG-006`/`TG-010`) findings to high/critical. `--fail-on` applies after the profile; the JSON report records `"profile"` (omitted by default) and text/Markdown reports show it. Unknown profile names exit 1. `doctor` is unaffected. See the profile table in the README and `docs/checks.md`.
- **Changed-only scans** (`scan --changed-only [--since REF]`): local-git filtering that keeps only findings whose workflow or IaC source file (Terraform/CloudFormation, GCP/Azure provider files, imported AWS snapshot roles) changed, including staged and untracked files (`git diff --name-only --relative`, `git ls-files --others --exclude-standard`); findings without a file are kept. Requires the scan root inside a git work tree (nested directories allowed, paths relative to the root); rejects bare repositories, filesystem roots, refs starting with `-`, refs with control characters/whitespace and unknown refs; `--since` without `--changed-only` is an error. The report adds `changed_only: {since, files, dropped_findings}`; text/Markdown show a changed-only line/row. Tested against real temporary git repositories.
- **GCP Workload Identity Federation provider checks**: the Terraform parser now extracts `google_iam_workload_identity_pool`, `google_iam_workload_identity_pool_provider` (`attribute_condition`, `attribute_mapping`, `oidc.allowed_audiences`, `issuer_uri`), `google_service_account` and `google_service_account_iam_member`/`_binding` (`roles/iam.workloadIdentityUser`). New `TG-011` (high; medium when the condition cannot be evaluated offline) flags providers for GitHub's issuer with a missing condition, no/negated `assertion.sub` comparison, or wildcard/prefix/`contains`/regex sub matches.
- **Azure federated credential checks**: the Terraform parser now extracts `azurerm_user_assigned_identity`, `azurerm_federated_identity_credential` (`issuer`, `subject`, `audience`/`audiences`) and `azurerm_role_assignment`. New `TG-012` (high) flags federated credentials with a wrong/empty issuer or audience, or an empty, wildcard, repo-only, `pull_request` or unknown-claim subject; role assignments on the same identity are listed as evidence.
- **Cross-provider pull-request reachability (`TG-013`)**: GitHub workflows using `google-github-actions/auth` or `azure/login` (including via same-repository reusable workflows) with `id-token: write` on `pull_request`/`pull_request_target` triggers are matched against GCP provider conditions and Azure federated credentials that accept the `pull_request` subject — critical for `pull_request_target`, high for `pull_request`. `TG-004` no longer flags jobs that use a recognized GCP/Azure login step. Findings for `TG-011` … `TG-013` carry an additive `provider` field (`gcp` or `azure`; omitted for AWS findings).
- **Read-only AWS IAM import** (`trustgate collect aws --region R [--profile P] [--endpoint URL] [--output FILE]`): stdlib-only AWS SigV4 signer and IAM Query API client (no new dependencies) calling only `ListRoles`, `GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `GetPolicy`, `GetPolicyVersion`, `ListOpenIDConnectProviders` and `GetOpenIDConnectProvider` with form-encoded POST requests, bounded pagination (20 pages per list call), 8 MiB response cap and 20-second timeouts. Credentials are read only from `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`/`AWS_REGION`; `--profile` is informational; secrets are never written to snapshots, errors or logs. Output is a `trustgate.aws-import/v1` snapshot (new schema `schemas/trustgate.aws-import.v1.schema.json`).
- **Scan integration**: `scan --aws-import FILE` merges snapshot roles (source `aws-import: <role>`) with Terraform/CloudFormation roles, so live IAM roles and policy documents participate in every check offline.
- **Drift detection** (`trustgate drift --baseline report.json --import snapshot.json | --live [--out text|json]`): compares a `trustgate.report/v1` baseline report with an AWS snapshot and reports added/removed/changed roles, trust policies and permission policies (`trustgate.drift/v1`, schema `schemas/trustgate.drift.v1.schema.json`; exit 2 on drift, 0 when clean, 1 on error). `scan --embed-model` embeds the normalized model in a baseline report so trust/policy documents can be compared statement by statement; without it only role existence and policy names/attachments are compared. Roles with an `<unknown-account>` placeholder in the baseline match imported roles by name. `--live` performs the same read-only collection as `collect aws`.
- **Examples and fixtures**: `examples/gcp-azure-federation` (GCP WIF + Azure federated credential + `pull_request_target` workflow; 4 findings), `examples/aws-import` (synthetic snapshot, Terraform baseline and embedded-model baseline report for offline drift: 2 added, 2 removed, 2 changed), and schema-validated drift example `schemas/examples/aws-import/trustgate.drift.v1.json`.
- **GitHub Action inputs**: `profile`, `changed-only`, `since` and `aws-import` forwarded to `scan`.
- **Tests**: SigV4 unit tests (credential scope, signed headers, payload sensitivity, determinism), `httptest`-based IAM client tests (pagination, page cap, error handling, no credential leakage in snapshots or errors), offline CLI tests for `collect aws`, `scan --aws-import`, `drift --import/--live`, `--profile` and `--changed-only` (real temporary git repositories), provider check tests (positive/benign/PR reachability), Terraform federation parser tests, profile tests, schema validation for the new fields/schemas and a `--changed-only` scan test. `go test ./...` remains fully offline.
- **Docs**: README sections for policy profiles, changed-only scans, read-only AWS import and drift, examples and limits/roadmap; `docs/checks.md` entries for `TG-011` … `TG-013`, profiles and changed-only; `docs/architecture.md`, `docs/threat-model.md`, `docs/context.md`, `docs/benchmark.md` and `docs/comparison.md`; SECURITY and CONTRIBUTING updated for the new in-scope surfaces; `schemas/README.md` covers all three schemas.

### Changed

- **Distribution packaging**: added a Homebrew formula (`Formula/trustgate.rb`), a Scoop bucket manifest (`bucket/trustgate.json`) and a winget singleton manifest (`packaging/winget/Amirhosseing.TrustGate.yaml`) for v0.2.1, plus `scripts/update_packaging.py` to refresh versions, URLs and SHA-256 hashes from `checksums.txt`. After publishing a release, the release workflow commits refreshed manifests back to `main`; winget catalog submission remains manual.
- `trustgate checks`, `doctor`, SARIF rule metadata and docs now cover 13 rules (`doctor` reports `13/13` with 14 findings on its extended GCP/Azure fixture; benign fixture still 0 findings).
- JSON report schema `trustgate.report/v1` gained additive optional fields: top-level `profile`, `changed_only` (`since`, `files`, `dropped_findings`), `model` (only with `--embed-model`) and `findings[].provider`; existing fields and defaults are unchanged.
- CI examples demo scans the new `gcp-azure-federation` example, checks profile remapping (IDs unchanged, severities remapped, `TG-004` dropped by `permissive`) and exercises offline `drift` on the `aws-import` fixture; doctor step name and assertions updated to 13/13.
- Version bumped to `0.3.0` (`internal/version`, `scripts/build-release.sh` fallback, README examples, Action examples, `docs/architecture.md`).

### Fixed

- `TG-004` no longer reports jobs that grant `id-token: write` for a recognized GCP (`google-github-actions/auth`) or Azure (`azure/login`) OIDC login step; previously such jobs would have been flagged as unused id-token grants once provider logins were tracked.

### Known limitations in 0.3.0

- GCP `TG-011` is a conservative lexical CEL check over `assertion.sub` comparisons; CEL functions other than `==`, `!=`, `startsWith`, `contains`, `endsWith` and `matches` (for example `in`, `exists`) are not evaluated and a condition that never mentions `assertion.sub` is reported as unconstrained. Azure `TG-012` validates issuer, audience and subject shape only (no Azure RBAC semantics). `TG-013` recognizes only `google-github-actions/auth` and `azure/login` steps; manual token-exchange scripts are not detected.
- `collect aws`/`drift --live` cover AWS IAM only (roles, trust policies, inline/attached policy default versions, OIDC providers), use environment credentials only (no shared config/SSO/instance metadata) and never call GCP or Azure APIs. Live collection requires credentials and network access and has been exercised only against local `httptest` servers in tests.
- `--changed-only` is a local git diff filter and does not replace `--baseline`; in a repository without commits it diffs against the empty tree.
- Built-in profiles remap severities only; they do not add organization-specific policy.

## [0.2.1] - 2026-12-26

### Added

- **Release SBOMs**: every release archive now has a CycloneDX 1.5 JSON SBOM (`trustgate_<version>_<os>_<arch>.cdx.json`) generated by `scripts/make-sbom.py` (stdlib only), listing each regular file member with SHA-256, size and archive-relative path.
- **Signed releases and verification**: release workflow signs every archive, SBOM and `checksums.txt` with keyless cosign (`*.sigstore.json` bundles), attests build provenance for all of them, and verifies provenance (`gh attestation verify`) and signatures (`cosign verify-blob`) before publishing. `checksums.txt` now covers archives and SBOMs. Verification commands are in the README ("Verifying releases").
- **JSON Schema for reports**: published [`schemas/trustgate.report.v1.schema.json`](schemas/trustgate.report.v1.schema.json) (JSON Schema draft 2020-12) for the `trustgate.report/v1` scan report, with schema documentation, deterministic example reports and a stdlib-only validator (`internal/schemacheck`) exercised by `go test ./...`.
- **CodeQL and OpenSSF Scorecard workflows**: both run on push, pull requests/schedule and workflow dispatch with SHA-pinned actions (`github/codeql-action` v3, `ossf/scorecard-action` v2.6.0).
- **CI reliability**: CI concurrency group with `cancel-in-progress`, per-job timeouts (20 minutes for tests, 30 for the examples demo), and the macOS test job pinned to `macos-15-intel`.

### Fixed

- `fix(model)`: principal maps containing an exact `"*"` value (`{"AWS":"*"}`, `{"Federated":"*"}`, service and canonical-user forms) are now treated as wildcard principals, matching IAM semantics and the bare `"Principal":"*"` form. Previously a wide-open `sts:AssumeRoleWithWebIdentity` trust policy in map form produced zero OIDC findings; it is now reported by `TG-001`/`TG-002`. Regression tests cover AWS/Federated map forms and a non-wildcard control.

### Changed

- Version bumped to `0.2.1` (`internal/version`, release script fallback, docs and Action examples).
- Release workflow now runs SBOM generation, signing and verification before publishing; docs, SECURITY and CONTRIBUTING describe the new assets and checks.

## [0.2.0] - 2026-12-22

### Added

- **Terraform evaluation upgrades**: resolves top-level `variable` defaults and `locals` blocks across files, including `var.x`, `local.y`, chained locals and string interpolation, inside trust policies, identity policies and `data.aws_iam_policy_document`. Evaluated with the existing pure cty context (`jsonencode` only); unresolved variables/locals or unsupported expressions remain unresolved and fail closed with warnings/`TrustError`.
- **CloudFormation `Fn::Sub`**: evaluated at the top level of IAM policy documents and recursively inside policy values for string and `[template, mapping]` forms. Resolves template parameter defaults, mapping values, `${Resource}` refs, common `${Resource.Attr}` values (IAM role `Arn`, S3 bucket `Arn`/`DomainName`), the `${!Literal}` escape, and deterministic `AWS::Partition`/`AWS::URLSuffix`; unresolved placeholders stay literal and emit a warning. YAML short-form intrinsics (`!Ref`, `!GetAtt`, `!Sub` and other tags) are converted to long-form maps, and `Ref` to template parameters resolves to defaults in role/policy references.
- **Same-repository reusable workflows**: `jobs.<id>.uses: ./.github/workflows/x.yml` (and GitHub's `$/...` same-repo form) are resolved so OIDC role assumptions in callee jobs are analyzed against the caller's triggers and subjects, including nested calls up to 10 levels with cycle detection. Callee job environments are preserved per assumption (`environment`, `source_workflow`, `source_job` fields on OIDC assumptions); caller must grant `id-token: write` and callee explicit permissions can only maintain or downgrade it. Cross-repository callees, missing files and recursive calls produce clear warnings. `TG-003` fork-PR findings now attribute to the calling workflow/job.
- **Baseline/diff mode**: `scan --baseline FILE` accepts a previous `trustgate.report/v1` JSON report. Existing findings (matched by deterministic finding ID) are marked `baseline: true` / `status: "existing"` and excluded from `--fail-on`, while new findings (`status: "new"`) determine the exit code. JSON summary adds backwards-compatible `new_findings`/`existing_findings` and an optional `baseline` object (`new`, `existing`, `baseline_total`); text output adds new/existing counts, `[NEW]`/`[BASELINE]` markers and a baseline line; Markdown notes new/baseline findings; invalid/missing baseline files exit 1.
- **SARIF fingerprints**: results include stable `partialFingerprints` (`trustgateFindingId` and `trustgateFindingKey`) derived from the deterministic finding ID/key, plus `baseline`/`status` properties when a baseline is applied.
- **GitHub Action**: new `baseline` input forwarded to `scan --baseline`; workflow/action references pinned to full commit SHAs (`actions/checkout`, `actions/setup-go`, `actions/upload-artifact`, `github/codeql-action/upload-sarif` in docs).
- **CI**: examples demo now exercises `--baseline` and asserts zero new findings on an unchanged example.
- **Tests**: parser tests for Terraform variables/locals/interpolation, CloudFormation `Fn::Sub` (JSON/YAML, mappings, nested values, resource attributes, short tags, unresolved placeholders), reusable workflow resolution (nested calls, permissions downgrade, environment propagation, cross-repo/missing/recursive warnings), end-to-end reusable-workflow `TG-003` finding, baseline package unit tests and CLI baseline/exit-code/SARIF fingerprint tests.

### Changed

- Report summary always includes `new_findings` and `existing_findings` (without a baseline every finding counts as new); existing report fields and schema remain backward compatible.
- Removed two unused helper functions in `internal/oidc` so `staticcheck ./...` passes cleanly.
- Version bumped to `0.2.0` (`internal/version`, release script fallback, docs and Action examples).

### Known limitations in 0.2.0

- Terraform variables without defaults, modules, computed resource attributes, `.tf.json` and functions other than `jsonencode` remain unresolved.
- CloudFormation pseudo parameters such as `AWS::AccountId`/`AWS::Region` and intrinsics other than `Ref`/`Fn::GetAtt`/`Fn::Sub` remain unresolved; synthesized role/bucket attributes use `<unknown-account>` for the account placeholder.
- Cross-repository reusable workflows are not resolved; workflow `with:` inputs and `${{ ... }}` expressions are not evaluated; `workflow_call` files are still analyzed standalone with an over-approximate `repo:*` subject.
- Baseline matching uses deterministic finding IDs, so key changes (for example statement reordering) surface as new findings; baseline state is TrustGate-local and does not dismiss GitHub code-scanning alerts.
- Built-in policy profiles and `--changed-only` remain planned.

## [0.1.0] - 2026-12-17

Initial alpha release.

### Added

- Offline Go CLI `trustgate` with `scan`, `explain`, `graph`, `fix`, `context`, `checks`, `doctor` and `version`.
- **Parsers**
  - GitHub Actions: `on` triggers (string/list/map forms), branch/tag filters, workflow/job permissions, environments, steps, `aws-actions/configure-aws-credentials`, `role-to-assume`, custom `audience`, shell `assume-role-with-web-identity` detection, reusable-workflow and unresolved-expression warnings.
  - Terraform HCL: `aws_iam_role` (trust policy via heredoc/`jsonencode`/`data.aws_iam_policy_document.json`), `aws_iam_role_policy`, `aws_iam_policy`, `aws_iam_role_policy_attachment`, `aws_iam_policy_attachment`, `aws_iam_role_policy_attachments_exclusive`, `managed_policy_arns`, common `data.aws_iam_policy_document` statements/principals/conditions, resource-reference resolution.
  - CloudFormation JSON/YAML: `AWS::IAM::Role` (trust, inline policies, managed ARNs), `AWS::IAM::Policy`, `AWS::IAM::RolePolicy`, `AWS::IAM::ManagedPolicy`; simple `Ref`/`GetAtt` role-list resolution; template auto-detection among YAML/JSON files.
- **OIDC model**: GitHub `sub` derivation for push branches/tags, `pull_request`/`pull_request_target`, environments, workflow_dispatch, schedule, release and reusable-workflow calls; `StringEquals`/`StringLike` (+ ignore-case, `ForAnyValue:`/`ForAllValues:`, `IfExists`) condition classification; wildcard match and exact glob intersection; audience checks; role/provider ARN parsing and account extraction.
- **Reachability graph**: account resolution from context/workflow ARN/OIDC provider ARN; workflow → job → subject → role → policy edges; role chaining via trust + identity `sts:AssumeRole` evidence; unresolved role references; Mermaid and JSON output.
- **10 checks** (`TG-001` … `TG-010`): wildcard `sub`, missing/misconfigured/wildcard `aud`, fork PR exposure, unused `id-token: write`, over-broad role policies, CI role chaining, cross-account trust, unprotected environments, stale branch trust, administrator policy attachment. Every finding has a deterministic ID, severity, message, evidence, explainable path and recommendation.
- **`explain`** command for any finding ID (or unique prefix).
- **Least-privilege `fix`** generator: unified trust-policy diffs that preserve non-GitHub statements, exact `StringEquals` subject + audience statements, wildcard notes, unknown-account notes, and job-level workflow permission guidance.
- **Reports**: text, JSON (`trustgate.report/v1`), SARIF 2.1.0 (rules, levels, security-severity, locations, fingerprints), Markdown and Mermaid.
- **Context evidence** (`trustgate.context/v1`): branch list, environment protection info, role accounts; local git branch fallback only when the scan root is the git top level; read-only `trustgate context --repo OWNER/REPO` fetcher using GitHub REST `GET` requests, `GITHUB_TOKEN`/`GH_TOKEN` support, bounded pagination and graceful degradation when environments are inaccessible.
- **Safety and hardening**: no network imports in scan/parse/analysis packages; no code execution from scanned files; file size limits (workflows 1 MiB, Terraform/CloudFormation 2 MiB); YAML alias-expansion node budget and depth limit; capped role-chain enumeration; 4 MiB/10-page GitHub API limits; no automatic edits.
- **Examples**: `fork-pr-admin`, `wildcard-sub`, `cross-account-chain` with context files, expected findings and README walkthroughs.
- **Doctor self-test**: synthetic fixtures triggering 10/10 checks (10 findings: 3 critical, 2 high, 3 medium, 2 low) and a benign fixture with 0 findings; no public network.
- **Tests** for OIDC matching/intersection, parsers (including malformed/unsupported constructs and alias-bomb resistance), scan context/API fetcher, checks (positive/negative/dynamic severities), fixes/diffs, report formats, scan pipeline and CLI exit codes/thresholds.
- **Packaging**: composite GitHub Action (`action.yml`), CI matrix (ubuntu/windows/macos) + offline examples demo asserting exact findings, release workflow with cross-platform archives and `checksums.txt`.
- **Docs**: README, `docs/checks.md`, `docs/context.md`, `docs/architecture.md`, `docs/threat-model.md`, CONTRIBUTING, SECURITY, CHANGELOG and license.

### Known limitations

- GitHub Actions + AWS IAM only; no GitLab/GCP/Azure/Vault.
- Offline IaC only; no live AWS import, state, modules, drift or SCP/boundary simulation.
- Terraform variables/locals/expressions and CloudFormation `Fn::Sub` policy documents are not evaluated; warnings or `TrustError` are emitted.
- Job `if:` conditions, path filters, repository rulesets and reusable-workflow callees are not modeled.
- Environment/branch checks need context evidence; otherwise skipped with warnings.
- AWS managed policies are opaque except a small known-name list.

[Unreleased]: https://github.com/Amirhosseing/trustgate/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Amirhosseing/trustgate/releases/tag/v0.2.1
[0.2.0]: https://github.com/Amirhosseing/trustgate/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/trustgate/releases/tag/v0.1.0
