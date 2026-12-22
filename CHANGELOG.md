# Changelog

All notable changes to TrustGate are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Release workflow now attests every archive and `checksums.txt` with GitHub build provenance (`actions/attest-build-provenance`, keyless OIDC); verify a downloaded archive with `gh attestation verify <archive> --repo Amirhosseing/trustgate` (applies to releases tagged after this change).

### Planned

- Built-in policy profiles and `--changed-only` git diff scan mode.
- Cross-repository reusable workflow resolution (ref/SHA pinned) and workflow input/expression evaluation.
- GitLab CI and GCP Workload Identity Federation / Azure federated credentials / Vault JWT auth providers.
- Live read-only AWS import and drift detection.
- SCP and permission-boundary reasoning, broader privilege-escalation paths.
- OPA/Rego policy pack, autofix pull requests with signed evidence, policy packs (SLSA, golden paths).
- Wider Terraform/CloudFormation coverage (`.tf.json`, modules, computed attributes, more intrinsics).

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

[Unreleased]: https://github.com/Amirhosseing/trustgate/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Amirhosseing/trustgate/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/trustgate/releases/tag/v0.1.0
