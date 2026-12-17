# Changelog

All notable changes to TrustGate are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- GitLab CI and GCP Workload Identity Federation / Azure federated credentials / Vault JWT auth providers.
- Live read-only AWS import and drift detection.
- SCP and permission-boundary reasoning, broader privilege-escalation paths.
- OPA/Rego policy pack, autofix pull requests with signed evidence, policy packs (SLSA, golden paths).
- Wider Terraform/CloudFormation coverage, reusable-workflow resolution, `.tf.json` parsing.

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

[Unreleased]: https://github.com/Amirhosseing/trustgate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Amirhosseing/trustgate/releases/tag/v0.1.0
