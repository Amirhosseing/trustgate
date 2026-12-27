# Architecture

TrustGate is a pure-Go offline analyzer. Parsers produce a normalized facts model; the graph, checks, fixes and reports are pure functions over that model and optional context evidence.

```text
inputs (local files)                  optional evidence / snapshots
────────────────────                  ───────────────────────────
.github/workflows/*.yml               --context context.json
**/*.tf                               or `trustgate context` (separate command)
**/*.json|*.yaml|*.yml (CFN)          --aws-import aws-import.json
                                      (from `trustgate collect aws`, separate command)
        │                                      │
        ▼                                      ▼
 internal/parse/{github,terraform,cloudformation}
        │
        ▼
 internal/model  (Repository, Workflow/Job/Triggers/Steps/OIDCAssumption/CloudLogin,
                  Role/Trust/PolicyAttachment, IAM PolicyDocument,
                  GCPWorkloadProvider/Binding, AzureIdentity/FederatedCredential)
        │
        ▼
 internal/graph  (account resolution, reachability edges, assume-role edges,
                  serializable graph)
        │
        ├──────────────► internal/checks (TG-001 … TG-013 + policy profiles)
        │                       │
        ├──────────────► internal/fix    (trust policy diff + permissions guidance)
        │
        ▼
 internal/report (text, JSON trustgate.report/v1, SARIF 2.1.0, Markdown, Mermaid)
        │
        ├── profile remap + --changed-only git filter (internal/scan)
        ▼
 cmd/trustgate (scan, explain, graph, fix, context, collect aws, drift, checks, doctor, version)
```

`internal/scan` wires the pipeline for the CLI and `doctor`.

Side path for drift (explicit, read-only, separate from `scan`):

```text
AWS IAM (List*/Get*, SigV4, env creds) ──► internal/awsimport ──► trustgate.aws-import/v1 JSON
                                                                      │
baseline trustgate.report/v1 JSON (--embed-model) ────────────────► internal/drift ──► trustgate.drift/v1
```

## Packages

| Package | Responsibility |
|---|---|
| `internal/model` | Data structures for repositories, workflows/jobs/steps, triggers, permissions, roles, policy attachments, OIDC assumptions, GCP/Azure logins; GCP WIF and Azure federated identity facts (`providers.go`); IAM policy JSON parser accepting single-object or array `Statement`, scalar-or-list `Action`/`Resource`/`Principal`, and case-insensitive principal keys |
| `internal/parse/github` | YAML parsing through `yaml.Node` so keys like unquoted `on` are not coerced to booleans; triggers, permissions, environment, steps; OIDC detection for `aws-actions/configure-aws-credentials`, any step with `with.role-to-assume`, and shell `assume-role-with-web-identity` with a literal role ARN in `env` (`AWS_ROLE_ARN`, `ROLE_ARN`, `ROLE`) or script. GCP/Azure login detection (`google-github-actions/auth`, `azure/login`) into `CloudLogin` facts. Non-literal ARNs (`${{ ... }}`) produce warnings instead of guessed values. Same-repository reusable workflow calls (`./`, `$/`) are expanded into the calling job's OIDC usage and cloud logins with nested-call depth limit, cycle detection, callee environments and caller/callee permission downgrade semantics; cross-repo/unknown/recursive calls warn |
| `internal/parse/terraform` | HCL parsing with `hclsyntax`; evaluates literals, `jsonencode()` (via cty JSON), heredocs, top-level `variable` defaults, iterative `locals` resolution across files (`var.x`, `local.y`, interpolation) and `data.aws_iam_policy_document` subsets (`statement`, `principals`, `condition`). Resolves `aws_iam_role.<name>.(id|name|arn)`, `aws_iam_policy.<name>.arn` references and role/policy attachments. Also extracts GCP WIF (`google_iam_workload_identity_pool`, `google_iam_workload_identity_pool_provider` with `attribute_condition`/`attribute_mapping`/`oidc` block, `google_service_account`, `google_service_account_iam_member`/`_binding`) and Azure (`azurerm_user_assigned_identity`, `azurerm_federated_identity_credential`, `azurerm_role_assignment`) resources via `ParseFacts`; `ParseDir` remains the roles-only wrapper. Unresolvable names/expressions fall back to the resource label with a warning or produce `TrustError`; only `jsonencode` is registered as a function |
| `internal/parse/cloudformation` | Detects templates with IAM resources among `.json`, `.yaml`, `.yml`, `.template` files (2 MiB limit); parses roles, inline policies, standalone `AWS::IAM::Policy`/`RolePolicy` and `ManagedPolicy`; resolves simple `Ref`/`Fn::GetAtt` values (including parameter defaults for `Ref`) and evaluates `Fn::Sub` in policy documents with parameter defaults, explicit mappings, resource refs, common resource attributes, `${!Literal}` escape and deterministic pseudo parameters. YAML short-form intrinsics are converted to long-form maps. Unresolved placeholders stay literal with a warning; unsupported intrinsics produce a `TrustError` and warning |
| `internal/oidc` | Claim/condition normalization, wildcard match, wildcard pattern intersection, role/provider ARN parsing, account extraction, subject pattern derivation from triggers and environments |
| `internal/graph` | Account resolution, workflow → job → subject → role trust matching, assume-role edge discovery (trust + identity-policy evidence), serializable graph nodes/edges |
| `internal/checks` | `TG-001` … `TG-013`, rule metadata, dynamic severity rules, built-in policy profiles (`profile.go`), GCP/Azure federated identity analysis (`federation.go`), deterministic finding IDs and ordering |
| `internal/fix` | Least-privilege trust-policy generation, unified diff (LCS-based), workflow permission plan, Markdown/JSON rendering |
| `internal/report` | `ScanReport` assembly (additive `profile`, `changed_only`, `model` fields) and renderers for text, JSON, SARIF 2.1.0, Markdown and Mermaid; SARIF carries stable `partialFingerprints` |
| `internal/baseline` | Loads a previous `trustgate.report/v1` JSON report, matches findings by deterministic ID, marks `baseline`/`status` and updates new/existing summary counts |
| `internal/awsimport` | `trustgate.aws-import/v1` snapshot model and conversion into normalized roles; stdlib-only SigV4 signer and read-only IAM Query API client (`List*`/`Get*`, bounded pagination, timeouts, environment credentials only) |
| `internal/drift` | Compares a baseline report (with optional embedded model) against an AWS snapshot and renders `trustgate.drift/v1` added/removed/changed roles, trust policies and permission policies |
| `internal/scancontext` | Context JSON loading/merging, safe repository inference, local git branch discovery, read-only GitHub API context fetcher |
| `internal/scan` | End-to-end offline pipeline; `--changed-only` git diff filter (`changed.go`) with ref validation and repository-root guards |
| `internal/selftest` | Synthetic fixtures for `doctor` (7 AWS roles + GCP/Azure federation resources / 4 workflows triggering all 13 rules with 14 findings, plus a zero-finding benign fixture) |
| `internal/version` | Build-time version metadata overridden by release ldflags |

## OIDC subject derivation

For a repository `OWNER/REPO`, a job's possible `sub` patterns are derived from workflow triggers:

| Trigger | Job without environment | Job with environment `NAME` |
|---|---|---|
| `push` with branches/tags filters | `repo:O/R:ref:refs/heads/<branch>` and/or `repo:O/R:ref:refs/tags/<tag>` (each filter entry kept as a pattern; negations skipped) | `repo:O/R:environment:<NAME>` |
| `push` with no branch/tag filters | `ref:refs/heads/*` and `ref:refs/tags/*` | `repo:O/R:environment:<NAME>` |
| `pull_request`, `pull_request_target` | `repo:O/R:pull_request` | `repo:O/R:environment:<NAME>` |
| `workflow_dispatch` | `ref:refs/heads/*` and `ref:refs/tags/*` | `repo:O/R:environment:<NAME>` |
| `schedule` | `repo:O/R:ref:refs/heads/<default branch>` | `repo:O/R:environment:<NAME>` |
| `release` | `repo:O/R:ref:refs/tags/*` | `repo:O/R:environment:<NAME>` |
| `workflow_call` | `repo:O/R:*` (caller context unknown offline) | `repo:O/R:environment:<NAME>` |
| other events | no pattern (warning if the job assumes a role) | no pattern (warning) |

Each pattern keeps its trigger event so `TG-003` can tell pull-request reachability from push reachability even when both produce the same pattern. Branch/tag filters are an over-approximation: GitHub branch filter globs are not identical to AWS `StringLike` globs (`*` may cross `/` in the matcher). This is deliberate for reachability: false positives are reviewed, false negatives are avoided where possible.

## Trust matching

A trust statement matches a job when all of the following hold:

1. Effect is `Allow`.
2. Action permits `sts:AssumeRoleWithWebIdentity` (exact, `*`, or `sts:*`).
3. Principal is a wildcard or a Federated/AWS value containing `token.actions.githubusercontent.com`.
4. Positive `sub` conditions allow the job subject pattern:
   - no positive `sub` condition ⇒ unconstrained (matches; reported by `TG-001`);
   - `StringEquals`/`StringEqualsIgnoreCase` ⇒ the job pattern must match the trust literal (a workflow that can run on any branch still matches an exact `main` trust);
   - `StringLike`/`StringLikeIgnoreCase` ⇒ glob intersection between the trust pattern and the job pattern (product automaton over `*`/`?`).
5. Positive `aud` conditions allow the job's audience (default `sts.amazonaws.com`), or no positive `aud` condition exists (reported by `TG-002`).

Condition operator prefixes `ForAnyValue:`/`ForAllValues:` and suffix `IfExists` are stripped for classification. Negated operators (`StringNotEquals`, `StringNotLike`) and unsupported operators are treated as not constraining for reachability; they are not silently treated as allows for wildcard/audience findings (a trust with only negated `sub` conditions is "unconstrained").

## Role chaining

An assumed-role edge A → B exists when:

- B's trust has an `Allow` statement permitting `sts:AssumeRole` (or `sts:*`/`*`) for A's ARN, A's account root/account ID, a matching wildcard ARN, or wildcard principal; and
- A's attached policies allow `sts:AssumeRole` on B's ARN (`GlobMatch` over resource ARNs, `AdministratorAccess` counts as allow-all), and
- A and B are distinct parsed roles.

Chains start from OIDC-reachable roles and are enumerated depth-first up to 4 edges / 100 unique chains. Cycles are prevented with a visited set.

## Report schemas

`trustgate.report/v1` (JSON):

```json
{
  "schema": "trustgate.report/v1",
  "tool": {"name": "trustgate", "version": "0.3.0"},
  "generated_at": "2026-12-17T00:00:00Z",
  "repository": {"owner": "acme", "name": "payments", "default_branch": "main"},
  "summary": {
    "workflows": 1, "jobs": 1, "oidc_jobs": 1, "roles": 1, "oidc_reachable_roles": 1,
    "findings": 2, "new_findings": 2, "existing_findings": 0,
    "critical": 2, "high": 0, "medium": 0, "low": 0, "info": 0,
    "reachability_paths": 1, "assume_role_edges": 0, "unresolved_role_refs": 0
  },
  "findings": [],
  "roles": [],
  "reachability": [],
  "assume_edges": [],
  "unresolved_roles": [],
  "warnings": [],
  "context_used": true
}
```

- `roles[]`: resolved role name, account, ARN, source, `oidc_reachable`.
- `reachability[]`: workflow, job, step, role, trust statement index, matched subjects (pattern + event), audience, environment.
- `assume_edges[]`: from/to ARNs and names, trust statement index of the target, evidence string, cross-account flag.
- `unresolved_roles[]`: workflow job role ARNs not found in parsed IAM (not a finding, but shown in text/Markdown reports).
- Finding IDs are deterministic across runs; `generated_at` is the only time-dependent field (`--now` for determinism).
- With `--baseline`, findings also carry `baseline: true` (existing) and `status: "existing"|"new"`, summary counts reflect new vs existing, and an optional top-level `baseline` object reports `new`, `existing` and `baseline_total`. Without a baseline every finding counts as `new_findings`.
- With `--profile`, a top-level `profile` string (`permissive`/`balanced`/`strict`) records the applied policy profile; omitted for default scans. Provider findings (`TG-011` … `TG-013`) carry `provider: "gcp"|"azure"`.
- With `--changed-only`, a top-level `changed_only` object reports `since`, `files` (changed/untracked paths relative to the scan root) and `dropped_findings`.
- With `--embed-model`, a top-level `model` object embeds the normalized model (roles with trust/policy documents) so `trustgate drift --baseline` can compare trust and policy documents.

SARIF uses rule metadata for all 13 rules, `security-severity` scores, rule tags, physical locations pointing to the workflow file or the role's source file, logical locations for every path step, and stable `partialFingerprints` (`trustgateFindingId` derived from the deterministic finding ID plus `trustgateFindingKey`). Baseline scans add `baseline`/`status` result properties. Mermaid renders nodes grouped by type with class styles.

`trustgate.aws-import/v1` (produced by `collect aws`) carries `schema`, `provider: "aws"`, `account`, `region`, `collected_at`, `source`, `roles[]` (name, ARN, `trust_policy`, `inline_policies[]`, `attached_policies[]` with default-version documents) and `oidc_providers[]`. `trustgate.drift/v1` carries `schema`, `baseline`, `snapshot` (`live` or `import:<path>`), `account`, `region`, `summary` (`added`/`removed`/`changed` counts) and `added`/`removed`/`changed` arrays of `{kind: role|trust_policy|policy, name, role, policy, policy_kind, details[]}`. Schemas live in [`schemas/`](../schemas/README.md).

## Determinism

- Files are parsed in sorted path order; jobs and roles are sorted where order is not semantic.
- Triggers are sorted by event; findings are sorted by severity, rule, role, workflow, job, ID.
- Maps are never used to produce unsorted user-visible lists; policy statements preserve source order.
- `--now RFC3339` pins the report timestamp.
- `doctor` uses fixed fixtures/timestamps and prints a stable report.

## Safety properties enforced by structure

- `internal/scan`, `internal/parse/*`, `internal/oidc`, `internal/graph`, `internal/checks`, `internal/fix` and `internal/report` do not import `net/http` or open network connections. The only networking code is `internal/scancontext/github.go`, used exclusively by the separate `context` command.
- No code execution: repository files are parsed as data (YAML/HCL/JSON). Terraform `file()` and other functions are not provided to the evaluator; only `jsonencode` is. Variable defaults/locals are evaluated as cty values only. CloudFormation `Fn::Sub` is pure string substitution with bounded regex replacement over parsed template data.
- No shell interpolation from scanned content: local git commands use fixed arguments and no shell; file contents never become command arguments.
- Bounded reads: workflow files > 1 MiB, Terraform > 2 MiB and CloudFormation > 2 MiB are skipped with warnings; YAML conversion has a node-visit budget and depth limit to resist alias bombs; GitHub API responses are capped at 4 MiB per request and 10 pages per list.
- No secrets are required for scanning, and no credentials or tokens are persisted. The optional `context` command sends a token only to the configured GitHub API URL.
