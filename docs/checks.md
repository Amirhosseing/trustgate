# Checks reference

TrustGate evaluates thirteen rules (`TG-001` … `TG-013`) over the normalized model and reachability graph. `TG-001` … `TG-010` cover AWS IAM roles trusted by GitHub Actions OIDC; `TG-011` and `TG-012` cover GCP Workload Identity Federation providers and Azure federated identity credentials; `TG-013` covers pull-request reachability into GCP/Azure federated identities. Findings are sorted by severity (critical → high → medium → low → info), rule ID, then role/workflow/job; IDs are `TG-00N-<8 hex>` derived from the rule ID and finding key.

Each finding carries:

- `message` — human-readable explanation with role ARN and statement number.
- `path` — explainable chain such as `repo → workflow → job → subject → role → policy`.
- `evidence` — matched conditions, trigger, audience, policy actions/resources or trust statement.
- `recommendation` — remediation guidance.
- `role`, `role_arn`, `workflow`, `job` — structured context for SARIF and automation.
- `provider` — `gcp` or `azure` on `TG-011` … `TG-013` findings (omitted on AWS findings).

`trustgate checks --json` exposes rule metadata (title, default severity, description, recommendation, tags).

---

<a id="tg-001"></a>
## TG-001 — Wildcard OIDC subject in role trust policy

- **Default severity:** high.
- **Triggers:** an `Allow` statement targeting GitHub OIDC (`sts:AssumeRoleWithWebIdentity` with a GitHub provider principal, or a wildcard principal) where:
  - there is no positive `sub` condition (`StringEquals`, `StringLike`, ignore-case or `ForAnyValue`/`ForAllValues` forms), or
  - a `StringLike`/`StringLikeIgnoreCase` `sub` value contains `*` or `?` (for example `repo:acme/payments:*` or `repo:acme/*`), or
  - the statement principal is `*`.
- **Meaning:** subjects beyond an intended repository, branch, tag, environment or pull request can assume the role. A trust constrained only to `repo:org/repo:*` allows every branch, tag, environment and `pull_request` subject in the repository.
- **Evidence:** the positive `sub` conditions (operator, key, value) or `no positive sub condition`, `Principal: "*"` when applicable, and the role source file.
- **False positives / limits:** `StringEquals` values containing `*` are treated literally (no wildcard). Negated operators such as `StringNotEquals` do not constrain the subject for reachability, so a trust with only negated `sub` conditions is reported as unconstrained.
- **Recommendation:** replace wildcard `sub` values with exact `StringEquals` subjects (for example `repo:ORG/REPO:ref:refs/heads/main` or `repo:ORG/REPO:environment:prod`) and keep `aud` constrained. `trustgate fix` generates a scoped diff.

---

<a id="tg-002"></a>
## TG-002 — Missing or misconfigured OIDC audience condition

- **Default severity:** medium.
- **Triggers:** a GitHub web-identity trust statement with:
  - **missing:** no positive `aud` condition;
  - **wildcard:** a `StringLike` `aud` value containing `*`/`?` (for example `*`);
  - **misconfigured:** an `aud` condition that does not allow `sts.amazonaws.com`, unless a reachable workflow job assumes this role with a custom `audience` that the condition allows.
- **Meaning:** `aws-actions/configure-aws-credentials` requests `aud` = `sts.amazonaws.com` by default. Without an exact audience condition, a token minted for another audience could be replayed against this trust; with the wrong audience, the workflow may fail to assume the role while the trust remains broad.
- **Evidence:** positive `aud` conditions or `no positive aud condition`, plus a note about the default audience.
- **False positives / limits:** a job using a custom `audience` input and a matching trust condition is accepted (no finding) and reachable. Custom shell scripts that request another audience without setting a trust-matching condition are not guessed.
- **Recommendation:** add `StringEquals` for `token.actions.githubusercontent.com:aud` with value `sts.amazonaws.com` (or the exact custom audience used by the job).

---

<a id="tg-003"></a>
## TG-003 — Fork pull request can assume a cloud role

- **Default severity:** critical when the workflow uses `pull_request_target`; **high** when it uses `pull_request`.
- **Triggers:** a workflow triggered by `pull_request_target` or `pull_request` with a job that:
  - has effective `id-token: write`,
  - contains a recognized OIDC role assumption (`configure-aws-credentials` / `role-to-assume` / `assume-role-with-web-identity`), including assumptions resolved from a same-repository reusable workflow called by the job when permissions allow, and
  - reaches a role through a matched `pull_request` subject (or environment subject for a PR-triggered job with an environment) and allowed audience.
- **Meaning:** pull request events can obtain OIDC tokens whose `sub` is `repo:OWNER/REPO:pull_request`. If a role trusts that subject, fork-originated PR workflows (or PR workflows with write permissions, in the `pull_request_target` case) can reach cloud credentials.
- **Evidence:** trigger event, matched subject(s) with event label, audience, role ARN and trust statement number.
- **False positives / limits:** only jobs with role assumption are reported; a `pull_request_target` job with `id-token: write` but no OIDC step is reported under `TG-004` instead. Job `if:` conditions, environment branch restrictions and GitHub approval requirements are not modeled. A job with an environment uses the environment subject for PR events per GitHub's claim rules; this is flagged when a role trusts that environment subject from a PR trigger.
- **Recommendation:** do not combine `pull_request_target` with OIDC role assumption. Remove `pull_request` subjects from production role trusts and limit deployment roles to protected branches, tags or environments.

---

<a id="tg-004"></a>
## TG-004 — id-token: write granted without OIDC role assumption

- **Default severity:** low.
- **Triggers:** a job whose effective permissions include `id-token: write` (job-level block overriding workflow-level, or inherited workflow-level) and which has no recognized OIDC usage step (AWS role assumption, or a GCP `google-github-actions/auth` / Azure `azure/login` login step, including ones resolved from a same-repository reusable workflow). Jobs that call a reusable workflow (`uses:`) are skipped by this rule because the callee may consume the token; same-repository callee OIDC assumptions are resolved into the calling job for reachability and `TG-003`/`TG-013`, while cross-repository/unknown callees emit warnings.
- **Meaning:** unnecessary token-minting permission violates least privilege and widens the impact of a compromised job.
- **Evidence:** `permissions.id-token: write`, step count; path shows workflow → job → permissions.
- **False positives / limits:** steps that assume roles or log in to clouds through unrecognized custom actions or expressions may be missed; parser warnings note unresolved `role-to-assume` values. `permissions: write-all` also counts as granting `id-token: write`. Common non-cloud uses are recognized and not reported: build attestations, `cosign` signing, GitHub Pages deployment, trusted publishing (PyPI, npm `--provenance`, RubyGems, crates.io), OpenSSF Scorecard publishing, Codecov and Vault OIDC, MCP Registry login, and scripts that read `ACTIONS_ID_TOKEN_REQUEST_URL`. Other custom consumers are still reported.
- **Recommendation:** remove `id-token: write` from the job/workflow or move it to the job that assumes the role.

---

<a id="tg-005"></a>
## TG-005 — Over-broad role policy permissions

- **Default severity:** medium; **high** when an `Allow` statement has exact action wildcard `*` together with any wildcard resource.
- **Triggers:**
  - an attached inline or customer-managed policy `Allow` statement whose `Action` or `Resource` contains a wildcard (`*`/`?`), excluding statements where both `Action` and `Resource` are exactly `*` (those are reported once under `TG-010`), or
  - a known broad AWS managed policy attachment: `PowerUserAccess` or `IAMFullAccess`.
- **Meaning:** wildcard actions or resources broaden the blast radius of a compromised workflow or role beyond the intent of the deployment.
- **Evidence:** policy name, actions, resources, optional `Sid`, and the role path.
- **False positives / limits:** wildcard resources such as `arn:aws:s3:::bucket/*` are flagged even when intended; this is a least-privilege signal. Other AWS managed policies are opaque and not evaluated. `NotAction`/`NotResource` are not analyzed as broad grants.
- **Recommendation:** replace wildcard actions/resources with specific actions and ARNs; scope resource wildcards to the narrowest prefix needed.

---

<a id="tg-006"></a>
## TG-006 — CI-reachable role can chain to another role

- **Default severity:** high; **critical** when the chain ends at a role with administrator permissions (`AdministratorAccess` or full `*`/`*` statement).
- **Triggers:** for role B, a trust statement `Allow`s `sts:AssumeRole` (or `sts:*`/`*`) for principal role A (exact role ARN, matching account root, account ID, wildcard ARN or wildcard principal), **and** role A's attached identity policy (or `AdministratorAccess` attachment) allows `sts:AssumeRole` on role B's ARN; role A is reachable from a workflow via OIDC. Chains of up to four role hops are enumerated (capped at 100 chains).
- **Meaning:** a CI-reachable role that can assume another role creates a multi-hop privilege path; the second role's permissions matter even if it has no OIDC trust of its own.
- **Evidence:** each trust statement and source-policy evidence; path includes workflow/job/subject for the start role and every assume step.
- **False positives / limits:** requires both trust and identity permission evidence; unknown/opaque managed policies other than `AdministratorAccess` are not assumed to allow `sts:AssumeRole`. Inline `Deny`, SCPs, permission boundaries, session policies and `aws:PrincipalArn` conditions are not simulated.
- **Recommendation:** remove `sts:AssumeRole` from CI roles or narrow both the source identity policy and target trust to the exact role ARN with conditions; prefer a directly trusted least-privilege role.

---

<a id="tg-007"></a>
## TG-007 — Cross-account trust relationship

- **Default severity:** medium.
- **Triggers:** an `Allow` trust statement whose `Principal.AWS` or `Principal.Federated` contains an ARN (or bare account ID) in an account different from the role's resolved account. The role account must be known (from context `role_accounts`, a workflow `role-to-assume` ARN, or a GitHub OIDC provider ARN in the trust policy).
- **Meaning:** cross-account trust is sometimes intentional but should be explicit, reviewed and narrow. It also enables cross-account role chaining.
- **Evidence:** external principal ARNs, role account and source file.
- **False positives / limits:** roles whose account cannot be resolved are skipped (no warning in the finding list; set `role_accounts` in context for full coverage). Trust in an external GitHub OIDC provider account is also reported. Cross-account permissions granted in the external account's identity policy are out of scope.
- **Recommendation:** confirm the external account is owned by the organization and required; narrow the principal to a specific role ARN and add conditions such as `aws:PrincipalArn` or an external ID.

---

<a id="tg-008"></a>
## TG-008 — OIDC role trusts an unprotected environment

- **Default severity:** high.
- **Triggers:** a reachability edge where the job uses a GitHub `environment` (subject `repo:OWNER/REPO:environment:NAME`), context reports environment data (`environments_collected: true`) and the environment is known to be unprotected (no protection rules and no deployment branch policy).
- **Meaning:** an environment subject is only a strong trust boundary when the environment requires review or restricts deployment branches. If anyone who can push can use the environment, the role is effectively reachable without that control.
- **Evidence:** environment name, context result, role ARN, trust statement number.
- **False positives / limits:** environments absent from context are treated as unknown and skipped; `trustgate context` marks an environment protected when the GitHub API reports at least one protection rule or a deployment branch policy. Environments can have custom rules not visible in that field; review the GitHub settings.
- **Recommendation:** add required reviewers and a deployment branch policy to the environment, or stop trusting environment subjects from an unprotected environment.

---

<a id="tg-009"></a>
## TG-009 — Stale trust to a branch that no longer exists

- **Default severity:** low.
- **Triggers:** context provides a known branch list (`branches_collected: true` or branches supplied), and a trust `sub` value for the scanned repository has the form `repo:OWNER/REPO:ref:refs/heads/<branch>` where `<branch>` is not in the branch list; for wildcard branch patterns, no known branch matches the pattern.
- **Meaning:** trust policies accumulate refs for deleted branches. Recreating a deleted branch (or a wildcard matching leftovers) can restore an unintended trust path.
- **Evidence:** `sub` value and known branch list (first 12 branches and a remaining count).
- **False positives / limits:** only the scanned repository's `refs/heads/` subjects are checked; tags, environments, other repositories and `pull_request` are ignored. Branch data from `trustgate context` is a snapshot; local git refs are used only when the scan root is the git top level and no context branches are supplied. Without branch data the check is skipped with a warning.
- **Recommendation:** remove or update the stale branch subject.
- **Profile:** dropped by `permissive`; `low` → `medium` in `strict`.

---

<a id="tg-010"></a>
## TG-010 — Administrator policy attached to role

- **Default severity:** high; **critical** when the role is OIDC-reachable from a workflow.
- **Triggers:** an attached policy is the AWS managed `AdministratorAccess` policy, or an attached policy document contains an `Allow` statement with `Action` exactly `*` and `Resource` exactly `*`.
- **Meaning:** full administrator permissions on a CI-assumable role turn any trust weakness, workflow injection or role chain into account-wide compromise.
- **Evidence:** managed policy ARN or policy name with `Action: *`, `Resource: *`, source, and for reachable roles the workflow/job/subject path.
- **False positives / limits:** statements where `Action` includes `*` among several actions still count if `Resource` includes `*` exactly; wildcard resources like `arn:aws:s3:::bucket/*` are not full admin. Other AWS managed policies are opaque. The finding is per attachment/full-admin statement.
- **Recommendation:** remove `AdministratorAccess` or the full-admin statement and replace it with minimal actions and resource ARNs. Split administrative operations into a separate, tightly trusted role.

---

<a id="tg-011"></a>
## TG-011 — GCP Workload Identity provider allows broad or unconstrained GitHub subjects

- **Default severity:** high (medium when `attribute_condition` cannot be evaluated offline).
- **Provider:** `gcp`.
- **Triggers:** a `google_iam_workload_identity_pool_provider` whose OIDC issuer is GitHub (`https://token.actions.githubusercontent.com`) or whose condition/mapping references GitHub `assertion.*` claims, where:
  - `attribute_condition` is absent, or
  - the condition contains no `assertion.sub` comparison, or
  - the condition compares `assertion.sub` only with negated operators (`!=`), or
  - an `assertion.sub` comparison uses a wildcard literal (`*`/`?`), a prefix/suffix/substring method (`startsWith`, `contains`, `endsWith`) or a regex (`matches`), or
  - the condition expression could not be evaluated offline (medium; the effective restriction is unknown).
- **Meaning:** GitHub subjects outside the intended repository/branch/environment can obtain GCP federated tokens for the workload identity pool; `roles/iam.workloadIdentityUser` bindings on the pool then let them impersonate service accounts.
- **Evidence:** `attribute_condition` (or `(absent)`), the broad/wildcard match, provider id, pool id, issuer URI, allowed audiences and `attribute_mapping` entries; the path includes the Terraform source.
- **False positives / limits:** exact `StringEquals`-style CEL comparisons (`assertion.sub == "repo:ORG/REPO:ref:refs/heads/main"` and `||` alternatives) are accepted. `assertion.repository` is not required to be pinned (the sub check is authoritative). Conditions using CEL functions other than `==`, `!=`, `startsWith`, `contains`, `endsWith` and `matches` on `assertion.sub` (for example `in` lists or `exists`) are not understood and yield no `sub` literal, which is reported as "does not constrain assertion.sub" (conservative false positive). Non-GitHub issuers are skipped. `attribute_condition` built from variables without defaults, resources or unsupported functions is reported as unresolved (medium) with a parser warning.
- **Recommendation:** set `attribute_condition` to exact CEL comparisons on `assertion.sub` (for example `assertion.sub == "repo:ORG/REPO:ref:refs/heads/main"`), map `google.subject` to `assertion.sub`, and avoid wildcard, prefix or regex matches.

---

<a id="tg-012"></a>
## TG-012 — Azure federated identity credential trusts a broad or mismatched GitHub subject

- **Default severity:** high.
- **Provider:** `azure`.
- **Triggers:** an `azurerm_federated_identity_credential` where:
  - `issuer` is empty or is not `https://token.actions.githubusercontent.com`, or
  - no `audience`/`audiences` entry equals `api://AzureADTokenExchange`, or
  - `subject` is empty, contains wildcards (`*`/`?`), is `repo:ORG/REPO` without a ref/environment, is `repo:ORG/REPO:pull_request`, or uses an unknown claim instead of `ref:refs/heads/<branch>`, `ref:refs/tags/<tag>` or `environment:<name>`, or has an empty branch name, or
  - `subject` is not a `repo:` subject at all.
- **Meaning:** a broad, wildcard or pull_request subject lets unintended workflows (including fork-originated pull requests) exchange GitHub OIDC tokens for Azure tokens on the user-assigned identity. Role assignments on the same identity are listed as evidence so the blast radius is visible.
- **Evidence:** issuer, subject, audience(s), credential name, user-assigned identity and any `azurerm_role_assignment` on that identity; the path includes the Terraform source.
- **False positives / limits:** exact `repo:ORG/REPO:ref:refs/heads/<branch>`, `ref:refs/tags/<tag>` or `environment:<name>` subjects are accepted for any repository (the scanned repository is not required to match). Issuer comparison is case-insensitive and ignores a trailing slash. Role assignment scope/role are shown as evidence but not evaluated as permissions.
- **Recommendation:** use issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange` and an exact subject; never use wildcards or `pull_request` subjects for privileged identities.

---

<a id="tg-013"></a>
## TG-013 — Federated cloud identity is reachable from a pull_request workflow

- **Default severity:** critical when the workflow is triggered by `pull_request_target`; **high** for `pull_request`.
- **Provider:** `gcp` or `azure`, matching the federated identity reached.
- **Triggers:** a workflow triggered by `pull_request` or `pull_request_target` with a job that:
  - has effective `id-token: write`, and
  - contains a recognized GCP login step (`google-github-actions/auth`) or Azure login step (`azure/login`), including logins resolved from a same-repository reusable workflow called by the job when permissions allow, and
  - can obtain a `pull_request` subject that a configured GCP provider's `attribute_condition` accepts (or a provider with no/unknown condition) or an Azure federated credential accepts (correct issuer/audience and a subject matching the pull_request subject).
- **Meaning:** a fork-originated pull request (or any PR for `pull_request_target`) can log in to GCP or Azure with the repository's OIDC token and reach the federated workload identity.
- **Evidence:** trigger event, matched subject, provider/credential source and condition/subject/audience, pool bindings for GCP, role assignments for Azure.
- **False positives / limits:** only workflows with a recognized login action and OIDC role assumption are reported; arbitrary shell scripts that exchange tokens manually are not detected. Job `if:` conditions, branch filters and GitHub approval settings are not modeled (the subject derivation is the same over-approximation used by `TG-003`). GCP providers for non-GitHub issuers and Azure credentials with a wrong issuer or audience are excluded (they cannot accept GitHub tokens; they are reported by `TG-011`/`TG-012` instead).
- **Recommendation:** do not combine `pull_request`/`pull_request_target` with GCP or Azure OIDC login; remove `pull_request` subjects from provider conditions, bindings and federated credentials, and use protected branches, tags or environments.

---

## Built-in policy profiles

`trustgate scan --profile permissive|balanced|strict` post-processes findings. Profiles never change which checks run or the deterministic finding IDs (so `--baseline` keeps matching); they only remap severities and, for `permissive`, omit two low-signal hygiene rules. The report records `"profile": "<name>"` (omitted when no profile is passed). `balanced` is identical to the default.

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

`permissive` keeps only `TG-010` at high as its top AWS finding and is meant for first-pass inventories; `strict` is meant for release gates (note that with the default `--fail-on high`, `strict` makes medium findings fail the scan). `--fail-on` is applied after the profile.

## Changed-only mode

`trustgate scan --changed-only [--since REF]` keeps only findings whose workflow file or IaC source file changed, using local git only (`git diff --name-only --relative`, staged changes and untracked files via `git ls-files --others --exclude-standard`). Findings without a workflow or IaC source file are always kept. The scan root must be inside a git work tree (nested directories are allowed; paths are relative to the scan root); bare repositories, filesystem roots, refs starting with `-` and refs containing control characters or whitespace are rejected. The report adds `changed_only: {since, files, dropped_findings}`. This is a diff filter, not a policy change: `--baseline` remains the way to track pre-existing findings.

## Checks that need context

| Rule | Needs | Behavior without evidence |
|---|---|---|
| `TG-008` | `environments_collected: true` and the environment present in `environments` | Skipped; scan emits a warning |
| `TG-009` | Branch list from context or a local git clone at the scan root | Skipped; scan emits a warning |

Warnings are included in text/Markdown reports and in the JSON `warnings` array. They do not fail the scan.

## Thresholds, baseline and exit codes

`--fail-on critical|high|medium|low|none` (default `high`):

- exit `2` when any new finding has severity at or above the threshold;
- exit `0` when below threshold or `--fail-on none`;
- exit `1` for errors (invalid scope/files/context/baseline, render failure).

`--baseline FILE` accepts a previous `trustgate.report/v1` JSON report. Findings whose deterministic ID is present in the baseline are marked `baseline: true` / `status: "existing"`, are listed in reports with a `[BASELINE]` text marker, and are excluded from the `--fail-on` threshold. Findings not in the baseline get `status: "new"` and a `[NEW]` text marker and determine the exit code. Summary counts include `new_findings` and `existing_findings`; if a finding's key changes (for example a trust statement is reordered) its ID changes and it counts as new.

`--profile permissive|balanced|strict` remaps severities (and drops `TG-004`/`TG-009` for `permissive`) before `--fail-on` is evaluated; the report records `profile`. Finding IDs are unchanged.

## What these rules do not claim

- They do not prove a workflow can complete role assumption in practice (job `if:` conditions, environment approvals, OIDC provider configuration, AWS SCPs and permission boundaries are not simulated). Cross-repository reusable workflows and workflow inputs/expressions are not resolved; same-repository callees are modeled with caller-granted permissions and callee downgrades only.
- They do not prove privilege escalation beyond the modeled trust + identity `sts:AssumeRole` chain.
- They do not evaluate GCP IAM beyond `attribute_condition`/`attribute_mapping` and `roles/iam.workloadIdentityUser` bindings, nor Azure RBAC beyond listing role assignments as evidence.
- They do not replace zizmor, actionlint, Scorecard, IAM Access Analyzer or a cloud CSPM.
- `scan` itself never inspects live cloud state. Live AWS data enters only through an explicit `trustgate collect aws` snapshot (`--aws-import`) or `trustgate drift --live`, both read-only; `drift` compares role/trust/policy documents and does not evaluate permissions or simulate AWS IAM policy semantics.
