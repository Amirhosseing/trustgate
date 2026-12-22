# Checks reference

TrustGate evaluates ten rules (`TG-001` … `TG-010`) over the normalized model and reachability graph. Findings are sorted by severity (critical → high → medium → low), rule ID, then role/workflow/job; IDs are `TG-00N-<8 hex>` derived from the rule ID and finding key.

Each finding carries:

- `message` — human-readable explanation with role ARN and statement number.
- `path` — explainable chain such as `repo → workflow → job → subject → role → policy`.
- `evidence` — matched conditions, trigger, audience, policy actions/resources or trust statement.
- `recommendation` — remediation guidance.
- `role`, `role_arn`, `workflow`, `job` — structured context for SARIF and automation.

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
- **Triggers:** a job whose effective permissions include `id-token: write` (job-level block overriding workflow-level, or inherited workflow-level) and which has no recognized OIDC usage step. Jobs that call a reusable workflow (`uses:`) are skipped by this rule because the callee may consume the token; same-repository callee OIDC assumptions are resolved into the calling job for reachability and `TG-003`, while cross-repository/unknown callees emit warnings.
- **Meaning:** unnecessary token-minting permission violates least privilege and widens the impact of a compromised job.
- **Evidence:** `permissions.id-token: write`, step count; path shows workflow → job → permissions.
- **False positives / limits:** steps that assume roles through unrecognized custom actions or expressions may be missed; parser warnings note unresolved `role-to-assume` values. `permissions: write-all` also counts as granting `id-token: write`.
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

## What these rules do not claim

- They do not prove a workflow can complete role assumption in practice (job `if:` conditions, environment approvals, OIDC provider configuration, AWS SCPs and permission boundaries are not simulated). Cross-repository reusable workflows and workflow inputs/expressions are not resolved; same-repository callees are modeled with caller-granted permissions and callee downgrades only.
- They do not prove privilege escalation beyond the modeled trust + identity `sts:AssumeRole` chain.
- They do not replace zizmor, actionlint, Scorecard, IAM Access Analyzer or a cloud CSPM.
- They do not inspect live cloud state or drift.
