# Comparison: what TrustGate does and does not replace

TrustGate is a narrow tool: it maps GitHub Actions OIDC identity to cloud trust (AWS IAM roles, GCP Workload Identity Federation providers, Azure federated identity credentials) declared in Terraform/CloudFormation, flags weak trust boundaries, and suggests least-privilege trust-policy fixes. It is not a workflow linter, a cloud security posture manager or an IAM policy simulator.

The table compares it with three well-known tools in adjacent spaces. Statements below describe each tool's documented focus; check their documentation for current capabilities.

| Tool | Primary focus | Relationship to TrustGate |
|---|---|---|
| [zizmor](https://github.com/woodruffw/zizmor) | Static security auditing of GitHub Actions workflows (template injection, credential persistence, dangerous triggers, unpinned actions, overly broad permissions) | Complementary. zizmor audits the workflow itself; TrustGate takes workflow permissions and OIDC steps as input and follows them into cloud trust policies. Use both. |
| [actionlint](https://github.com/rhysd/actionlint) | Static checker for GitHub Actions workflow syntax, expressions, shellcheck integration and action usage | Complementary. actionlint catches workflow errors and shell issues; it does not model cloud IAM trust. |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | Repository-level security health checks (branch protection, code review, pinned dependencies, token permissions) | Complementary. Scorecard scores repository practices; TrustGate is not a repository scorer and does not replace Scorecard. |
| AWS IAM Access Analyzer / cloud CSPM | Cloud-side IAM analysis, unused access, external access findings, policy validation | Different layer. TrustGate works offline from IaC (and an optional read-only IAM snapshot for drift); it does not call AWS APIs during `scan`, does not validate policies against IAM's validator, does not evaluate SCPs, permission boundaries or resource policies, and is not a continuous CSPM. |

## What TrustGate adds

- Joins GitHub OIDC subject derivation (`repo:ORG/REPO:ref:...`, `environment:...`, `pull_request`) with AWS trust-policy conditions and role chaining, plus GCP `attribute_condition` and Azure federated credential subjects, to show *which workflow job can reach which cloud identity and how*.
- Deterministic finding IDs with an explainable path and evidence, usable as a baseline for diffing.
- Review-only least-privilege trust-policy diffs (`trustgate fix`).
- A read-only, stdlib-only AWS IAM snapshot and drift comparison (`collect aws`, `drift`) that requires no SDK or long-lived tooling.

## What TrustGate does not do (see README "Limits and roadmap")

- It is not a general workflow security linter (use zizmor/actionlint) or a repository posture scorer (use Scorecard).
- It does not execute or validate IAM policies against AWS, does not simulate SCPs/permission boundaries/session policies/`Deny`/`NotAction`, and treats most AWS managed policies as opaque unless their documents are present.
- It does not cover GitLab CI, Vault JWT auth or Kubernetes, and does not collect live GCP/Azure state.
- It does not prove exploitability; findings are static reachability leads to verify with the account owner.
