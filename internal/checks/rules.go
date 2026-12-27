// Package checks evaluates the thirteen TrustGate identity-trust rules over the
// normalized model and reachability graph. It performs no network or file I/O.
package checks

// Rule is static metadata for one check.
type Rule struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Description    string   `json:"description"`
	Recommendation string   `json:"recommendation"`
	Tags           []string `json:"tags"`
}

// Finding is one rule result with evidence and an explainable path.
type Finding struct {
	ID             string   `json:"id"`
	RuleID         string   `json:"rule_id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Key            string   `json:"key"`
	Role           string   `json:"role,omitempty"`
	RoleARN        string   `json:"role_arn,omitempty"`
	Workflow       string   `json:"workflow,omitempty"`
	Job            string   `json:"job,omitempty"`
	Message        string   `json:"message"`
	Evidence       []string `json:"evidence,omitempty"`
	Path           []string `json:"path,omitempty"`
	Recommendation string   `json:"recommendation"`
	Tags           []string `json:"tags,omitempty"`
	// Baseline is true when --baseline matched this finding in the previous report.
	Baseline bool `json:"baseline,omitempty"`
	// Status is "new" or "existing" when a baseline was applied.
	Status string `json:"status,omitempty"`
	// Provider is the cloud provider the finding belongs to ("aws", "gcp", "azure").
	// It is omitted for AWS findings so existing reports stay unchanged.
	Provider string `json:"provider,omitempty"`
}

// Severities in display order.
var Severities = []string{"critical", "high", "medium", "low", "info"}

var rules = []Rule{
	{
		ID: "TG-001", Title: "Wildcard OIDC subject in role trust policy", Severity: "high",
		Description:    "A GitHub OIDC trust statement has no sub condition, a wildcard sub value, or a wildcard principal, so subjects beyond an intended repository/ref/environment can assume the role.",
		Recommendation: "Constrain sub with StringEquals to exact subjects (for example repo:ORG/REPO:ref:refs/heads/main or repo:ORG/REPO:environment:prod) and keep aud constrained to sts.amazonaws.com.",
		Tags:           []string{"oidc", "iam", "trust-policy", "wildcard"},
	},
	{
		ID: "TG-002", Title: "Missing or misconfigured OIDC audience condition", Severity: "medium",
		Description:    "A GitHub OIDC trust statement does not constrain the aud claim to the audience requested by the workflow, or constrains it too broadly/wrongly.",
		Recommendation: "Add a StringEquals condition for token.actions.githubusercontent.com:aud with value sts.amazonaws.com (or the exact custom audience used by the job).",
		Tags:           []string{"oidc", "iam", "audience"},
	},
	{
		ID: "TG-003", Title: "Fork pull request can assume a cloud role", Severity: "critical",
		Description:    "A pull_request or pull_request_target job that can request an OIDC token can assume a role whose trust policy accepts the pull_request subject, exposing cloud credentials to fork-originated PR workflows.",
		Recommendation: "Do not use OIDC role assumption in pull_request_target workflows. Remove pull_request subjects from production role trusts and restrict OIDC deployment jobs to protected branches, tags or environments.",
		Tags:           []string{"oidc", "github-actions", "pull-request", "fork"},
	},
	{
		ID: "TG-004", Title: "id-token: write granted without OIDC role assumption", Severity: "low",
		Description:    "A job has id-token: write in its effective permissions but contains no recognized OIDC role-assumption step (and is not a reusable workflow call).",
		Recommendation: "Remove id-token: write from the job/workflow or move it to the specific job that assumes the role.",
		Tags:           []string{"github-actions", "permissions", "least-privilege"},
	},
	{
		ID: "TG-005", Title: "Over-broad role policy permissions", Severity: "medium",
		Description:    "An attached identity policy or known broad AWS managed policy allows wildcard actions or resources beyond the full-administrator statements covered by TG-010.",
		Recommendation: "Replace wildcard actions/resources with the specific actions and ARNs the workload needs; scope resource wildcards to required prefixes or paths.",
		Tags:           []string{"iam", "permissions", "least-privilege"},
	},
	{
		ID: "TG-006", Title: "CI-reachable role can chain to another role", Severity: "high",
		Description:    "A role reachable from a GitHub Actions OIDC workflow is permitted by its identity policy and another role's trust policy to assume that second role, creating a multi-hop privilege path.",
		Recommendation: "Remove sts:AssumeRole from CI roles or narrow both the source identity policy and the target trust policy to the exact source role ARN with external ID/conditions. Give the workload a directly trusted, least-privilege role instead.",
		Tags:           []string{"oidc", "iam", "role-chaining", "privilege-escalation"},
	},
	{
		ID: "TG-007", Title: "Cross-account trust relationship", Severity: "medium",
		Description:    "A role trust policy allows principals in an AWS account other than the role's own account.",
		Recommendation: "Confirm the external account is owned by the organization and required. Narrow the principal to a specific role ARN, add aws:PrincipalArn or external ID conditions and review on a schedule.",
		Tags:           []string{"iam", "trust-policy", "cross-account"},
	},
	{
		ID: "TG-008", Title: "OIDC role trusts an unprotected environment", Severity: "high",
		Description:    "A role is reachable from a job that declares a GitHub environment that repository context reports as having no protection rules or deployment branch policy.",
		Recommendation: "Add required reviewers and a deployment branch policy to the environment, or constrain the role trust to a protected environment/branch.",
		Tags:           []string{"oidc", "github-actions", "environment"},
	},
	{
		ID: "TG-009", Title: "Stale trust to a branch that no longer exists", Severity: "low",
		Description:    "A role trust policy allows a ref:refs/heads/<branch> subject for the scanned repository, but the branch (or every branch matching the pattern) is absent from the known branch list.",
		Recommendation: "Remove the stale sub value or update it to an existing protected branch; re-check branches when the trust policy is edited.",
		Tags:           []string{"oidc", "iam", "trust-policy", "stale"},
	},
	{
		ID: "TG-010", Title: "Administrator policy attached to role", Severity: "high",
		Description:    "A role has the AWS managed AdministratorAccess policy or an attached policy statement allowing all actions on all resources.",
		Recommendation: "Remove AdministratorAccess or the full-admin statement and replace it with the minimal actions and resource ARNs required. Split administrative workflows into a separate, tightly trusted role.",
		Tags:           []string{"iam", "admin", "least-privilege"},
	},
	{
		ID: "TG-011", Title: "GCP Workload Identity provider allows broad or unconstrained GitHub subjects", Severity: "high",
		Description:    "A google_iam_workload_identity_pool_provider configured for GitHub Actions OIDC has no attribute_condition, a wildcard/broad condition, or an attribute_mapping that does not map assertion.sub, so GitHub subjects outside the intended repository/ref/environment can obtain federated tokens.",
		Recommendation: "Set attribute_condition to a CEL expression that pins assertion.sub to exact repo:ORG/REPO:ref:refs/heads/<branch> or repo:ORG/REPO:environment:<name> values (for example assertion.sub == \"repo:ORG/REPO:ref:refs/heads/main\"), keep assertion.repository pinned, and map google.subject to assertion.sub.",
		Tags:           []string{"oidc", "gcp", "workload-identity-federation", "github-actions", "wildcard"},
	},
	{
		ID: "TG-012", Title: "Azure federated identity credential trusts a broad or mismatched GitHub subject", Severity: "high",
		Description:    "An azurerm_federated_identity_credential configured for GitHub Actions has a wildcard or environment-agnostic subject, the wrong issuer or audience, or a subject that matches pull_request events, letting unintended workflows or forks obtain Azure tokens.",
		Recommendation: "Use issuer https://token.actions.githubusercontent.com, audience api://AzureADTokenExchange, and an exact subject such as repo:ORG/REPO:ref:refs/heads/main or repo:ORG/REPO:environment:prod. Never use wildcard subjects or repo:ORG/REPO:pull_request for privileged identities.",
		Tags:           []string{"oidc", "azure", "federated-identity", "github-actions", "wildcard"},
	},
	{
		ID: "TG-013", Title: "Federated cloud identity is reachable from a pull_request workflow", Severity: "high",
		Description:    "A workflow triggered by pull_request or pull_request_target with id-token: write performs a GCP or Azure OIDC login and can obtain a subject that a GCP provider condition/binding or Azure federated credential trusts. pull_request_target is reported as critical because fork-originated PRs run with base-repository context.",
		Recommendation: "Do not combine pull_request/pull_request_target with GCP or Azure OIDC login. Remove pull_request subjects from GCP attribute_condition/bindings and Azure federated credentials, and restrict deployments to protected branches, tags or environments.",
		Tags:           []string{"oidc", "github-actions", "pull-request", "fork", "gcp", "azure"},
	},
}

// Rules returns metadata for all rules in ID order.
func Rules() []Rule {
	out := make([]Rule, len(rules))
	copy(out, rules)
	return out
}

// RuleByID looks up rule metadata.
func RuleByID(id string) (Rule, bool) {
	for _, r := range rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// SeverityRank returns ordering rank for a severity (0 = critical).
func SeverityRank(s string) int {
	for i, sev := range Severities {
		if sev == s {
			return i
		}
	}
	return len(Severities)
}
