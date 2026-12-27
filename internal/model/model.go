// Package model contains the normalized identity facts TrustGate reasons over.
// Parsers (GitHub Actions, Terraform, CloudFormation) produce a Model; checks,
// fixes, graph and reports consume it without touching the filesystem or network.
package model

import "strings"

// Repository identifies the GitHub repository being analyzed.
type Repository struct {
	Owner         string `json:"owner"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch,omitempty"`
}

// FullName returns owner/name (or just name when owner is unknown).
func (r Repository) FullName() string {
	if r.Owner == "" {
		return r.Name
	}
	return r.Owner + "/" + r.Name
}

// Permissions is the effective GitHub Actions permissions block.
// id-token defaults to none when omitted, so only an explicit write counts.
type Permissions struct {
	Scopes   map[string]string `json:"scopes,omitempty"`
	All      string            `json:"all,omitempty"`
	Explicit bool              `json:"explicit"`
}

// IDTokenWrite reports whether id-token: write is granted by this block.
func (p Permissions) IDTokenWrite() bool {
	if len(p.Scopes) > 0 && strings.EqualFold(p.Scopes["id-token"], "write") {
		return true
	}
	return strings.EqualFold(p.All, "write-all")
}

// Step is one workflow step relevant to OIDC analysis.
type Step struct {
	Name string            `json:"name,omitempty"`
	Uses string            `json:"uses,omitempty"`
	Run  string            `json:"run,omitempty"`
	With map[string]string `json:"with,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
}

// OIDCAssumption is a detected attempt to assume a cloud role with an OIDC token.
type OIDCAssumption struct {
	Step           string `json:"step"`
	Uses           string `json:"uses,omitempty"`
	RoleARN        string `json:"role_arn"`
	Audience       string `json:"audience"`
	Provider       string `json:"provider"`
	Environment    string `json:"environment,omitempty"`
	SourceWorkflow string `json:"source_workflow,omitempty"`
	SourceJob      string `json:"source_job,omitempty"`
}

// Trigger is one normalized GitHub Actions event.
type Trigger struct {
	Event    string   `json:"event"`
	Branches []string `json:"branches,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Types    []string `json:"types,omitempty"`
}

// CloudLogin is a detected step that exchanges a GitHub OIDC token with a
// non-AWS cloud provider (GCP Workload Identity Federation or Azure federated
// credentials). It is used only for cross-provider pull_request reachability.
type CloudLogin struct {
	Provider string `json:"provider"` // gcp | azure
	Step     string `json:"step"`
	Uses     string `json:"uses,omitempty"`
	Target   string `json:"target,omitempty"`
}

// Job is a normalized workflow job.
type Job struct {
	ID          string           `json:"id"`
	Name        string           `json:"name,omitempty"`
	Workflow    string           `json:"workflow"`
	If          string           `json:"if,omitempty"`
	Environment string           `json:"environment,omitempty"`
	Uses        string           `json:"uses,omitempty"`
	Permissions Permissions      `json:"permissions"`
	Steps       []Step           `json:"steps,omitempty"`
	OIDCWrite   bool             `json:"oidc_write"`
	OIDCUsage   []OIDCAssumption `json:"oidc_usage,omitempty"`
	CloudLogins []CloudLogin     `json:"cloud_logins,omitempty"`
}

// Workflow is a normalized GitHub Actions workflow file.
type Workflow struct {
	Path        string      `json:"path"`
	Name        string      `json:"name,omitempty"`
	Triggers    []Trigger   `json:"triggers"`
	Permissions Permissions `json:"permissions"`
	Jobs        []Job       `json:"jobs"`
	Warnings    []string    `json:"warnings,omitempty"`
}

// PolicyAttachment is a managed or inline policy attached to a role.
type PolicyAttachment struct {
	Kind     string          `json:"kind"` // managed | customer_managed | inline
	Name     string          `json:"name,omitempty"`
	ARN      string          `json:"arn,omitempty"`
	Source   string          `json:"source,omitempty"`
	Document *PolicyDocument `json:"document,omitempty"`
}

// Role is an AWS IAM role discovered in Terraform or CloudFormation.
type Role struct {
	Name       string             `json:"name"`
	Account    string             `json:"account,omitempty"`
	Source     string             `json:"source"`
	Trust      PolicyDocument     `json:"trust"`
	TrustError string             `json:"trust_error,omitempty"`
	Policies   []PolicyAttachment `json:"policies,omitempty"`
}

// ARN returns the role ARN when the account is known, otherwise an explanatory placeholder.
func (r Role) ARN() string {
	account := r.Account
	if account == "" {
		account = "<unknown-account>"
	}
	return "arn:aws:iam::" + account + ":role/" + r.Name
}

// Model is the complete set of normalized facts for one scan.
type Model struct {
	Repository Repository `json:"repository"`
	Workflows  []Workflow `json:"workflows"`
	Roles      []Role     `json:"roles"`
	Warnings   []string   `json:"warnings,omitempty"`

	// Non-AWS OIDC trust facts (GCP Workload Identity Federation and Azure
	// federated identity credentials). They are optional and additive.
	GCPProviders              []GCPWorkloadProvider      `json:"gcp_providers,omitempty"`
	GCPServiceAccounts        []GCPServiceAccount        `json:"gcp_service_accounts,omitempty"`
	GCPBindings               []GCPBinding               `json:"gcp_bindings,omitempty"`
	AzureIdentities           []AzureIdentity            `json:"azure_identities,omitempty"`
	AzureFederatedCredentials []AzureFederatedCredential `json:"azure_federated_credentials,omitempty"`
	AzureRoleAssignments      []AzureRoleAssignment      `json:"azure_role_assignments,omitempty"`
}
