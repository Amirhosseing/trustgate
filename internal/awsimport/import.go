// Package awsimport models the trustgate.aws-import/v1 snapshot produced by
// `trustgate collect aws` and converts it into TrustGate's normalized model.
// Collection is read-only (IAM List/Get calls only) and uses a stdlib-only
// AWS SigV4 client.
package awsimport

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/oidc"
)

// SchemaV1 is the AWS import snapshot schema identifier.
const SchemaV1 = "trustgate.aws-import/v1"

// Import is a point-in-time snapshot of AWS IAM roles, their trust policies and
// attached/inline permission policies, plus account OIDC providers.
type Import struct {
	Schema        string         `json:"schema"`
	Provider      string         `json:"provider"`
	Account       string         `json:"account,omitempty"`
	Region        string         `json:"region,omitempty"`
	CollectedAt   string         `json:"collected_at"`
	Source        string         `json:"source,omitempty"` // live | fixture
	Roles         []Role         `json:"roles"`
	OIDCProviders []OIDCProvider `json:"oidc_providers,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
}

// Role is one IAM role with its parsed trust policy and permission policies.
type Role struct {
	Name             string                `json:"name"`
	ARN              string                `json:"arn,omitempty"`
	Path             string                `json:"path,omitempty"`
	RoleID           string                `json:"role_id,omitempty"`
	CreateDate       string                `json:"create_date,omitempty"`
	TrustPolicy      *model.PolicyDocument `json:"trust_policy,omitempty"`
	TrustPolicyError string                `json:"trust_policy_error,omitempty"`
	InlinePolicies   []Policy              `json:"inline_policies,omitempty"`
	AttachedPolicies []AttachedPolicy      `json:"attached_policies,omitempty"`
}

// Policy is an inline role policy.
type Policy struct {
	Name          string                `json:"name"`
	Document      *model.PolicyDocument `json:"document,omitempty"`
	DocumentError string                `json:"document_error,omitempty"`
}

// AttachedPolicy is a managed policy attached to a role. Document is the
// default policy version when it was readable in the snapshot.
type AttachedPolicy struct {
	Name          string                `json:"name"`
	ARN           string                `json:"arn"`
	Document      *model.PolicyDocument `json:"document,omitempty"`
	DocumentError string                `json:"document_error,omitempty"`
}

// OIDCProvider is an IAM OIDC identity provider.
type OIDCProvider struct {
	ARN            string   `json:"arn"`
	URL            string   `json:"url,omitempty"`
	ClientIDList   []string `json:"client_id_list,omitempty"`
	ThumbprintList []string `json:"thumbprint_list,omitempty"`
}

// Load reads and validates an import JSON file.
func Load(path string) (*Import, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	imp, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return imp, nil
}

// Parse validates and decodes an import snapshot.
func Parse(data []byte) (*Import, error) {
	var imp Import
	if err := json.Unmarshal(data, &imp); err != nil {
		return nil, fmt.Errorf("invalid AWS import JSON: %w", err)
	}
	if imp.Schema != SchemaV1 {
		return nil, fmt.Errorf("unsupported AWS import schema %q (want %s)", imp.Schema, SchemaV1)
	}
	if imp.Provider != "" && imp.Provider != "aws" {
		return nil, fmt.Errorf("unsupported AWS import provider %q (want aws)", imp.Provider)
	}
	imp.Provider = "aws"
	for i := range imp.Roles {
		if strings.TrimSpace(imp.Roles[i].Name) == "" {
			return nil, fmt.Errorf("AWS import role #%d has no name", i+1)
		}
	}
	sort.SliceStable(imp.Roles, func(i, j int) bool {
		if imp.Roles[i].Name != imp.Roles[j].Name {
			return imp.Roles[i].Name < imp.Roles[j].Name
		}
		return imp.Roles[i].ARN < imp.Roles[j].ARN
	})
	return &imp, nil
}

// SourcePrefix identifies roles that came from an AWS import snapshot.
const SourcePrefix = "aws-import: "

// Roles converts the snapshot into normalized model roles. Imported roles are
// merged with IaC roles by the scan pipeline; each carries Source
// "aws-import: <role name>" so it is distinguishable in reports.
func (i *Import) ModelRoles() ([]model.Role, []string) {
	if i == nil {
		return nil, nil
	}
	var out []model.Role
	var warnings []string
	for _, r := range i.Roles {
		account := i.Account
		if arnAcct := oidc.AccountFromARN(r.ARN); arnAcct != "" {
			account = arnAcct
		}
		role := model.Role{
			Name:    r.Name,
			Account: account,
			Source:  SourcePrefix + r.Name,
		}
		if r.ARN != "" {
			role.Source = SourcePrefix + r.ARN
		}
		if r.TrustPolicy != nil {
			role.Trust = *r.TrustPolicy
		} else if r.TrustPolicyError != "" {
			role.TrustError = r.TrustPolicyError
		} else {
			role.TrustError = "imported role has no trust policy"
		}
		for _, ip := range r.InlinePolicies {
			att := model.PolicyAttachment{Kind: "inline", Name: ip.Name, Source: role.Source, Document: ip.Document}
			if ip.Document == nil {
				if ip.DocumentError != "" {
					warnings = append(warnings, fmt.Sprintf("aws-import role %s inline policy %s: %s", r.Name, ip.Name, ip.DocumentError))
				}
				continue
			}
			role.Policies = append(role.Policies, att)
		}
		for _, ap := range r.AttachedPolicies {
			kind := "managed"
			// AWS-managed policies live under arn:aws:iam::aws:policy/; customer
			// managed policies have a 12-digit account.
			if strings.Contains(ap.ARN, ":policy/") && !strings.Contains(ap.ARN, ":iam::aws:policy/") {
				kind = "customer_managed"
			}
			att := model.PolicyAttachment{Kind: kind, Name: ap.Name, ARN: ap.ARN, Source: role.Source, Document: ap.Document}
			if ap.Document == nil && ap.DocumentError != "" {
				warnings = append(warnings, fmt.Sprintf("aws-import role %s attached policy %s: %s", r.Name, ap.Name, ap.DocumentError))
			}
			role.Policies = append(role.Policies, att)
		}
		out = append(out, role)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Source != out[b].Source {
			return out[a].Source < out[b].Source
		}
		return out[a].Name < out[b].Name
	})
	return out, warnings
}
