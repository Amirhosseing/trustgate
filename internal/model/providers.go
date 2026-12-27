package model

// GCPWorkloadProvider is a google_iam_workload_identity_pool_provider
// configured for GitHub Actions OIDC (or another issuer).
type GCPWorkloadProvider struct {
	// Name is the Terraform resource label (for example "github").
	Name string `json:"name"`
	// Resource is the Terraform address (google_iam_workload_identity_pool_provider.github).
	Resource string `json:"resource,omitempty"`
	// ProviderID is the provider_id attribute (for example "github").
	ProviderID string `json:"provider_id,omitempty"`
	// PoolID is the workload identity pool id the provider belongs to.
	PoolID string `json:"pool_id,omitempty"`
	// Project is the project attribute/number when literal.
	Project string `json:"project,omitempty"`
	// IssuerURI is the OIDC issuer configured on the provider.
	IssuerURI string `json:"issuer_uri,omitempty"`
	// AttributeCondition is the CEL condition, or "<unresolved>" when the
	// expression could not be evaluated offline. Empty means absent.
	AttributeCondition string            `json:"attribute_condition,omitempty"`
	AttributeMapping   map[string]string `json:"attribute_mapping,omitempty"`
	AllowedAudiences   []string          `json:"allowed_audiences,omitempty"`
	// Source is "<file>: <terraform address>".
	Source string `json:"source"`
}

// GCPServiceAccount is a google_service_account resource.
type GCPServiceAccount struct {
	Name      string `json:"name"`
	AccountID string `json:"account_id,omitempty"`
	Email     string `json:"email,omitempty"`
	Project   string `json:"project,omitempty"`
	Source    string `json:"source"`
}

// GCPBinding is a google_service_account_iam_member or _binding entry.
type GCPBinding struct {
	Role           string `json:"role"`
	Member         string `json:"member"`
	ServiceAccount string `json:"service_account,omitempty"`
	PoolID         string `json:"pool_id,omitempty"`
	Source         string `json:"source"`
}

// AzureIdentity is an azurerm_user_assigned_identity resource.
type AzureIdentity struct {
	Name          string `json:"name"`
	ResourceID    string `json:"resource_id,omitempty"`
	PrincipalID   string `json:"principal_id,omitempty"`
	TenantID      string `json:"tenant_id,omitempty"`
	ResourceGroup string `json:"resource_group,omitempty"`
	Source        string `json:"source"`
}

// AzureFederatedCredential is an azurerm_federated_identity_credential.
type AzureFederatedCredential struct {
	Name       string   `json:"name"`
	Identity   string   `json:"identity,omitempty"` // azurerm_user_assigned_identity resource label
	ResourceID string   `json:"resource_id,omitempty"`
	Issuer     string   `json:"issuer"`
	Subject    string   `json:"subject"`
	Audience   string   `json:"audience,omitempty"`
	Audiences  []string `json:"audiences,omitempty"`
	Source     string   `json:"source"`
}

// AzureRoleAssignment is an azurerm_role_assignment bound to a user-assigned identity.
type AzureRoleAssignment struct {
	Identity    string `json:"identity,omitempty"` // identity resource label when resolvable
	PrincipalID string `json:"principal_id,omitempty"`
	Role        string `json:"role,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Source      string `json:"source"`
}
