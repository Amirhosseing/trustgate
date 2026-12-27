package terraform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const federationTF = `
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github-pool"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_condition                = "assertion.sub == \"repo:acme/payments:ref:refs/heads/main\" && assertion.repository == \"acme/payments\""
  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
  }
  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = ["https://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/github-pool/providers/github"]
  }
}

resource "google_service_account" "deploy" {
  account_id = "deploy"
  project    = "demo-proj"
}

resource "google_service_account_iam_member" "wif" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/github-pool/attribute.repository/acme/payments"
}

resource "azurerm_user_assigned_identity" "deploy" {
  name                = "deploy-identity"
  resource_group_name = "rg-payments"
}

resource "azurerm_federated_identity_credential" "main" {
  name      = "github-main"
  parent_id = azurerm_user_assigned_identity.deploy.id
  issuer    = "https://token.actions.githubusercontent.com"
  subject   = "repo:acme/payments:ref:refs/heads/main"
  audience  = ["api://AzureADTokenExchange"]
}

resource "azurerm_role_assignment" "reader" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-payments"
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.deploy.principal_id
}
`

func TestParseFactsFederation(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.tf"), []byte(federationTF), 0o644); err != nil {
		t.Fatal(err)
	}
	facts, err := ParseFacts(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", facts.Warnings)
	}
	if len(facts.GCPProviders) != 1 {
		t.Fatalf("gcp providers = %+v", facts.GCPProviders)
	}
	p := facts.GCPProviders[0]
	if p.Name != "github" || p.Resource != "google_iam_workload_identity_pool_provider.github" || p.ProviderID != "github" {
		t.Errorf("provider identity = %+v", p)
	}
	if p.PoolID != "github-pool" {
		t.Errorf("pool id = %q, want resolved github-pool (got %q)", p.PoolID, p.PoolID)
	}
	if !strings.Contains(p.AttributeCondition, "repo:acme/payments:ref:refs/heads/main") {
		t.Errorf("attribute_condition = %q", p.AttributeCondition)
	}
	if p.AttributeMapping["google.subject"] != "assertion.sub" || p.AttributeMapping["attribute.repository"] != "assertion.repository" {
		t.Errorf("attribute_mapping = %v", p.AttributeMapping)
	}
	if p.IssuerURI != "https://token.actions.githubusercontent.com" || len(p.AllowedAudiences) != 1 {
		t.Errorf("oidc block = issuer %q audiences %v", p.IssuerURI, p.AllowedAudiences)
	}
	if p.Source != "main.tf: google_iam_workload_identity_pool_provider.github" {
		t.Errorf("source = %q", p.Source)
	}

	if len(facts.GCPServiceAccounts) != 1 || facts.GCPServiceAccounts[0].Email != "deploy@demo-proj.iam.gserviceaccount.com" {
		t.Errorf("service accounts = %+v", facts.GCPServiceAccounts)
	}
	if len(facts.GCPBindings) != 1 {
		t.Fatalf("bindings = %+v", facts.GCPBindings)
	}
	b := facts.GCPBindings[0]
	if b.Role != "roles/iam.workloadIdentityUser" || b.PoolID != "github-pool" || !strings.HasPrefix(b.Member, "principalSet://") {
		t.Errorf("binding = %+v", b)
	}
	if b.ServiceAccount != "google_service_account.deploy.name" {
		t.Errorf("binding service account ref = %q", b.ServiceAccount)
	}

	if len(facts.AzureIdentities) != 1 || facts.AzureIdentities[0].Name != "deploy-identity" {
		t.Errorf("azure identities = %+v", facts.AzureIdentities)
	}
	if len(facts.AzureFederatedCredentials) != 1 {
		t.Fatalf("azure credentials = %+v", facts.AzureFederatedCredentials)
	}
	fc := facts.AzureFederatedCredentials[0]
	if fc.Name != "github-main" || fc.Identity != "deploy" || fc.Issuer != "https://token.actions.githubusercontent.com" || fc.Subject != "repo:acme/payments:ref:refs/heads/main" || fc.Audience != "api://AzureADTokenExchange" {
		t.Errorf("federated credential = %+v", fc)
	}
	if len(facts.AzureRoleAssignments) != 1 {
		t.Fatalf("role assignments = %+v", facts.AzureRoleAssignments)
	}
	ra := facts.AzureRoleAssignments[0]
	if ra.Identity != "deploy" || ra.Role != "Reader" || !strings.HasSuffix(ra.Scope, "/resourceGroups/rg-payments") {
		t.Errorf("role assignment = %+v", ra)
	}
}

func TestParseFactsUnresolvedAndVariables(t *testing.T) {
	root := t.TempDir()
	tf := `
variable "subject" {
  default = "repo:acme/payments:ref:refs/heads/main"
}

resource "google_iam_workload_identity_pool_provider" "v" {
  workload_identity_pool_provider_id = "github"
  attribute_condition                = "assertion.sub == \"${var.subject}\""
  attribute_mapping = {
    "google.subject" = "assertion.sub"
  }
  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = ["aud"]
  }
}

resource "google_iam_workload_identity_pool_provider" "dynamic" {
  workload_identity_pool_provider_id = "github"
  attribute_condition                = google_iam_workload_identity_pool_provider.other.attribute_condition
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "azurerm_federated_identity_credential" "dyn" {
  name      = "dyn"
  parent_id = azurerm_user_assigned_identity.missing.id
  issuer    = "https://token.actions.githubusercontent.com"
  subject   = "repo:acme/payments:ref:refs/heads/main"
  audience  = ["api://AzureADTokenExchange"]
}
`
	if err := os.WriteFile(filepath.Join(root, "f.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}
	facts, err := ParseFacts(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.GCPProviders) != 2 {
		t.Fatalf("providers = %+v", facts.GCPProviders)
	}
	var byName = map[string]struct{ cond, pool string }{}
	for _, p := range facts.GCPProviders {
		byName[p.Name] = struct{ cond, pool string }{p.AttributeCondition, p.PoolID}
	}
	if got := byName["v"].cond; got != `assertion.sub == "repo:acme/payments:ref:refs/heads/main"` {
		t.Errorf("variable-resolved condition = %q", got)
	}
	if got := byName["dynamic"].cond; got != "<unresolved>" {
		t.Errorf("unresolved condition = %q, want <unresolved>", got)
	}
	if !strings.Contains(strings.Join(facts.Warnings, "\n"), "attribute_condition could not be evaluated offline") {
		t.Errorf("expected unresolved warning, got %v", facts.Warnings)
	}
	if len(facts.AzureFederatedCredentials) != 1 || facts.AzureFederatedCredentials[0].Identity != "missing" {
		t.Errorf("azure credentials = %+v", facts.AzureFederatedCredentials)
	}
}

func TestParseDirStillReturnsRolesOnly(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.tf"), []byte(federationTF), 0o644); err != nil {
		t.Fatal(err)
	}
	roles, warnings, err := ParseDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 0 || len(warnings) != 0 {
		t.Errorf("ParseDir on federation-only file = roles %v warnings %v", roles, warnings)
	}
}
