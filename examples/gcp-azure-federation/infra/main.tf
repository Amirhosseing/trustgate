# GCP Workload Identity Federation provider with a wildcard subject condition
# (TG-011) and an Azure federated identity credential with a wildcard subject
# (TG-012), both reachable from a pull_request_target workflow (TG-013).

resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github-pool"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_condition                = "assertion.sub == \"repo:acme/payments:*\""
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
  account_id   = "deploy"
  display_name = "deploy"
}

resource "google_service_account_iam_member" "wif" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/github-pool/attribute.sub/repo:acme/payments:*"
}

resource "azurerm_user_assigned_identity" "deploy" {
  name                = "deploy-identity"
  resource_group_name = "rg-payments"
}

resource "azurerm_federated_identity_credential" "github" {
  name      = "github-any-ref"
  parent_id = azurerm_user_assigned_identity.deploy.id
  issuer    = "https://token.actions.githubusercontent.com"
  subject   = "repo:acme/payments:*"
  audience  = ["api://AzureADTokenExchange"]
}

resource "azurerm_role_assignment" "contributor" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000000"
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.deploy.principal_id
}
