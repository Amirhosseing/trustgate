package terraform

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// Facts is the complete set of Terraform-derived facts for one scan: AWS IAM
// roles plus GCP Workload Identity Federation and Azure federated credential
// resources.
type Facts struct {
	Roles                     []model.Role
	GCPProviders              []model.GCPWorkloadProvider
	GCPServiceAccounts        []model.GCPServiceAccount
	GCPBindings               []model.GCPBinding
	AzureIdentities           []model.AzureIdentity
	AzureFederatedCredentials []model.AzureFederatedCredential
	AzureRoleAssignments      []model.AzureRoleAssignment
	Warnings                  []string
}

func evalStringMap(attr *hclsyntax.Attribute, ctx *hcl.EvalContext) (map[string]string, bool) {
	if attr == nil {
		return nil, false
	}
	v, diags := attr.Expr.Value(ctx)
	if diags.HasErrors() || !v.IsKnown() || v.IsNull() || !(v.Type().IsMapType() || v.Type().IsObjectType()) {
		return nil, false
	}
	out := map[string]string{}
	it := v.ElementIterator()
	for it.Next() {
		k, ev := it.Element()
		if k.Type() != cty.String || ev.IsNull() || !ev.IsKnown() || ev.Type() != cty.String {
			return nil, false
		}
		out[k.AsString()] = ev.AsString()
	}
	return out, true
}

// parseFederationResources extracts GCP WIF and Azure federated identity facts
// from already-parsed resource blocks. It never calls the network or cloud APIs.
func parseFederationResources(resources []tfResource, ctx *hcl.EvalContext) (Facts, []string) {
	var out Facts
	var warnings []string

	identityByKey := map[string]*model.AzureIdentity{}
	var identities []*model.AzureIdentity
	identityByPrincipal := map[string]*model.AzureIdentity{}
	poolIDs := map[string]string{}

	// Pass 1: identities, service accounts, providers.
	for _, r := range resources {
		source := fmt.Sprintf("%s: %s.%s", r.file, r.typ, r.name)
		body := r.block.Body
		switch r.typ {
		case "google_iam_workload_identity_pool":
			if id, ok := evalStringStrict(body.Attributes["workload_identity_pool_id"], ctx); ok && id != "" {
				poolIDs[r.name] = id
			}

		case "google_iam_workload_identity_pool_provider":
			p := model.GCPWorkloadProvider{Name: r.name, Resource: r.typ + "." + r.name, Source: source}
			p.ProviderID, _ = evalStringStrict(body.Attributes["provider_id"], ctx)
			if p.ProviderID == "" {
				p.ProviderID, _ = evalStringStrict(body.Attributes["workload_identity_pool_provider_id"], ctx)
			}
			if attr, ok := body.Attributes["workload_identity_pool_id"]; ok {
				ref, _ := evalStringRef(attr.Expr, ctx)
				p.PoolID = ref
				if key, ok := resourceKey(ref, "google_iam_workload_identity_pool"); ok {
					if id := poolIDs[key]; id != "" {
						p.PoolID = id
					}
				}
			}
			p.Project, _ = evalStringStrict(body.Attributes["project"], ctx)
			if attr, ok := body.Attributes["attribute_condition"]; ok {
				if s, ok := evalStringStrict(attr, ctx); ok {
					p.AttributeCondition = s
				} else {
					p.AttributeCondition = "<unresolved>"
					warnings = append(warnings, fmt.Sprintf("%s: attribute_condition could not be evaluated offline", source))
				}
			}
			if attr, ok := body.Attributes["attribute_mapping"]; ok {
				if m, ok := evalStringMap(attr, ctx); ok {
					p.AttributeMapping = m
				} else {
					warnings = append(warnings, fmt.Sprintf("%s: attribute_mapping could not be evaluated offline", source))
				}
			}
			for _, b := range body.Blocks {
				if b.Type != "oidc" {
					continue
				}
				if a, ok := b.Body.Attributes["issuer_uri"]; ok {
					p.IssuerURI, _ = evalStringStrict(a, ctx)
				}
				if a, ok := b.Body.Attributes["allowed_audiences"]; ok {
					if list, ok := evalStringList(a.Expr, ctx); ok {
						p.AllowedAudiences = append(p.AllowedAudiences, list...)
					} else {
						warnings = append(warnings, fmt.Sprintf("%s: oidc.allowed_audiences could not be evaluated offline", source))
					}
				}
			}
			sort.Strings(p.AllowedAudiences)
			out.GCPProviders = append(out.GCPProviders, p)

		case "google_service_account":
			sa := model.GCPServiceAccount{Name: r.name, Source: source}
			sa.AccountID, _ = evalStringStrict(body.Attributes["account_id"], ctx)
			sa.Project, _ = evalStringStrict(body.Attributes["project"], ctx)
			sa.Email, _ = evalStringStrict(body.Attributes["email"], ctx)
			if sa.Email == "" && sa.AccountID != "" && sa.Project != "" {
				sa.Email = sa.AccountID + "@" + sa.Project + ".iam.gserviceaccount.com"
			}
			out.GCPServiceAccounts = append(out.GCPServiceAccounts, sa)

		case "azurerm_user_assigned_identity":
			id := &model.AzureIdentity{Name: r.name, Source: source}
			if v, ok := evalStringStrict(body.Attributes["name"], ctx); ok && v != "" {
				id.Name = v
			}
			id.ResourceID, _ = evalStringStrict(body.Attributes["id"], ctx)
			id.PrincipalID, _ = evalStringStrict(body.Attributes["principal_id"], ctx)
			id.TenantID, _ = evalStringStrict(body.Attributes["tenant_id"], ctx)
			id.ResourceGroup, _ = evalStringStrict(body.Attributes["resource_group_name"], ctx)
			identityByKey[r.name] = id
			identities = append(identities, id)
			if id.PrincipalID != "" {
				identityByPrincipal[id.PrincipalID] = id
			}
		}
	}

	// Pass 2: bindings, federated credentials, role assignments.
	for _, r := range resources {
		source := fmt.Sprintf("%s: %s.%s", r.file, r.typ, r.name)
		body := r.block.Body
		switch r.typ {
		case "google_service_account_iam_member", "google_service_account_iam_binding":
			role, _ := evalStringStrict(body.Attributes["role"], ctx)
			saRef := ""
			for _, attrName := range []string{"service_account_id", "service_account"} {
				if attr, ok := body.Attributes[attrName]; ok {
					if ref, ok := evalStringRef(attr.Expr, ctx); ok && ref != "" {
						saRef = ref
						break
					}
				}
			}
			members := []string{}
			if attr, ok := body.Attributes["member"]; ok {
				if m, ok := evalStringRef(attr.Expr, ctx); ok && m != "" {
					members = append(members, m)
				}
			}
			if attr, ok := body.Attributes["members"]; ok {
				if list, ok := evalStringList(attr.Expr, ctx); ok {
					members = append(members, list...)
				} else {
					warnings = append(warnings, fmt.Sprintf("%s: members could not be evaluated offline", source))
				}
			}
			if len(members) == 0 {
				warnings = append(warnings, fmt.Sprintf("%s: no member could be evaluated offline", source))
			}
			for _, member := range members {
				b := model.GCPBinding{Role: role, Member: member, ServiceAccount: saRef, Source: source}
				if poolID, ok := wifPoolFromMember(member); ok {
					b.PoolID = poolID
				}
				out.GCPBindings = append(out.GCPBindings, b)
			}
			if strings.Contains(saRef, "google_service_account.") {
				// Keep the reference as-is; checks display it for traceability.
				_ = saRef
			}

		case "azurerm_federated_identity_credential":
			fc := model.AzureFederatedCredential{Name: r.name, Source: source}
			if v, ok := evalStringStrict(body.Attributes["name"], ctx); ok && v != "" {
				fc.Name = v
			}
			fc.Issuer, _ = evalStringStrict(body.Attributes["issuer"], ctx)
			fc.Subject, _ = evalStringStrict(body.Attributes["subject"], ctx)
			if attr, ok := body.Attributes["audience"]; ok {
				if list, ok := evalStringList(attr.Expr, ctx); ok {
					fc.Audiences = append(fc.Audiences, list...)
				} else {
					warnings = append(warnings, fmt.Sprintf("%s: audience could not be evaluated offline", source))
				}
			}
			if attr, ok := body.Attributes["audiences"]; ok {
				if list, ok := evalStringList(attr.Expr, ctx); ok {
					fc.Audiences = append(fc.Audiences, list...)
				} else {
					warnings = append(warnings, fmt.Sprintf("%s: audiences could not be evaluated offline", source))
				}
			}
			if len(fc.Audiences) > 0 {
				fc.Audience = fc.Audiences[0]
			}
			for _, attrName := range []string{"parent_id", "user_assigned_identity_id"} {
				if attr, ok := body.Attributes[attrName]; ok {
					if ref, ok := evalStringRef(attr.Expr, ctx); ok {
						if key, ok := resourceKey(ref, "azurerm_user_assigned_identity"); ok {
							fc.Identity = key
							break
						}
						if fc.ResourceID == "" {
							fc.ResourceID = ref
						}
					}
				}
			}
			if fc.Identity != "" {
				if id := identityByKey[fc.Identity]; id != nil && fc.ResourceID == "" {
					fc.ResourceID = id.ResourceID
				}
			}
			out.AzureFederatedCredentials = append(out.AzureFederatedCredentials, fc)

		case "azurerm_role_assignment":
			ra := model.AzureRoleAssignment{Source: source}
			ra.Role, _ = evalStringStrict(body.Attributes["role_definition_name"], ctx)
			if ra.Role == "" {
				ra.Role, _ = evalStringStrict(body.Attributes["role_definition_id"], ctx)
			}
			ra.Scope, _ = evalStringStrict(body.Attributes["scope"], ctx)
			if attr, ok := body.Attributes["principal_id"]; ok {
				if ref, ok := evalStringRef(attr.Expr, ctx); ok {
					if key, ok := resourceKey(ref, "azurerm_user_assigned_identity"); ok {
						ra.Identity = key
						if id := identityByKey[key]; id != nil {
							ra.PrincipalID = id.PrincipalID
						}
					} else if id := identityByPrincipal[ref]; id != nil {
						ra.Identity = id.Name
						ra.PrincipalID = ref
					} else {
						ra.PrincipalID = ref
					}
				}
			}
			out.AzureRoleAssignments = append(out.AzureRoleAssignments, ra)
		}
	}

	for _, id := range identities {
		out.AzureIdentities = append(out.AzureIdentities, *id)
	}
	sort.Slice(out.GCPProviders, func(i, j int) bool {
		if out.GCPProviders[i].Source != out.GCPProviders[j].Source {
			return out.GCPProviders[i].Source < out.GCPProviders[j].Source
		}
		return out.GCPProviders[i].Name < out.GCPProviders[j].Name
	})
	sort.Slice(out.GCPServiceAccounts, func(i, j int) bool {
		if out.GCPServiceAccounts[i].Source != out.GCPServiceAccounts[j].Source {
			return out.GCPServiceAccounts[i].Source < out.GCPServiceAccounts[j].Source
		}
		return out.GCPServiceAccounts[i].Name < out.GCPServiceAccounts[j].Name
	})
	sort.Slice(out.GCPBindings, func(i, j int) bool {
		if out.GCPBindings[i].Source != out.GCPBindings[j].Source {
			return out.GCPBindings[i].Source < out.GCPBindings[j].Source
		}
		if out.GCPBindings[i].Role != out.GCPBindings[j].Role {
			return out.GCPBindings[i].Role < out.GCPBindings[j].Role
		}
		return out.GCPBindings[i].Member < out.GCPBindings[j].Member
	})
	sort.Slice(out.AzureIdentities, func(i, j int) bool {
		if out.AzureIdentities[i].Source != out.AzureIdentities[j].Source {
			return out.AzureIdentities[i].Source < out.AzureIdentities[j].Source
		}
		return out.AzureIdentities[i].Name < out.AzureIdentities[j].Name
	})
	sort.Slice(out.AzureFederatedCredentials, func(i, j int) bool {
		if out.AzureFederatedCredentials[i].Source != out.AzureFederatedCredentials[j].Source {
			return out.AzureFederatedCredentials[i].Source < out.AzureFederatedCredentials[j].Source
		}
		return out.AzureFederatedCredentials[i].Name < out.AzureFederatedCredentials[j].Name
	})
	sort.Slice(out.AzureRoleAssignments, func(i, j int) bool {
		if out.AzureRoleAssignments[i].Source != out.AzureRoleAssignments[j].Source {
			return out.AzureRoleAssignments[i].Source < out.AzureRoleAssignments[j].Source
		}
		return out.AzureRoleAssignments[i].Role < out.AzureRoleAssignments[j].Role
	})
	return out, warnings
}

// wifPoolFromMember extracts the workload identity pool id from a WIF
// principalSet/principal member:
// principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/my-pool/attribute.sub/repo:...
func wifPoolFromMember(member string) (string, bool) {
	const marker = "/workloadIdentityPools/"
	i := strings.Index(member, marker)
	if i < 0 {
		return "", false
	}
	rest := member[i+len(marker):]
	if j := strings.Index(rest, "/"); j >= 0 {
		rest = rest[:j]
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}
