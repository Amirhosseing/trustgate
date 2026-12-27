package checks

import (
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

func gcpProvider(cond string) model.GCPWorkloadProvider {
	return model.GCPWorkloadProvider{
		Name: "github", ProviderID: "github", PoolID: "github-pool",
		IssuerURI:          "https://token.actions.githubusercontent.com",
		AttributeCondition: cond,
		AttributeMapping: map[string]string{
			"google.subject":       "assertion.sub",
			"attribute.repository": "assertion.repository",
		},
		AllowedAudiences: []string{"https://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/github-pool/providers/github"},
		Source:           "infra/gcp.tf: google_iam_workload_identity_pool_provider.github",
	}
}

func TestExtractCELSubLiterals(t *testing.T) {
	cases := []struct {
		name string
		cond string
		want []celLiteral
	}{
		{"exact", `assertion.sub == "repo:acme/payments:ref:refs/heads/main"`, []celLiteral{{Op: "==", Val: "repo:acme/payments:ref:refs/heads/main"}}},
		{"or of exacts", `assertion.sub == "repo:acme/payments:ref:refs/heads/main" || assertion.sub == "repo:acme/payments:environment:prod"`, []celLiteral{
			{Op: "==", Val: "repo:acme/payments:ref:refs/heads/main"},
			{Op: "==", Val: "repo:acme/payments:environment:prod"},
		}},
		{"startsWith", `assertion.sub.startsWith("repo:acme/payments:") && assertion.repository == "acme/payments"`, []celLiteral{{Op: "startsWith", Val: "repo:acme/payments:"}}},
		{"matches", `assertion.sub.matches("^repo:acme/payments:ref:refs/heads/main$")`, []celLiteral{{Op: "matches", Val: "^repo:acme/payments:ref:refs/heads/main$"}}},
		{"negated only", `assertion.sub != "repo:evil/repo:pull_request"`, []celLiteral{{Op: "!=", Val: "repo:evil/repo:pull_request"}}},
		{"no sub", `assertion.repository == "acme/payments"`, nil},
		{"escaped quote", `assertion.sub == "repo:acme/payments:ref:refs/heads/main" && assertion.aud == "x"`, []celLiteral{{Op: "==", Val: "repo:acme/payments:ref:refs/heads/main"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractCELSubLiterals(tc.cond)
			if len(got) != len(tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("literal %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestAnalyzeGCPProviderCondition(t *testing.T) {
	cases := []struct {
		name     string
		cond     string
		wantNil  bool
		wantSev  string
		wantText string
	}{
		{"exact subject ok", `assertion.sub == "repo:acme/payments:ref:refs/heads/main" && assertion.repository == "acme/payments"`, true, "", ""},
		{"two exact subjects ok", `assertion.sub == "repo:acme/payments:ref:refs/heads/main" || assertion.sub == "repo:acme/payments:environment:prod"`, true, "", ""},
		{"missing condition", "", false, "high", "no attribute_condition"},
		{"no sub mention", `assertion.repository == "acme/payments"`, false, "high", "does not constrain assertion.sub"},
		{"wildcard literal", `assertion.sub == "repo:acme/payments:*"`, false, "high", "wildcard"},
		{"prefix only", `assertion.sub.startsWith("repo:acme/payments:")`, false, "high", "broad or wildcard"},
		{"contains repo", `assertion.sub.contains("repo:acme/payments")`, false, "high", "broad or wildcard"},
		{"regex", `assertion.sub.matches("^repo:acme/payments:.*$")`, false, "high", "broad or wildcard"},
		{"negated only", `assertion.sub != "repo:evil/repo:pull_request"`, false, "high", "negated"},
		{"unresolved offline", "<unresolved>", false, "medium", "could not be evaluated offline"},
		{"pull_request exact still reported by TG-013 not TG-011", `assertion.sub == "repo:acme/payments:pull_request"`, true, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AnalyzeGCPProviderCondition(gcpProvider(tc.cond))
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected no finding, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected finding")
			}
			if got.Severity != tc.wantSev || !strings.Contains(got.Reason, tc.wantText) {
				t.Errorf("got sev=%s reason=%q, want sev=%s text=%q", got.Severity, got.Reason, tc.wantSev, tc.wantText)
			}
		})
	}
	// A non-GitHub issuer is out of scope for TG-011.
	p := gcpProvider("")
	p.IssuerURI = "https://accounts.google.com"
	if got := AnalyzeGCPProviderCondition(p); got != nil {
		t.Errorf("non-GitHub issuer should be skipped, got %+v", got)
	}
}

func TestGCPConditionMatchesSubject(t *testing.T) {
	exact := gcpProvider(`assertion.sub == "repo:acme/payments:pull_request"`)
	if !gcpConditionMatches(exact, "repo:acme/payments:pull_request") {
		t.Error("exact pull_request subject should match")
	}
	if gcpConditionMatches(exact, "repo:acme/payments:ref:refs/heads/main") {
		t.Error("different subject must not match")
	}
	mainOnly := gcpProvider(`assertion.sub == "repo:acme/payments:ref:refs/heads/main"`)
	if gcpConditionMatches(mainOnly, "repo:acme/payments:pull_request") {
		t.Error("main-only condition must not match pull_request")
	}
	noCond := gcpProvider("")
	if !gcpConditionMatches(noCond, "repo:acme/payments:pull_request") {
		t.Error("unconstrained provider matches any subject")
	}
}

func azureCred(subject, issuer, audience string) model.AzureFederatedCredential {
	fc := model.AzureFederatedCredential{
		Name: "deploy", Identity: "deploy", Issuer: issuer, Subject: subject, Audience: audience,
		Source: "infra/azure.tf: azurerm_federated_identity_credential.deploy",
	}
	if audience != "" {
		fc.Audiences = []string{audience}
	}
	return fc
}

func TestAnalyzeAzureFederatedCredential(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	const aud = "api://AzureADTokenExchange"
	cases := []struct {
		name     string
		subject  string
		issuer   string
		audience string
		wantNil  bool
		wantSev  string
		wantText string
	}{
		{"exact branch ok", "repo:acme/payments:ref:refs/heads/main", issuer, aud, true, "", ""},
		{"exact environment ok", "repo:acme/payments:environment:prod", issuer, aud, true, "", ""},
		{"exact tag ok", "repo:acme/payments:ref:refs/tags/v1.0.0", issuer, aud, true, "", ""},
		{"wildcard", "repo:acme/payments:*", issuer, aud, false, "high", "wildcards"},
		{"repo only", "repo:acme/payments", issuer, aud, false, "high", "does not pin a ref or environment"},
		{"repo bare with colon", "repo:acme/payments:", issuer, aud, false, "high", "does not pin a ref or environment"},
		{"non-repo subject", "service:acme", issuer, aud, false, "high", "not a recognized GitHub repository subject"},
		{"wrong issuer", "repo:acme/payments:ref:refs/heads/main", "https://evil.example.com", aud, false, "high", "not GitHub's OIDC issuer"},
		{"empty issuer", "repo:acme/payments:ref:refs/heads/main", "", aud, false, "high", "not GitHub's OIDC issuer"},
		{"wrong audience", "repo:acme/payments:ref:refs/heads/main", issuer, "api://wrong", false, "high", "is not api://AzureADTokenExchange"},
		{"empty audience", "repo:acme/payments:ref:refs/heads/main", issuer, "", false, "high", "is not api://AzureADTokenExchange"},
		{"pull_request", "repo:acme/payments:pull_request", issuer, aud, false, "high", "pull_request event"},
		{"empty subject", "", issuer, aud, false, "high", "empty subject"},
		{"unknown claim", "repo:acme/payments:branch:main", issuer, aud, false, "high", "unexpected claim"},
		{"empty branch", "repo:acme/payments:ref:refs/heads/", issuer, aud, false, "high", "empty branch name"},
		{"non-repo subject", "repo:acme/payments", issuer, aud, false, "high", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AnalyzeAzureFederatedCredential(azureCred(tc.subject, tc.issuer, tc.audience))
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected no finding, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected finding")
			}
			if got.Severity != tc.wantSev || !strings.Contains(got.Reason, tc.wantText) {
				t.Errorf("got sev=%s reason=%q, want sev=%s text=%q", got.Severity, got.Reason, tc.wantSev, tc.wantText)
			}
		})
	}
}

func TestFederationChecksEndToEnd(t *testing.T) {
	pWildcard := gcpProvider(`assertion.sub == "repo:acme/payments:*"`)
	pExact := gcpProvider(`assertion.sub == "repo:acme/payments:ref:refs/heads/main"`)
	pExact.Source = "infra/gcp-main.tf: google_iam_workload_identity_pool_provider.main"
	pPR := gcpProvider(`assertion.sub == "repo:acme/payments:pull_request"`)
	pPR.Source = "infra/gcp-pr.tf: google_iam_workload_identity_pool_provider.pr"

	fcBad := azureCred("repo:acme/payments:*", "https://token.actions.githubusercontent.com", "api://AzureADTokenExchange")
	fcPR := azureCred("repo:acme/payments:pull_request", "https://token.actions.githubusercontent.com", "api://AzureADTokenExchange")
	fcPR.Name = "pr-cred"
	fcPR.Source = "infra/azure-pr.tf: azurerm_federated_identity_credential.pr"
	fcExact := azureCred("repo:acme/payments:ref:refs/heads/main", "https://token.actions.githubusercontent.com", "api://AzureADTokenExchange")
	fcExact.Name = "main-cred"
	fcExact.Source = "infra/azure-main.tf: azurerm_federated_identity_credential.main"

	m := model.Model{
		Repository:   model.Repository{Owner: "acme", Name: "payments", DefaultBranch: "main"},
		GCPProviders: []model.GCPWorkloadProvider{pWildcard, pExact, pPR},
		GCPBindings: []model.GCPBinding{{
			Role: "roles/iam.workloadIdentityUser", Member: "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github-pool/attribute.sub/repo:acme/payments:pull_request",
			PoolID: "github-pool", Source: "infra/gcp.tf: google_service_account_iam_member.wif",
		}},
		AzureFederatedCredentials: []model.AzureFederatedCredential{fcBad, fcPR, fcExact},
		AzureRoleAssignments: []model.AzureRoleAssignment{{
			Identity: "deploy", Role: "Contributor", Scope: "/subscriptions/00000000-0000-0000-0000-000000000000",
			Source: "infra/azure.tf: azurerm_role_assignment.deploy",
		}},
		Workflows: []model.Workflow{{
			Path:     ".github/workflows/pr.yml",
			Triggers: []model.Trigger{{Event: "pull_request_target"}},
			Jobs: []model.Job{{
				ID: "deploy", OIDCWrite: true,
				CloudLogins: []model.CloudLogin{
					{Provider: "gcp", Step: "auth", Uses: "google-github-actions/auth@v2"},
					{Provider: "azure", Step: "login", Uses: "azure/login@v2"},
				},
			}},
		}},
	}
	res := graph.Build(m, &scancontext.Context{})
	fs := Analyze(m, res, &scancontext.Context{})

	// Expected:
	// TG-011: pWildcard only (1, high); exact pExact/pPR are clean for TG-011.
	// TG-012: fcBad (wildcard) + fcPR (pull_request) = 2, high; fcExact is clean.
	// TG-013: pPR and pWildcard via GCP (2), fcBad (wildcard accepts
	// pull_request) and fcPR via Azure (2) = 4, all critical.
	if got := countRule(fs, "TG-011"); got != 1 {
		t.Errorf("TG-011 count = %d, want 1: %+v", got, fs)
	}
	if got := countRule(fs, "TG-012"); got != 2 {
		t.Errorf("TG-012 count = %d, want 2 (wildcard + pull_request): %+v", got, fs)
	}
	if got := countRule(fs, "TG-013"); got != 4 {
		t.Errorf("TG-013 count = %d, want 4: %+v", got, fs)
	}
	for _, f := range fs {
		switch f.RuleID {
		case "TG-011":
			if f.Provider != "gcp" || f.Severity != "high" || !strings.Contains(f.Message, "wildcard") {
				t.Errorf("TG-011 = %+v", f)
			}
			if len(f.Path) == 0 || len(f.Evidence) == 0 {
				t.Errorf("TG-011 missing path/evidence: %+v", f)
			}
		case "TG-012":
			if f.Provider != "azure" || f.Severity != "high" {
				t.Errorf("TG-012 = %+v", f)
			}
			if strings.Contains(f.Message, "main-cred") {
				t.Errorf("exact main credential should not be reported: %+v", f)
			}
		case "TG-013":
			if f.Severity != "critical" || f.Workflow != ".github/workflows/pr.yml" || f.Job != "deploy" {
				t.Errorf("TG-013 = %+v", f)
			}
			if f.Provider != "gcp" && f.Provider != "azure" {
				t.Errorf("TG-013 provider = %q", f.Provider)
			}
			if f.Provider == "azure" && !strings.Contains(f.Message, "pr-cred") && !strings.Contains(f.Message, "azure.tf") {
				t.Errorf("azure TG-013 should reference a trusting credential: %+v", f)
			}
			if f.Provider == "gcp" && !strings.Contains(f.Message, "gcp-pr.tf") && !strings.Contains(f.Message, "gcp.tf") {
				t.Errorf("gcp TG-013 should reference a trusting provider: %+v", f)
			}
		}
	}
	// pull_request (non-target) is high, not critical.
	m.Workflows[0].Triggers = []model.Trigger{{Event: "pull_request"}}
	fs2 := Analyze(m, graph.Build(m, &scancontext.Context{}), &scancontext.Context{})
	for _, f := range fs2 {
		if f.RuleID == "TG-013" && f.Severity != "high" {
			t.Errorf("pull_request TG-013 severity = %q, want high", f.Severity)
		}
	}
	// A push-only workflow produces no TG-013.
	m.Workflows[0].Triggers = []model.Trigger{{Event: "push", Branches: []string{"main"}}}
	fs3 := Analyze(m, graph.Build(m, &scancontext.Context{}), &scancontext.Context{})
	if got := countRule(fs3, "TG-013"); got != 0 {
		t.Errorf("push-only TG-013 count = %d, want 0", got)
	}
	// No id-token: write means no TG-013 (and TG-004 reports the unused permission
	// only when no login is present; here login is present, so no TG-004).
	m.Workflows[0].Triggers = []model.Trigger{{Event: "pull_request_target"}}
	m.Workflows[0].Jobs[0].OIDCWrite = false
	fs4 := Analyze(m, graph.Build(m, &scancontext.Context{}), &scancontext.Context{})
	if got := countRule(fs4, "TG-013"); got != 0 {
		t.Errorf("no id-token TG-013 count = %d, want 0", got)
	}
	// GCP provider without a GitHub issuer must not be reachable from PRs.
	pOther := gcpProvider("")
	pOther.IssuerURI = "https://accounts.google.com"
	m.GCPProviders = []model.GCPWorkloadProvider{pOther}
	m.AzureFederatedCredentials = nil
	m.Workflows[0].Jobs[0].OIDCWrite = true
	fs5 := Analyze(m, graph.Build(m, &scancontext.Context{}), &scancontext.Context{})
	if got := countRule(fs5, "TG-013"); got != 0 {
		t.Errorf("non-GitHub GCP issuer TG-013 count = %d, want 0", got)
	}
	if got := countRule(fs5, "TG-011"); got != 0 {
		t.Errorf("non-GitHub GCP issuer TG-011 count = %d, want 0", got)
	}
}
