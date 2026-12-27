package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

func sampleReport(t *testing.T) ScanReport {
	t.Helper()
	const providerARN = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
	role := model.Role{
		Name: "deploy", Source: "infra/main.tf: aws_iam_role.deploy",
		Trust: model.PolicyDocument{Version: "2012-10-17", Statement: []model.Statement{{
			Effect:    "Allow",
			Principal: model.Principal{Federated: model.StringList{providerARN}},
			Action:    model.StringList{"sts:AssumeRoleWithWebIdentity"},
			Condition: map[string]map[string]model.StringList{
				"StringLike": {"token.actions.githubusercontent.com:sub": {"repo:acme/payments:*"}},
			},
		}}},
		Policies: []model.PolicyAttachment{{Kind: "managed", Name: "AdministratorAccess", ARN: "arn:aws:iam::aws:policy/AdministratorAccess", Source: "infra/main.tf: aws_iam_role.deploy"}},
	}
	job := model.Job{
		ID: "deploy", Permissions: model.Permissions{Scopes: map[string]string{"id-token": "write"}, Explicit: true}, OIDCWrite: true,
		OIDCUsage: []model.OIDCAssumption{{Step: "creds", RoleARN: "arn:aws:iam::111122223333:role/deploy", Audience: "sts.amazonaws.com", Provider: "github"}},
	}
	missing := model.Job{
		ID: "missing", Permissions: model.Permissions{Scopes: map[string]string{"id-token": "write"}, Explicit: true}, OIDCWrite: true,
		OIDCUsage: []model.OIDCAssumption{{Step: "other", RoleARN: "arn:aws:iam::111122223333:role/not-in-repo", Audience: "sts.amazonaws.com", Provider: "github"}},
	}
	wf := model.Workflow{
		Path: ".github/workflows/deploy.yml", Name: "Deploy",
		Triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}},
		Jobs:     []model.Job{job, missing},
	}
	m := model.Model{
		Repository: model.Repository{Owner: "acme", Name: "payments", DefaultBranch: "main"},
		Workflows:  []model.Workflow{wf}, Roles: []model.Role{role},
		Warnings: []string{"model warning"},
	}
	res := graph.Build(m, &scancontext.Context{})
	findings := checks.Analyze(m, res, nil)
	return Build(BuildOptions{
		Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", Model: m, Graph: res, Findings: findings,
		Warnings: []string{"model warning", "second warning", "second warning"},
	})
}

func TestBuildAndTextReport(t *testing.T) {
	r := sampleReport(t)
	if r.Schema != SchemaV1 || r.Tool.Name != "trustgate" || r.Tool.Version != "test" || r.GeneratedAt != "2026-12-17T00:00:00Z" {
		t.Errorf("header = %+v", r)
	}
	s := r.Summary
	if s.Workflows != 1 || s.Jobs != 2 || s.OIDCJobs != 2 || s.Roles != 1 || s.OIDCReachableRoles != 1 {
		t.Errorf("summary counts = %+v", s)
	}
	if s.Findings != 3 || s.Critical != 1 || s.High != 1 || s.Medium != 1 || s.ReachabilityPaths != 1 || s.UnresolvedRoleRefs != 1 {
		t.Errorf("summary findings = %+v", s)
	}
	wantOrder := []string{"TG-010", "TG-001", "TG-002"}
	if len(r.Findings) != len(wantOrder) {
		t.Fatalf("findings = %+v", r.Findings)
	}
	for i, want := range wantOrder {
		if r.Findings[i].RuleID != want {
			t.Errorf("finding[%d] = %s, want %s", i, r.Findings[i].RuleID, want)
		}
	}
	wantWarnings := []string{"model warning", "second warning"}
	if len(r.Warnings) != len(wantWarnings) || r.Warnings[0] != wantWarnings[0] || r.Warnings[1] != wantWarnings[1] {
		t.Errorf("warnings = %v", r.Warnings)
	}
	text := RenderText(r)
	for _, want := range []string{
		"TrustGate test", "Repository: acme/payments", "default branch: main", "Context: not provided",
		"[CRITICAL] TG-010", "Path:", "Evidence:", "Recommendation:",
		"Unresolved role references", "deploy.yml#missing", "arn:aws:iam::111122223333:role/not-in-repo",
		"Warnings:", "second warning",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}
}

func TestJSONMarkdownSARIFMermaid(t *testing.T) {
	r := sampleReport(t)
	js, err := RenderJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(js, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["schema"] != SchemaV1 {
		t.Errorf("json schema = %v", parsed["schema"])
	}

	md := RenderMarkdown(r)
	for _, want := range []string{
		"# TrustGate report", "**3 finding(s):** 1 critical, 1 high, 1 medium, 0 low",
		"### CRITICAL — Administrator policy attached to role", "**Path:**", "**Evidence:**",
		"## Roles", "## Reachability paths", "## Unresolved role references", "## Warnings", "`acme/payments`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}

	sarifBytes, err := RenderSARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	var sarif struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation *struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
					LogicalLocations []struct {
						FullyQualifiedName string `json:"fullyQualifiedName"`
					} `json:"logicalLocations"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatalf("invalid SARIF: %v", err)
	}
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 {
		t.Fatalf("SARIF header = %+v", sarif)
	}
	if len(sarif.Runs[0].Tool.Driver.Rules) != len(checks.Rules()) {
		t.Errorf("SARIF rules = %d, want %d", len(sarif.Runs[0].Tool.Driver.Rules), len(checks.Rules()))
	}
	if len(sarif.Runs[0].Results) != 3 {
		t.Fatalf("SARIF results = %d", len(sarif.Runs[0].Results))
	}
	wantLevels := map[string]string{"TG-010": "error", "TG-001": "error", "TG-002": "warning"}
	for _, res := range sarif.Runs[0].Results {
		if res.Level != wantLevels[res.RuleID] {
			t.Errorf("SARIF %s level = %q", res.RuleID, res.Level)
		}
		if res.Message.Text == "" || res.PartialFingerprints["trustgateFindingId"] == "" {
			t.Errorf("SARIF result incomplete: %+v", res)
		}
		if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation == nil || res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "infra/main.tf" {
			t.Errorf("SARIF locations for %s = %+v", res.RuleID, res.Locations)
		}
		if len(res.Locations[0].LogicalLocations) == 0 {
			t.Errorf("SARIF logical locations missing for %s", res.RuleID)
		}
	}

	g := graph.Graph{
		Nodes: []graph.Node{
			{ID: "repo:acme/payments", Type: "repository", Label: "acme/payments"},
			{ID: "workflow:.github/workflows/deploy.yml", Type: "workflow", Label: "Deploy (.github/workflows/deploy.yml)"},
			{ID: "subject:repo:acme/payments:ref:refs/heads/main", Type: "subject", Label: "repo:acme/payments:ref:refs/heads/main"},
			{ID: "role:arn:aws:iam::111122223333:role/deploy", Type: "role", Label: "arn:aws:iam::111122223333:role/deploy"},
			{ID: "policy:0:0", Type: "policy", Label: "AdministratorAccess"},
		},
		Edges: []graph.Edge{
			{From: "repo:acme/payments", To: "workflow:.github/workflows/deploy.yml", Label: "contains"},
			{From: "workflow:.github/workflows/deploy.yml", To: "subject:repo:acme/payments:ref:refs/heads/main", Label: "can obtain (push)"},
			{From: "subject:repo:acme/payments:ref:refs/heads/main", To: "role:arn:aws:iam::111122223333:role/deploy", Label: "trust statement #1"},
			{From: "role:arn:aws:iam::111122223333:role/deploy", To: "policy:0:0", Label: "attached"},
		},
	}
	mermaid := RenderMermaid(g)
	for _, want := range []string{"flowchart LR", "repo:acme/payments", "arn:aws:iam::111122223333:role/deploy", "classDef role", "-->|contains|"} {
		if !strings.Contains(mermaid, want) {
			t.Errorf("mermaid missing %q:\n%s", want, mermaid)
		}
	}
}

func TestEmptyReport(t *testing.T) {
	r := Build(BuildOptions{Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", Model: model.Model{Repository: model.Repository{Owner: "acme", Name: "empty"}}})
	if !strings.Contains(RenderText(r), "No findings.") {
		t.Error("empty text report should say No findings.")
	}
	md := RenderMarkdown(r)
	if !strings.Contains(md, "**No findings.**") || !strings.Contains(md, "No IAM roles parsed.") {
		t.Errorf("empty markdown = %s", md)
	}
	sarif, err := RenderSARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Runs []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 0 {
		t.Errorf("empty SARIF results = %+v", parsed)
	}
	if mm := RenderMermaid(graph.Graph{}); !strings.HasPrefix(mm, "flowchart LR") {
		t.Errorf("empty mermaid = %q", mm)
	}
}
