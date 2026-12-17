package fix

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

func TestGenerateAndRender(t *testing.T) {
	const providerARN = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
	role := model.Role{
		Name: "deploy-role", Source: "infra/main.tf: aws_iam_role.deploy",
		Trust: model.PolicyDocument{
			Version: "2012-10-17",
			Statement: []model.Statement{
				{
					Effect:    "Allow",
					Principal: model.Principal{Federated: model.StringList{providerARN}},
					Action:    model.StringList{"sts:AssumeRoleWithWebIdentity"},
					Condition: map[string]map[string]model.StringList{
						"StringLike": {"token.actions.githubusercontent.com:sub": {"repo:acme/payments:*"}},
					},
				},
				{
					Effect:    "Allow",
					Principal: model.Principal{Service: model.StringList{"ec2.amazonaws.com"}},
					Action:    model.StringList{"sts:AssumeRole"},
				},
			},
		},
	}
	wfScoped := model.Workflow{
		Path:        ".github/workflows/deploy.yml",
		Triggers:    []model.Trigger{{Event: "push", Branches: []string{"main"}}},
		Permissions: model.Permissions{Scopes: map[string]string{"id-token": "write", "contents": "read"}, Explicit: true},
		Jobs: []model.Job{
			{
				ID: "deploy", Environment: "prod", OIDCWrite: true,
				Permissions: model.Permissions{Scopes: map[string]string{"id-token": "write", "contents": "read"}, Explicit: true},
				OIDCUsage: []model.OIDCAssumption{{
					Step: "creds", RoleARN: "arn:aws:iam::111122223333:role/deploy-role", Audience: "sts.amazonaws.com", Provider: "github",
				}},
			},
			{
				ID: "lint", OIDCWrite: true,
				Permissions: model.Permissions{Scopes: map[string]string{"id-token": "write", "contents": "read"}, Explicit: true},
				Steps:       []model.Step{{Run: "go test ./..."}},
			},
		},
	}
	wfWildcard := model.Workflow{
		Path:     ".github/workflows/any-branch.yml",
		Triggers: []model.Trigger{{Event: "push"}},
		Jobs: []model.Job{{
			ID: "deploy", OIDCWrite: true,
			Permissions: model.Permissions{Scopes: map[string]string{"id-token": "write"}, Explicit: true},
			OIDCUsage: []model.OIDCAssumption{{
				Step: "creds", RoleARN: "arn:aws:iam::111122223333:role/deploy-role", Audience: "sts.amazonaws.com", Provider: "github",
			}},
		}},
	}
	m := model.Model{
		Repository: model.Repository{Owner: "acme", Name: "payments", DefaultBranch: "main"},
		Workflows:  []model.Workflow{wfScoped, wfWildcard},
		Roles:      []model.Role{role},
	}
	res := graph.Build(m, &scancontext.Context{})
	plan := Generate(m, res)

	if len(plan.Roles) != 1 {
		t.Fatalf("roles = %d", len(plan.Roles))
	}
	rf := plan.Roles[0]
	if rf.RoleARN != "arn:aws:iam::111122223333:role/deploy-role" || rf.ProviderARN != providerARN {
		t.Errorf("role fix identity = %+v", rf)
	}
	if len(rf.Subjects) != 3 {
		t.Fatalf("subjects = %+v", rf.Subjects)
	}
	var exactEnv, wildHeads, wildTags bool
	for _, sf := range rf.Subjects {
		if sf.Pattern == "repo:acme/payments:environment:prod" && !sf.Wildcard {
			exactEnv = true
		}
		if sf.Pattern == "repo:acme/payments:ref:refs/heads/*" && sf.Wildcard {
			wildHeads = true
		}
		if sf.Pattern == "repo:acme/payments:ref:refs/tags/*" && sf.Wildcard {
			wildTags = true
		}
	}
	if !exactEnv || !wildHeads || !wildTags {
		t.Errorf("subjects = %+v", rf.Subjects)
	}
	if len(rf.Notes) == 0 || !strings.Contains(strings.Join(rf.Notes, "\n"), "wildcard") {
		t.Errorf("expected wildcard note, got %v", rf.Notes)
	}

	// Suggested policy must preserve the non-GitHub statement and replace the broad GitHub statement.
	var preserved, scopedExact, scopedWild bool
	for _, st := range rf.SuggestedPolicy.Statement {
		if len(st.Principal.Service) > 0 && st.Principal.Service[0] == "ec2.amazonaws.com" {
			preserved = true
			continue
		}
		if len(st.Principal.Federated) == 0 || st.Principal.Federated[0] != providerARN {
			continue
		}
		if st.Condition["StringEquals"]["token.actions.githubusercontent.com:aud"][0] != "sts.amazonaws.com" {
			t.Errorf("suggested statement missing aud: %+v", st)
		}
		if vals := st.Condition["StringEquals"]["token.actions.githubusercontent.com:sub"]; len(vals) == 1 && vals[0] == "repo:acme/payments:environment:prod" {
			scopedExact = true
		}
		if vals := st.Condition["StringLike"]["token.actions.githubusercontent.com:sub"]; len(vals) == 1 && vals[0] == "repo:acme/payments:ref:refs/heads/*" {
			scopedWild = true
		}
	}
	if !preserved || !scopedExact || !scopedWild {
		t.Errorf("suggested policy preserved=%v exact=%v wild=%v: %+v", preserved, scopedExact, scopedWild, rf.SuggestedPolicy)
	}
	// The original wildcard statement must be gone from the suggested policy.
	for _, st := range rf.SuggestedPolicy.Statement {
		if vals := st.Condition["StringLike"]["token.actions.githubusercontent.com:sub"]; len(vals) == 1 && vals[0] == "repo:acme/payments:*" {
			t.Error("original broad wildcard statement was preserved")
		}
	}
	if !strings.Contains(rf.Diff, "--- trust-policy (current)") || !strings.Contains(rf.Diff, "+++ trust-policy (suggested)") {
		t.Errorf("diff = %s", rf.Diff)
	}

	if len(plan.Workflows) != 2 {
		t.Fatalf("workflow fixes = %+v", plan.Workflows)
	}
	var deployWf, wildWf *WorkflowFix
	for i := range plan.Workflows {
		switch plan.Workflows[i].Workflow {
		case ".github/workflows/deploy.yml":
			deployWf = &plan.Workflows[i]
		case ".github/workflows/any-branch.yml":
			wildWf = &plan.Workflows[i]
		}
	}
	if deployWf == nil || wildWf == nil {
		t.Fatalf("workflow fixes = %+v", plan.Workflows)
	}
	if !deployWf.TopLevelIDToken || len(deployWf.OIDCJobs) != 1 || deployWf.OIDCJobs[0] != "deploy" || len(deployWf.UnusedIDTokenJobs) != 1 || deployWf.UnusedIDTokenJobs[0] != "lint" {
		t.Errorf("deploy workflow fix = %+v", deployWf)
	}
	if len(wildWf.OIDCJobs) != 1 || wildWf.OIDCJobs[0] != "deploy" {
		t.Errorf("wildcard workflow fix = %+v", wildWf)
	}

	md := Markdown(plan)
	for _, want := range []string{
		"# TrustGate least-privilege suggestions", "Trust policy diffs", "```diff",
		"`arn:aws:iam::111122223333:role/deploy-role`", "Workflow permissions",
		"Grant `id-token: write` at job level for: `deploy`", "Remove `id-token: write` from jobs without an OIDC step: `lint`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	js, err := JSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Plan
	if err := json.Unmarshal(js, &decoded); err != nil {
		t.Fatalf("invalid plan JSON: %v", err)
	}
	if len(decoded.Roles) != 1 || len(decoded.Roles[0].SuggestedPolicy.Statement) < 2 {
		t.Errorf("decoded plan = %+v", decoded)
	}
}

func TestGenerateNoReachableRoles(t *testing.T) {
	role := model.Role{
		Name: "idle", Source: "main.tf: aws_iam_role.idle",
		Trust: model.PolicyDocument{Version: "2012-10-17", Statement: []model.Statement{{
			Effect:    "Allow",
			Principal: model.Principal{Federated: model.StringList{"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}},
			Action:    model.StringList{"sts:AssumeRoleWithWebIdentity"},
			Condition: map[string]map[string]model.StringList{
				"StringEquals": {
					"token.actions.githubusercontent.com:aud": {"sts.amazonaws.com"},
					"token.actions.githubusercontent.com:sub": {"repo:acme/payments:ref:refs/heads/main"},
				},
			},
		}}},
	}
	m := model.Model{
		Repository: model.Repository{Owner: "acme", Name: "payments"},
		Roles:      []model.Role{role},
		Workflows: []model.Workflow{{
			Path: ".github/workflows/ci.yml", Triggers: []model.Trigger{{Event: "push"}},
			Jobs: []model.Job{{ID: "test", Permissions: model.Permissions{Scopes: map[string]string{"contents": "read"}, Explicit: true}, Steps: []model.Step{{Run: "go test ./..."}}}},
		}},
	}
	plan := Generate(m, graph.Build(m, nil))
	if len(plan.Roles) != 0 || len(plan.Workflows) != 0 {
		t.Errorf("plan = %+v", plan)
	}
	if len(plan.Notes) == 0 || !strings.Contains(strings.Join(plan.Notes, "\n"), "no role was proven reachable") {
		t.Errorf("notes = %v", plan.Notes)
	}
	md := Markdown(plan)
	if !strings.Contains(md, "No reachable role trust policies to change.") || !strings.Contains(md, "No OIDC workflow permission changes suggested.") {
		t.Errorf("markdown = %s", md)
	}
}

func TestUnifiedDiff(t *testing.T) {
	oldText := "a\nb\nc\n"
	newText := "a\nB\nc\nd\n"
	diff := unifiedDiff("old", "new", oldText, newText)
	for _, want := range []string{"--- old", "+++ new", "@@", "-b", "+B", "+d", " c"} {
		if !strings.Contains(diff, want) {
			t.Errorf("diff missing %q:\n%s", want, diff)
		}
	}
	if unifiedDiff("old", "new", oldText, oldText) != "" {
		t.Error("identical text should produce empty diff")
	}
	if unifiedDiff("old", "new", "", "x\n") == "" {
		t.Error("empty to non-empty should produce a diff")
	}
}
