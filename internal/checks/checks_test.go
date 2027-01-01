package checks

import (
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

const testAccount = "111122223333"

func provider(account string) string {
	return "arn:aws:iam::" + account + ":oidc-provider/token.actions.githubusercontent.com"
}

func webIdentityStmt(providerAccount, op, sub string, aud string, extraSub ...string) model.Statement {
	conds := map[string]map[string]model.StringList{}
	subs := append([]string{sub}, extraSub...)
	conds[op] = map[string]model.StringList{"token.actions.githubusercontent.com:sub": subs}
	if aud != "" {
		// aud is always StringEquals for these fixtures.
		if conds["StringEquals"] == nil {
			conds["StringEquals"] = map[string]model.StringList{}
		}
		conds["StringEquals"]["token.actions.githubusercontent.com:aud"] = model.StringList{aud}
	}
	return model.Statement{
		Effect:    "Allow",
		Principal: model.Principal{Federated: model.StringList{provider(providerAccount)}},
		Action:    model.StringList{"sts:AssumeRoleWithWebIdentity"},
		Condition: conds,
	}
}

func allowStmt(actions, resources []string) model.Statement {
	return model.Statement{Effect: "Allow", Action: actions, Resource: resources}
}

func policyDoc(stmts ...model.Statement) *model.PolicyDocument {
	return &model.PolicyDocument{Version: "2012-10-17", Statement: stmts}
}

func role(name string, stmts []model.Statement, policies ...model.PolicyAttachment) model.Role {
	return model.Role{Name: name, Source: "test.tf: aws_iam_role." + name, Trust: model.PolicyDocument{Version: "2012-10-17", Statement: stmts}, Policies: policies}
}

func idTokenJob(id, roleARN string) model.Job {
	return model.Job{
		ID:          id,
		Permissions: model.Permissions{Scopes: map[string]string{"id-token": "write", "contents": "read"}, Explicit: true},
		OIDCWrite:   true,
		OIDCUsage: []model.OIDCAssumption{{
			Step: "creds", Uses: "aws-actions/configure-aws-credentials@v4", RoleARN: roleARN, Audience: "sts.amazonaws.com", Provider: "github",
		}},
	}
}

func repoModel(roles []model.Role, workflows ...model.Workflow) model.Model {
	return model.Model{
		Repository: model.Repository{Owner: "acme", Name: "payments", DefaultBranch: "main"},
		Workflows:  workflows,
		Roles:      roles,
	}
}

func analyze(t *testing.T, m model.Model, ctx *scancontext.Context) ([]Finding, graph.Result) {
	t.Helper()
	res := graph.Build(m, ctx)
	return Analyze(m, res, ctx), res
}

func countRule(fs []Finding, rule string) int {
	n := 0
	for _, f := range fs {
		if f.RuleID == rule {
			n++
		}
	}
	return n
}

func findRule(t *testing.T, fs []Finding, rule string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.RuleID == rule {
			return f
		}
	}
	t.Fatalf("rule %s not found in %+v", rule, fs)
	return Finding{}
}

func TestCleanModelHasNoFindings(t *testing.T) {
	roleARN := "arn:aws:iam::111122223333:role/deploy"
	r := role("deploy", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	}, model.PolicyAttachment{Kind: "inline", Name: "read", Document: policyDoc(
		allowStmt([]string{"s3:GetObject"}, []string{"arn:aws:s3:::acme-releases/index.html"}),
	)})
	wf := model.Workflow{Path: ".github/workflows/deploy.yml", Triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}}, Jobs: []model.Job{idTokenJob("deploy", roleARN)}}
	ctx := &scancontext.Context{Repository: "acme/payments", DefaultBranch: "main", Branches: []string{"main"}, BranchesCollected: true, Environments: map[string]scancontext.EnvironmentInfo{}, EnvironmentsCollected: true}
	fs, res := analyze(t, repoModel([]model.Role{r}, wf), ctx)
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %+v", fs)
	}
	if len(res.Reach) != 1 {
		t.Fatalf("expected 1 reachability edge, got %+v", res.Reach)
	}
}

func TestWildcardSubject(t *testing.T) {
	r := role("wild", []model.Statement{
		webIdentityStmt(testAccount, "StringLike", "repo:acme/payments:*", "sts.amazonaws.com"),
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	})
	fs := Analyze(repoModel([]model.Role{r}), graph.Build(repoModel([]model.Role{r}), nil), nil)
	if got := countRule(fs, "TG-001"); got != 1 {
		t.Fatalf("TG-001 count = %d (%+v)", got, fs)
	}
	f := findRule(t, fs, "TG-001")
	if f.Severity != "high" || !strings.Contains(f.Message, "repo:acme/payments:*") || len(f.Path) < 2 {
		t.Errorf("finding = %+v", f)
	}

	// Wildcard principal with no sub condition.
	principalWildcard := model.Statement{Effect: "Allow", Principal: model.Principal{Wildcard: true}, Action: model.StringList{"sts:AssumeRoleWithWebIdentity"}}
	r2 := role("open", []model.Statement{principalWildcard})
	fs = Analyze(repoModel([]model.Role{r2}), graph.Build(repoModel([]model.Role{r2}), nil), nil)
	f = findRule(t, fs, "TG-001")
	if !strings.Contains(f.Message, "Principal") {
		t.Errorf("wildcard principal finding = %+v", f)
	}
}

func TestAudienceChecks(t *testing.T) {
	roleARN := "arn:aws:iam::111122223333:role/custom"
	r := role("custom", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "my-custom-aud"),
	})
	wf := model.Workflow{Path: ".github/workflows/deploy.yml", Triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}}}
	job := idTokenJob("deploy", roleARN)
	job.OIDCUsage[0].Audience = "my-custom-aud"
	wf.Jobs = []model.Job{job}
	fs, res := analyze(t, repoModel([]model.Role{r}, wf), nil)
	if countRule(fs, "TG-002") != 0 {
		t.Fatalf("custom audience used by job should not fire TG-002: %+v", fs)
	}
	if len(res.Reach) != 1 {
		t.Fatalf("custom audience should be reachable: %+v", res.Reach)
	}

	// Default job audience against a trust that only allows a custom audience.
	job2 := idTokenJob("deploy", roleARN)
	wf.Jobs = []model.Job{job2}
	fs, res = analyze(t, repoModel([]model.Role{r}, wf), nil)
	f := findRule(t, fs, "TG-002")
	if f.Severity != "medium" || !strings.Contains(f.Message, "does not allow sts.amazonaws.com") {
		t.Errorf("TG-002 finding = %+v", f)
	}
	if len(res.Reach) != 0 {
		t.Errorf("mismatched audience should not be reachable: %+v", res.Reach)
	}

	// Wildcard audience.
	st := webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "")
	st.Condition["StringLike"] = map[string]model.StringList{"token.actions.githubusercontent.com:aud": {"*"}}
	r3 := role("wildaud", []model.Statement{st})
	fs = Analyze(repoModel([]model.Role{r3}), graph.Build(repoModel([]model.Role{r3}), nil), nil)
	f = findRule(t, fs, "TG-002")
	if !strings.Contains(f.Message, "wildcard audience") {
		t.Errorf("wildcard audience finding = %+v", f)
	}
}

func TestForkPRChecks(t *testing.T) {
	prRole := role("pr", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:pull_request", "sts.amazonaws.com"),
	})
	mainRole := role("main", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	})
	wf := model.Workflow{
		Path: ".github/workflows/pr.yml", Triggers: []model.Trigger{{Event: "pull_request_target"}},
		Jobs: []model.Job{idTokenJob("pr", "arn:aws:iam::111122223333:role/pr")},
	}
	fs, _ := analyze(t, repoModel([]model.Role{prRole, mainRole}, wf), nil)
	f := findRule(t, fs, "TG-003")
	if f.Severity != "critical" || !strings.Contains(f.Message, "pull_request_target") {
		t.Errorf("TG-003 = %+v", f)
	}
	if countRule(fs, "TG-003") != 1 {
		t.Errorf("TG-003 count = %d", countRule(fs, "TG-003"))
	}

	// pull_request event yields high, not critical.
	wf.Triggers = []model.Trigger{{Event: "pull_request"}}
	fs, _ = analyze(t, repoModel([]model.Role{prRole}, wf), nil)
	if f := findRule(t, fs, "TG-003"); f.Severity != "high" {
		t.Errorf("pull_request severity = %s", f.Severity)
	}

	// A workflow whose trust only allows main is not reachable from a PR subject.
	prJob := idTokenJob("deploy", "arn:aws:iam::111122223333:role/main")
	wf = model.Workflow{Path: ".github/workflows/pr.yml", Triggers: []model.Trigger{{Event: "pull_request_target"}}, Jobs: []model.Job{prJob}}
	fs, _ = analyze(t, repoModel([]model.Role{mainRole}, wf), nil)
	if countRule(fs, "TG-003") != 0 {
		t.Errorf("main-only trust should not fire TG-003: %+v", fs)
	}
}

func TestUnusedIDToken(t *testing.T) {
	roleARN := "arn:aws:iam::111122223333:role/deploy"
	r := role("deploy", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	})
	wfPerms := model.Permissions{Scopes: map[string]string{"id-token": "write", "contents": "read"}, Explicit: true}
	oidcJob := idTokenJob("deploy", roleARN)
	oidcJob.Permissions = wfPerms
	noOIDC := model.Job{ID: "lint", Permissions: wfPerms, OIDCWrite: true, Steps: []model.Step{{Run: "go test ./..."}}}
	signing := model.Job{ID: "sign", Permissions: wfPerms, OIDCWrite: true, Steps: []model.Step{{Uses: "actions/attest-build-provenance@v3"}}}
	reusable := model.Job{ID: "call", Permissions: wfPerms, OIDCWrite: true, Uses: "./.github/workflows/other.yml"}
	wf := model.Workflow{
		Path: ".github/workflows/deploy.yml", Triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}},
		Permissions: wfPerms, Jobs: []model.Job{oidcJob, noOIDC, signing, reusable},
	}
	fs, _ := analyze(t, repoModel([]model.Role{r}, wf), nil)
	if countRule(fs, "TG-004") != 1 {
		t.Fatalf("TG-004 count = %d: %+v", countRule(fs, "TG-004"), fs)
	}
	f := findRule(t, fs, "TG-004")
	if f.Job != "lint" || f.Severity != "low" {
		t.Errorf("TG-004 finding = %+v", f)
	}
}

func TestOverbroadAndAdminPolicies(t *testing.T) {
	roleARN := "arn:aws:iam::111122223333:role/deploy"
	r := role("deploy", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	},
		model.PolicyAttachment{Kind: "inline", Name: "wide", Document: policyDoc(
			allowStmt([]string{"s3:*"}, []string{"arn:aws:s3:::bucket/*"}),
		)},
		model.PolicyAttachment{Kind: "managed", Name: "PowerUserAccess", ARN: "arn:aws:iam::aws:policy/PowerUserAccess"},
		model.PolicyAttachment{Kind: "managed", Name: "AdministratorAccess", ARN: "arn:aws:iam::aws:policy/AdministratorAccess"},
	)
	wf := model.Workflow{
		Path: ".github/workflows/deploy.yml", Triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}},
		Jobs: []model.Job{idTokenJob("deploy", roleARN)},
	}
	fs, _ := analyze(t, repoModel([]model.Role{r}, wf), nil)
	if countRule(fs, "TG-005") != 2 {
		t.Fatalf("TG-005 count = %d: %+v", countRule(fs, "TG-005"), fs)
	}
	if countRule(fs, "TG-010") != 1 {
		t.Fatalf("TG-010 count = %d: %+v", countRule(fs, "TG-010"), fs)
	}
	f := findRule(t, fs, "TG-010")
	if f.Severity != "critical" || !strings.Contains(f.Message, "OIDC-reachable") {
		t.Errorf("reachable admin finding = %+v", f)
	}

	// Unreachable admin inline statement is TG-010 high, not TG-005.
	r2 := role("admin-inline", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	}, model.PolicyAttachment{Kind: "inline", Name: "all", Document: policyDoc(
		allowStmt([]string{"*"}, []string{"*"}),
	)})
	fs, _ = analyze(t, repoModel([]model.Role{r2}), nil)
	if countRule(fs, "TG-005") != 0 {
		t.Errorf("full admin should not also be TG-005: %+v", fs)
	}
	if f := findRule(t, fs, "TG-010"); f.Severity != "high" {
		t.Errorf("unreachable admin severity = %s", f.Severity)
	}
}

func TestRoleChaining(t *testing.T) {
	srcARN := "arn:aws:iam::111122223333:role/source"
	targetARN := "arn:aws:iam::111122223333:role/target"
	targetAdminARN := "arn:aws:iam::111122223333:role/admin"
	src := role("source", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	}, model.PolicyAttachment{Kind: "inline", Name: "assume", Document: policyDoc(
		allowStmt([]string{"sts:AssumeRole"}, []string{targetARN, targetAdminARN}),
	)})
	target := role("target", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
		{Effect: "Allow", Principal: model.Principal{AWS: model.StringList{srcARN}}, Action: model.StringList{"sts:AssumeRole"}},
	}, model.PolicyAttachment{Kind: "inline", Name: "read", Document: policyDoc(
		allowStmt([]string{"s3:GetObject"}, []string{"arn:aws:s3:::bucket/key"}),
	)})
	admin := role("admin", []model.Statement{
		{Effect: "Allow", Principal: model.Principal{AWS: model.StringList{srcARN}}, Action: model.StringList{"sts:AssumeRole"}},
	}, model.PolicyAttachment{Kind: "managed", Name: "AdministratorAccess", ARN: "arn:aws:iam::aws:policy/AdministratorAccess"})
	wf := model.Workflow{
		Path: ".github/workflows/deploy.yml", Triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}},
		Jobs: []model.Job{idTokenJob("deploy", srcARN)},
	}
	ctx := &scancontext.Context{RoleAccounts: map[string]string{"source": testAccount, "target": testAccount, "admin": testAccount}}
	fs, res := analyze(t, repoModel([]model.Role{src, target, admin}, wf), ctx)
	if len(res.Assume) != 2 {
		t.Fatalf("assume edges = %+v", res.Assume)
	}
	if countRule(fs, "TG-006") != 2 {
		t.Fatalf("TG-006 count = %d: %+v", countRule(fs, "TG-006"), fs)
	}
	var high, critical bool
	for _, f := range fs {
		if f.RuleID != "TG-006" {
			continue
		}
		if f.Severity == "critical" && strings.Contains(f.Message, "administrator") {
			critical = true
		}
		if f.Severity == "high" && strings.Contains(f.Message, targetARN) {
			high = true
		}
	}
	if !high || !critical {
		t.Errorf("expected high chain to target and critical chain to admin: %+v", fs)
	}

	// Source without sts:AssumeRole permission does not create a chain.
	srcNoPolicy := role("source", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
	})
	fs, res = analyze(t, repoModel([]model.Role{srcNoPolicy, target}, wf), ctx)
	if len(res.Assume) != 0 || countRule(fs, "TG-006") != 0 {
		t.Errorf("missing identity permission should not chain: assume=%+v findings=%+v", res.Assume, fs)
	}
}

func TestCrossAccountTrust(t *testing.T) {
	r := role("cross", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
		{Effect: "Allow", Principal: model.Principal{AWS: model.StringList{"arn:aws:iam::333344445555:root"}}, Action: model.StringList{"sts:AssumeRole"}},
	})
	fs := Analyze(repoModel([]model.Role{r}), graph.Build(repoModel([]model.Role{r}), nil), nil)
	f := findRule(t, fs, "TG-007")
	if !strings.Contains(f.Message, "333344445555") || f.Severity != "medium" {
		t.Errorf("TG-007 = %+v", f)
	}

	// Role account supplied by context overrides provider inference.
	r2 := role("ctx", []model.Statement{
		webIdentityStmt("222233334444", "StringEquals", "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com"),
		{Effect: "Allow", Principal: model.Principal{AWS: model.StringList{"arn:aws:iam::222233334444:root"}}, Action: model.StringList{"sts:AssumeRole"}},
	})
	ctx := &scancontext.Context{RoleAccounts: map[string]string{"ctx": "222233334444"}}
	fs, _ = analyze(t, repoModel([]model.Role{r2}), ctx)
	if countRule(fs, "TG-007") != 0 {
		t.Errorf("same-account trust fired TG-007: %+v", fs)
	}
}

func TestUnprotectedEnvironmentAndStaleBranch(t *testing.T) {
	roleARN := "arn:aws:iam::111122223333:role/env"
	r := role("env", []model.Statement{
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:environment:prod", "sts.amazonaws.com"),
		webIdentityStmt(testAccount, "StringEquals", "repo:acme/payments:ref:refs/heads/legacy", "sts.amazonaws.com"),
		webIdentityStmt(testAccount, "StringLike", "repo:acme/payments:ref:refs/heads/release/*", "sts.amazonaws.com"),
	})
	job := idTokenJob("deploy", roleARN)
	job.Environment = "prod"
	wf := model.Workflow{
		Path: ".github/workflows/deploy.yml", Triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}},
		Jobs: []model.Job{job},
	}

	ctx := &scancontext.Context{
		Repository: "acme/payments", DefaultBranch: "main",
		Branches: []string{"main", "release/v1"}, BranchesCollected: true,
		Environments: map[string]scancontext.EnvironmentInfo{"prod": {Protected: true}}, EnvironmentsCollected: true,
	}
	fs, _ := analyze(t, repoModel([]model.Role{r}, wf), ctx)
	if countRule(fs, "TG-008") != 0 {
		t.Errorf("protected environment should not fire TG-008: %+v", fs)
	}

	ctx.Environments["prod"] = scancontext.EnvironmentInfo{Protected: false}
	fs, _ = analyze(t, repoModel([]model.Role{r}, wf), ctx)
	if countRule(fs, "TG-008") != 1 {
		t.Fatalf("unprotected environment should fire TG-008: %+v", fs)
	}
	if countRule(fs, "TG-009") != 1 {
		t.Fatalf("stale branch should fire TG-009: %+v", fs)
	}
	stale := findRule(t, fs, "TG-009")
	if !strings.Contains(stale.Message, "legacy") || stale.Severity != "low" {
		t.Errorf("TG-009 = %+v", stale)
	}
	for _, f := range fs {
		if f.RuleID == "TG-009" && strings.Contains(f.Message, "release/*") {
			t.Errorf("release/* matches an existing branch and must not be stale: %+v", f)
		}
	}

	// Unknown environment protection data skips TG-008; unknown branches skip TG-009.
	ctx2 := &scancontext.Context{Repository: "acme/payments"}
	fs, _ = analyze(t, repoModel([]model.Role{r}, wf), ctx2)
	if countRule(fs, "TG-008") != 0 || countRule(fs, "TG-009") != 0 {
		t.Errorf("missing context data should skip TG-008/009: %+v", fs)
	}

	// Empty but collected branch list marks all branch trusts stale.
	ctx3 := &scancontext.Context{Repository: "acme/payments", BranchesCollected: true}
	fs, _ = analyze(t, repoModel([]model.Role{r}, wf), ctx3)
	if countRule(fs, "TG-009") != 2 {
		t.Errorf("empty known branch list should flag legacy and release/*: %+v", fs)
	}
}

func TestFindingsDeterministicAndSorted(t *testing.T) {
	r1 := role("a", []model.Statement{webIdentityStmt(testAccount, "StringLike", "repo:acme/payments:*", "sts.amazonaws.com")})
	r2 := role("b", []model.Statement{webIdentityStmt(testAccount, "StringLike", "repo:acme/payments:*", "sts.amazonaws.com")})
	m := repoModel([]model.Role{r1, r2})
	res := graph.Build(m, nil)
	fs1 := Analyze(m, res, nil)
	fs2 := Analyze(m, res, nil)
	if len(fs1) != len(fs2) || len(fs1) == 0 {
		t.Fatalf("findings length mismatch")
	}
	for i := range fs1 {
		if fs1[i].ID != fs2[i].ID {
			t.Fatalf("nondeterministic order at %d: %s vs %s", i, fs1[i].ID, fs2[i].ID)
		}
	}
	for i := 1; i < len(fs1); i++ {
		if SeverityRank(fs1[i-1].Severity) > SeverityRank(fs1[i].Severity) {
			t.Errorf("findings not sorted by severity: %+v", fs1)
		}
	}
	if fs1[0].ID == fs1[1].ID {
		t.Errorf("finding IDs collided: %s", fs1[0].ID)
	}
}
