package oidc

import (
	"testing"

	"github.com/Amirhosseing/trustgate/internal/model"
)

func TestParseRoleARNAndAccounts(t *testing.T) {
	acct, name, ok := ParseRoleARN("arn:aws:iam::111122223333:role/team/deploy")
	if !ok || acct != "111122223333" || name != "team/deploy" {
		t.Fatalf("ParseRoleARN = %q, %q, %v", acct, name, ok)
	}
	if _, _, ok := ParseRoleARN("not-an-arn"); ok {
		t.Fatal("expected invalid ARN")
	}
	if got := AccountFromARN("arn:aws:iam::444455556666:oidc-provider/token.actions.githubusercontent.com"); got != "444455556666" {
		t.Fatalf("AccountFromARN = %q", got)
	}
	if got := ProviderAccount("arn:aws:iam::444455556666:oidc-provider/token.actions.githubusercontent.com"); got != "444455556666" {
		t.Fatalf("ProviderAccount = %q", got)
	}
	if !IsGitHubProvider("arn:aws:iam::444455556666:oidc-provider/token.actions.githubusercontent.com") {
		t.Fatal("expected GitHub provider")
	}
	if IsGitHubProvider("accounts.google.com") {
		t.Fatal("unexpected GitHub provider match")
	}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		fold       bool
		want       bool
	}{
		{"refs/heads/*", "refs/heads/main", false, true},
		{"refs/heads/*", "refs/heads/release/v1", false, true},
		{"refs/heads/main", "refs/heads/main", false, true},
		{"refs/heads/main", "refs/heads/main2", false, false},
		{"repo:o/r:ref:refs/heads/ma?n", "repo:o/r:ref:refs/heads/main", false, true},
		{"repo:o/r:ref:refs/heads/ma?n", "repo:o/r:ref:refs/heads/maan", false, true},
		{"repo:o/r:ref:refs/heads/ma?n", "repo:o/r:ref:refs/heads/mn", false, false},
		{"repo:O/R:*", "repo:o/r:x", true, true},
		{"*", "", false, true},
		{"abc", "", false, false},
	}
	for _, c := range cases {
		if got := GlobMatch(c.pattern, c.s, c.fold); got != c.want {
			t.Errorf("GlobMatch(%q, %q, %v) = %v, want %v", c.pattern, c.s, c.fold, got, c.want)
		}
	}
}

func TestGlobIntersect(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"repo:acme/payments:*", "repo:acme/payments:ref:refs/heads/main", true},
		{"repo:acme/payments:ref:refs/heads/release/*", "repo:acme/payments:ref:refs/heads/main", false},
		{"repo:acme/payments:ref:refs/heads/release/*", "repo:acme/payments:ref:refs/heads/release/v1", true},
		{"repo:acme/payments:ref:refs/heads/release/*", "repo:acme/payments:ref:refs/heads/*", true},
		{"repo:acme/payments:ref:refs/heads/*", "repo:acme/payments:environment:prod", false},
		{"repo:*:ref:refs/heads/main", "repo:acme/*:ref:refs/heads/main", true},
		{"a?c", "axd", false},
		{"a?c", "axc", true},
		{"*", "anything", true},
		{"*", "", true},
		{"", "", true},
		{"", "x", false},
	}
	for _, c := range cases {
		if got := GlobIntersect(c.a, c.b, false); got != c.want {
			t.Errorf("GlobIntersect(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseOperator(t *testing.T) {
	cases := []struct {
		op       string
		base     string
		positive bool
		fold     bool
		forAll   bool
		ifExists bool
	}{
		{"StringEquals", "StringEquals", true, false, false, false},
		{"ForAnyValue:StringLike", "StringLike", true, false, false, false},
		{"ForAllValues:StringEqualsIgnoreCase", "StringEqualsIgnoreCase", true, true, true, false},
		{"StringLikeIfExists", "StringLike", true, false, false, true},
		{"StringNotEquals", "StringNotEquals", false, false, false, false},
		{"StringNotLikeIgnoreCase", "StringNotLikeIgnoreCase", false, true, false, false},
		{"Bool", "Bool", false, false, false, false},
	}
	for _, c := range cases {
		base, pos, fold, forAll, ifExists := ParseOperator(c.op)
		if base != c.base || pos != c.positive || fold != c.fold || forAll != c.forAll || ifExists != c.ifExists {
			t.Errorf("ParseOperator(%q) = %q,%v,%v,%v,%v", c.op, base, pos, fold, forAll, ifExists)
		}
	}
}

func trustStatement(cond map[string]map[string]model.StringList) model.Statement {
	return model.Statement{
		Effect: "Allow",
		Principal: model.Principal{Federated: model.StringList{
			"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
		}},
		Action:    model.StringList{"sts:AssumeRoleWithWebIdentity"},
		Condition: cond,
	}
}

func TestStatementMatching(t *testing.T) {
	exact := trustStatement(map[string]map[string]model.StringList{
		"StringEquals": {
			"token.actions.githubusercontent.com:aud": {"sts.amazonaws.com"},
			"token.actions.githubusercontent.com:sub": {"repo:acme/payments:ref:refs/heads/main"},
		},
	})
	if !TargetsGitHubWebIdentity(exact) {
		t.Fatal("expected GitHub web identity target")
	}
	if !StatementMatchesJob(exact, "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com") {
		t.Error("exact main subject should match")
	}
	if StatementMatchesJob(exact, "repo:acme/payments:ref:refs/heads/release", "sts.amazonaws.com") {
		t.Error("release subject should not match exact main")
	}
	// A workflow that can run on any branch includes main.
	if !StatementMatchesJob(exact, "repo:acme/payments:ref:refs/heads/*", "sts.amazonaws.com") {
		t.Error("wildcard job subject should intersect exact main trust")
	}
	if StatementMatchesJob(exact, "repo:acme/payments:ref:refs/heads/main", "custom-audience") {
		t.Error("wrong audience should not match")
	}

	wild := trustStatement(map[string]map[string]model.StringList{
		"StringEquals": {"token.actions.githubusercontent.com:aud": {"sts.amazonaws.com"}},
		"StringLike":   {"token.actions.githubusercontent.com:sub": {"repo:acme/payments:ref:refs/heads/release/*"}},
	})
	if !StatementMatchesJob(wild, "repo:acme/payments:ref:refs/heads/release/v2", "sts.amazonaws.com") {
		t.Error("release/v2 should match")
	}
	if StatementMatchesJob(wild, "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com") {
		t.Error("main should not match release/*")
	}
	if !StatementMatchesJob(wild, "repo:acme/payments:ref:refs/heads/*", "sts.amazonaws.com") {
		t.Error("all-branch job subject intersects release/*")
	}

	noAud := trustStatement(map[string]map[string]model.StringList{
		"StringLike": {"token.actions.githubusercontent.com:sub": {"repo:acme/payments:*"}},
	})
	allowed, hasCond, wc := AudienceAllowed(noAud, DefaultAudience)
	if !allowed || hasCond || wc {
		t.Errorf("missing aud should be unconstrained: allowed=%v hasCond=%v wc=%v", allowed, hasCond, wc)
	}
	if !StatementMatchesJob(noAud, "repo:acme/payments:pull_request", "anything") {
		t.Error("unconstrained audience should match")
	}

	custom := trustStatement(map[string]map[string]model.StringList{
		"StringEquals": {
			"token.actions.githubusercontent.com:aud": {"my-aud"},
			"token.actions.githubusercontent.com:sub": {"repo:acme/payments:ref:refs/heads/main"},
		},
	})
	if a, h, _ := AudienceAllowed(custom, DefaultAudience); a || !h {
		t.Errorf("default audience should not match custom aud: %v %v", a, h)
	}
	if a, _, _ := AudienceAllowed(custom, "my-aud"); !a {
		t.Error("custom audience should match")
	}

	noSub := trustStatement(map[string]map[string]model.StringList{
		"StringEquals": {"token.actions.githubusercontent.com:aud": {"sts.amazonaws.com"}},
	})
	if !StatementMatchesJob(noSub, "repo:acme/payments:ref:refs/heads/main", "sts.amazonaws.com") {
		t.Error("no sub condition should allow any subject")
	}
	if !SubjectConstraint(noSub).Unconstrained {
		t.Error("no sub condition should be unconstrained")
	}

	constraint := SubjectConstraint(wild)
	if constraint.Unconstrained || len(constraint.Values) != 1 || constraint.Values[0] != "repo:acme/payments:ref:refs/heads/release/*" {
		t.Errorf("wildcard constraint = %+v", constraint)
	}
	if SubjectConstraint(exact).Any() {
		t.Error("exact subject should not be flagged as wildcard")
	}
	if !SubjectConstraint(noSub).Any() {
		t.Error("missing subject condition should be flagged")
	}
}

func TestAudienceWildcard(t *testing.T) {
	st := trustStatement(map[string]map[string]model.StringList{
		"StringLike": {"token.actions.githubusercontent.com:aud": {"*"}},
	})
	allowed, hasCond, wildcard := AudienceAllowed(st, DefaultAudience)
	if !allowed || !hasCond || !wildcard {
		t.Errorf("expected wildcard aud: %v %v %v", allowed, hasCond, wildcard)
	}
}

func TestPrincipalAccounts(t *testing.T) {
	p := model.Principal{
		AWS:       model.StringList{"arn:aws:iam::333344445555:root", "111122223333"},
		Federated: model.StringList{"arn:aws:iam::222233334444:oidc-provider/token.actions.githubusercontent.com"},
	}
	got := PrincipalAccounts(p)
	want := []string{"111122223333", "222233334444", "333344445555"}
	if len(got) != len(want) {
		t.Fatalf("PrincipalAccounts = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("PrincipalAccounts = %v, want %v", got, want)
		}
	}
}
