package oidc

import (
	"encoding/json"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/model"
)

// Regression: {"AWS":"*"} is equivalent to "Principal":"*" in IAM and must be
// treated as a wildcard principal so GitHub OIDC checks see it.
func TestAWSStarPrincipalIsWildcard(t *testing.T) {
	var p model.Principal
	if err := json.Unmarshal([]byte(`{"AWS":"*"}`), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !p.Wildcard {
		t.Fatalf("Principal {\"AWS\":\"*\"} should set Wildcard=true, got %+v", p)
	}
	st := model.Statement{
		Effect:    "Allow",
		Principal: p,
		Action:    model.StringList{"sts:AssumeRoleWithWebIdentity"},
	}
	if !TargetsGitHubWebIdentity(st) {
		t.Fatalf("{\"AWS\":\"*\"} trust policy should target GitHub web identity")
	}
}

// {"Federated":"*"} must also be a wildcard.
func TestFederatedStarPrincipalIsWildcard(t *testing.T) {
	var p model.Principal
	if err := json.Unmarshal([]byte(`{"Federated":"*"}`), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !p.Wildcard {
		t.Fatalf("Principal {\"Federated\":\"*\"} should set Wildcard=true, got %+v", p)
	}
}

// A non-wildcard AWS principal must not become wildcard.
func TestNonWildcardPrincipalUnchanged(t *testing.T) {
	var p model.Principal
	if err := json.Unmarshal([]byte(`{"AWS":"arn:aws:iam::111122223333:root"}`), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if p.Wildcard {
		t.Fatalf("concrete AWS principal must not be wildcard: %+v", p)
	}
}
