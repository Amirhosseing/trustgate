package drift

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/awsimport"
	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/report"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

func trustDoc(sub string) model.PolicyDocument {
	return model.PolicyDocument{Version: "2012-10-17", Statement: []model.Statement{{
		Effect:    "Allow",
		Principal: model.Principal{Federated: model.StringList{"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}},
		Action:    model.StringList{"sts:AssumeRoleWithWebIdentity"},
		Condition: map[string]map[string]model.StringList{
			"StringEquals": {
				"token.actions.githubusercontent.com:aud": {"sts.amazonaws.com"},
				"token.actions.githubusercontent.com:sub": {sub},
			},
		},
	}}}
}

func policyDoc(actions ...string) *model.PolicyDocument {
	return &model.PolicyDocument{Version: "2012-10-17", Statement: []model.Statement{{
		Effect: "Allow", Action: actions, Resource: model.StringList{"arn:aws:s3:::acme/index.html"},
	}}}
}

func baselineBytes(t *testing.T, roles []model.Role, embed bool) []byte {
	t.Helper()
	m := model.Model{Repository: model.Repository{Owner: "acme", Name: "payments"}, Roles: roles}
	res := graph.Build(m, &scancontext.Context{})
	r := report.Build(report.BuildOptions{
		Version: "test", GeneratedAt: "2026-12-27T00:00:00Z", Model: m, Graph: res,
		Findings: checks.Analyze(m, res, nil), EmbedModel: embed,
	})
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCompareAddedRemovedChanged(t *testing.T) {
	baseRoles := []model.Role{
		{
			Name: "deploy", Account: "111122223333", Source: "infra/main.tf: aws_iam_role.deploy",
			Trust: trustDoc("repo:acme/payments:*"),
			Policies: []model.PolicyAttachment{
				{Kind: "inline", Name: "read-one", Document: policyDoc("s3:GetObject", "s3:ListBucket")},
				{Kind: "managed", Name: "AdministratorAccess", ARN: "arn:aws:iam::aws:policy/AdministratorAccess"},
				{Kind: "managed", Name: "PowerUserAccess", ARN: "arn:aws:iam::aws:policy/PowerUserAccess"},
			},
		},
		{
			Name: "legacy-wildcard", Account: "111122223333", Source: "infra/legacy.tf: aws_iam_role.legacy",
			Trust: trustDoc("repo:acme/payments:*"),
		},
		{
			Name: "removed-role", Account: "111122223333", Source: "infra/old.tf: aws_iam_role.old",
			Trust: trustDoc("repo:acme/payments:ref:refs/heads/main"),
		},
	}
	baseline := baselineBytes(t, baseRoles, true)
	snap, err := awsimport.Load(filepath.Join("..", "..", "examples", "aws-import", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Compare(baseline, snap, Options{BaselineLabel: "baseline.json", SnapshotLabel: "import:snapshot.json"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Schema != SchemaV1 || rep.Baseline != "baseline.json" || rep.Snapshot != "import:snapshot.json" || rep.Account != "111122223333" {
		t.Errorf("header = %+v", rep)
	}
	// Added: unreferenced-app (new role) + deploy/AdministratorAccess (the
	// baseline fixture only had the policy name/ARN, so its document becomes
	// readable in the snapshot and counts as a changed policy).
	// Removed: removed-role + deploy/PowerUserAccess.
	// Changed: deploy trust policy (wildcard -> exact), deploy read-one inline
	// policy (s3:ListBucket removed), deploy AdministratorAccess (document
	// became readable), legacy-wildcard trust policy (no aud condition -> aud).
	if len(rep.Added) != 1 || rep.Added[0].Kind != "role" || rep.Added[0].Name != "unreferenced-app" {
		t.Errorf("added = %+v", rep.Added)
	}
	if len(rep.Removed) != 2 {
		t.Fatalf("removed = %+v, want removed-role + PowerUserAccess", rep.Removed)
	}
	var removedNames []string
	for _, c := range rep.Removed {
		removedNames = append(removedNames, c.Kind+":"+c.Name)
	}
	if !contains(removedNames, "role:removed-role") || !contains(removedNames, "policy:PowerUserAccess") {
		t.Errorf("removed = %v", removedNames)
	}
	if len(rep.Changed) != 4 {
		t.Fatalf("changed = %+v, want 2 trust policies + 2 policies", rep.Changed)
	}
	var deployTrust, legacyTrust, readOne, admin *Change
	for i := range rep.Changed {
		c := &rep.Changed[i]
		switch {
		case c.Kind == "trust_policy" && c.Name == "deploy":
			deployTrust = c
		case c.Kind == "trust_policy" && c.Name == "legacy-wildcard":
			legacyTrust = c
		case c.Kind == "policy" && c.Policy == "read-one":
			readOne = c
		case c.Kind == "policy" && c.Policy == "AdministratorAccess":
			admin = c
		}
	}
	if deployTrust == nil || legacyTrust == nil || readOne == nil || admin == nil {
		t.Fatalf("missing expected change: deployTrust=%v legacyTrust=%v readOne=%v admin=%v", deployTrust, legacyTrust, readOne, admin)
	}
	joined := strings.Join(deployTrust.Details, "\n")
	if !strings.Contains(joined, `- trust statement:`) || !strings.Contains(joined, `repo:acme/payments:*`) || !strings.Contains(joined, `+ trust statement:`) || !strings.Contains(joined, `repo:acme/payments:ref:refs/heads/main`) {
		t.Errorf("trust details = %s", joined)
	}
	if readOne.PolicyKind != "inline" {
		t.Errorf("read-one policy kind = %q", readOne.PolicyKind)
	}
	if !contains(readOne.Details, `- statement: Allow Action=s3:GetObject,s3:ListBucket Resource=arn:aws:s3:::acme/index.html`) ||
		!contains(readOne.Details, `+ statement: Allow Action=s3:GetObject Resource=arn:aws:s3:::acme-releases/index.html`) {
		t.Errorf("policy details = %v", readOne.Details)
	}
	if len(admin.Details) != 1 || !strings.Contains(admin.Details[0], "became readable") {
		t.Errorf("admin details = %v", admin.Details)
	}
	if rep.Summary.Added != 1 || rep.Summary.Removed != 2 || rep.Summary.Changed != 4 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	text := RenderText(rep)
	for _, want := range []string{"TrustGate drift", "Summary: added=1 removed=2 changed=4", "Added", "Removed", "Changed", "[TRUST_POLICY]", "[POLICY]"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestCompareNoDrift(t *testing.T) {
	snap, err := awsimport.Load(filepath.Join("..", "..", "examples", "aws-import", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	roles, _ := snap.ModelRoles()
	// Strip the snapshot-only Source prefix so the baseline is the snapshot itself.
	for i := range roles {
		roles[i].Source = "aws-import"
	}
	baseline := baselineBytes(t, roles, true)
	rep, err := Compare(baseline, snap, Options{BaselineLabel: "same.json", SnapshotLabel: "import:same.json"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Added+rep.Summary.Removed+rep.Summary.Changed != 0 {
		t.Errorf("expected no drift, got %+v\n%+v", rep.Summary, rep)
	}
	if !strings.Contains(RenderText(rep), "No drift detected.") {
		t.Errorf("text = %s", RenderText(rep))
	}
}

func TestCompareWithoutEmbeddedModel(t *testing.T) {
	baseRoles := []model.Role{
		{Name: "deploy", Account: "111122223333", Source: "infra/main.tf: aws_iam_role.deploy", Trust: trustDoc("repo:acme/payments:ref:refs/heads/main")},
		{Name: "removed-role", Account: "111122223333", Source: "infra/old.tf: aws_iam_role.old"},
	}
	baseline := baselineBytes(t, baseRoles, false)
	snap, err := awsimport.Load(filepath.Join("..", "..", "examples", "aws-import", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Compare(baseline, snap, Options{BaselineLabel: "b.json", SnapshotLabel: "import:s.json"})
	if err != nil {
		t.Fatal(err)
	}
	// Role existence and policy-name drift are still detected: the baseline
	// deploy role has no attached policies, so the snapshot's read-one inline
	// policy and AdministratorAccess are reported as added, alongside the new
	// roles legacy-wildcard and unreferenced-app; removed-role is removed.
	if len(rep.Added) != 4 {
		t.Fatalf("added = %+v, want 4 (2 policies + 2 roles)", rep.Added)
	}
	var addedNames []string
	for _, c := range rep.Added {
		addedNames = append(addedNames, c.Kind+":"+c.Name)
	}
	for _, want := range []string{"policy:read-one", "policy:AdministratorAccess", "role:legacy-wildcard", "role:unreferenced-app"} {
		if !contains(addedNames, want) {
			t.Errorf("added missing %s: %v", want, addedNames)
		}
	}
	if len(rep.Removed) != 1 || rep.Removed[0].Name != "removed-role" {
		t.Errorf("removed = %+v", rep.Removed)
	}
	// Without embedded model documents, trust/policy content is not compared.
	for _, c := range rep.Changed {
		if c.Kind == "trust_policy" {
			t.Errorf("trust_policy change should not be reported without embedded model: %+v", c)
		}
	}
}

func TestCompareUnknownAccountPlaceholderMatchesByName(t *testing.T) {
	baseRoles := []model.Role{
		{Name: "deploy", Source: "infra/main.tf: aws_iam_role.deploy", Trust: trustDoc("repo:acme/payments:ref:refs/heads/main")},
	}
	baseline := baselineBytes(t, baseRoles, true)
	snap, err := awsimport.Load(filepath.Join("..", "..", "examples", "aws-import", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Compare(baseline, snap, Options{BaselineLabel: "b.json", SnapshotLabel: "import:s.json"})
	if err != nil {
		t.Fatal(err)
	}
	// deploy (unknown-account ARN in baseline) matches snapshot deploy by name and
	// reports only its policy changes, not a remove+add pair.
	for _, c := range rep.Removed {
		if c.Name == "deploy" {
			t.Errorf("deploy should match by name across unknown-account placeholder: %+v", rep.Removed)
		}
	}
	for _, c := range rep.Added {
		if c.Name == "deploy" {
			t.Errorf("deploy should match by name across unknown-account placeholder: %+v", rep.Added)
		}
	}
}

func TestCompareErrors(t *testing.T) {
	snap := &awsimport.Import{Schema: awsimport.SchemaV1, Provider: "aws"}
	if _, err := Compare([]byte(`not json`), snap, Options{}); err == nil {
		t.Error("invalid JSON should error")
	}
	if _, err := Compare([]byte(`{"schema":"trustgate.report/v2"}`), snap, Options{}); err == nil || !strings.Contains(err.Error(), "unsupported baseline schema") {
		t.Errorf("wrong schema err = %v", err)
	}
	if _, err := Compare([]byte(`{"schema":"trustgate.report/v1","roles":[]}`), nil, Options{}); err == nil {
		t.Error("nil snapshot should error")
	}
}

func TestDriftFixtureFiles(t *testing.T) {
	// The committed fixture baseline must be a valid report with an embedded
	// model and show drift against examples/aws-import/snapshot.json.
	basePath := filepath.Join("..", "..", "examples", "aws-import", "baseline.json")
	raw, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read fixture baseline: %v", err)
	}
	snap, err := awsimport.Load(filepath.Join("..", "..", "examples", "aws-import", "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Compare(raw, snap, Options{BaselineLabel: "examples/aws-import/baseline.json", SnapshotLabel: "import:examples/aws-import/snapshot.json"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Added == 0 || rep.Summary.Removed == 0 || rep.Summary.Changed == 0 {
		t.Errorf("fixture drift should exercise added, removed and changed: %+v", rep.Summary)
	}
}
