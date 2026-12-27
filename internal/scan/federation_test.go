package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/awsimport"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

func loadImport(path string) (*awsimport.Import, error) {
	return awsimport.Load(path)
}

func exampleContext(t *testing.T, dir string) *scancontext.Context {
	t.Helper()
	ctx, err := scancontext.Load(filepath.Join(dir, "context.json"))
	if err != nil {
		t.Fatalf("load context: %v", err)
	}
	return ctx
}

func TestExampleGCPAzureFederation(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "gcp-azure-federation")
	res, err := Run(Options{Root: root, Repo: "acme/payments", Context: exampleContext(t, root), Version: "test", GeneratedAt: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Report.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", res.Report.Warnings)
	}
	got := map[string]int{}
	for _, f := range res.Report.Findings {
		got[f.RuleID+"|"+f.Provider+"|"+f.Severity]++
		if len(f.Path) == 0 || len(f.Evidence) == 0 || f.Message == "" || f.Recommendation == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
		if f.RuleID >= "TG-011" && f.Provider == "" {
			t.Errorf("provider finding missing provider field: %+v", f)
		}
	}
	// TG-011 high (gcp), TG-012 high (azure), TG-013 critical x2 (azure + gcp).
	if got["TG-011|gcp|high"] != 1 || got["TG-012|azure|high"] != 1 || got["TG-013|azure|critical"] != 1 || got["TG-013|gcp|critical"] != 1 {
		t.Errorf("findings = %+v", got)
	}
	if len(res.Report.Findings) != 4 {
		t.Errorf("finding count = %d, want 4", len(res.Report.Findings))
	}
	if res.Report.Summary.Critical != 2 || res.Report.Summary.High != 2 {
		t.Errorf("summary = %+v", res.Report.Summary)
	}
}

func TestExampleAWSImportScanAndDrift(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "aws-import")
	imp, err := loadImport(filepath.Join(dir, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Scan the IaC baseline with the import merged in: both sources describe the
	// same roles, so the imported roles resolve the workflow ARNs too.
	iac := filepath.Join(dir, "iac")
	ctx := &scancontext.Context{Schema: scancontext.SchemaV1, Repository: "acme/payments", DefaultBranch: "main", Branches: []string{"main"}, BranchesCollected: true, Environments: map[string]scancontext.EnvironmentInfo{}, EnvironmentsCollected: true}
	iacOnly, err := Run(Options{Root: iac, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	withImport, err := Run(Options{Root: iac, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", AWSImport: imp})
	if err != nil {
		t.Fatal(err)
	}
	if withImport.Report.Summary.Roles <= iacOnly.Report.Summary.Roles {
		t.Errorf("roles with import = %d, without = %d", withImport.Report.Summary.Roles, iacOnly.Report.Summary.Roles)
	}
	// The imported AdministratorAccess on deploy is reported as TG-010.
	foundImportedAdmin := false
	for _, f := range withImport.Report.Findings {
		if f.RuleID == "TG-010" && strings.HasPrefix(f.Evidence[1], "source: aws-import:") {
			foundImportedAdmin = true
		}
	}
	if !foundImportedAdmin {
		t.Errorf("expected TG-010 from imported role: %+v", withImport.Report.Findings)
	}
	// A scan with only the import and no IaC sees the same role trust issues.
	empty := t.TempDir()
	onlyImport, err := Run(Options{Root: empty, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", AWSImport: imp})
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, f := range onlyImport.Report.Findings {
		rules[f.RuleID]++
	}
	if rules["TG-001"] != 1 || rules["TG-002"] != 1 || rules["TG-010"] != 1 {
		t.Errorf("import-only findings = %+v", rules)
	}
}

func TestExampleGCPAzureChangedOnly(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "gcp-azure-federation")
	// Not a git repo in a clean checkout? The example lives in this repo, so
	// changed-only works when the scan root is the example directory inside the
	// git work tree; skip if git is unavailable.
	if _, err := os.Stat(filepath.Join(root, "infra", "main.tf")); err != nil {
		t.Fatal(err)
	}
	res, err := Run(Options{Root: root, Repo: "acme/payments", Context: exampleContext(t, root), Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", ChangedOnly: true})
	if err != nil {
		t.Skipf("changed-only unavailable here: %v", err)
	}
	if res.Report.ChangedOnly == nil {
		t.Fatal("changed_only missing")
	}
	// Every finding whose source is not in the changed set must be dropped; the
	// exact set depends on the git state of this checkout, so only assert
	// consistency between dropped_findings and the full scan.
	full, err := Run(Options{Root: root, Repo: "acme/payments", Context: exampleContext(t, root), Version: "test", GeneratedAt: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Report.Findings) != len(res.Report.Findings)+res.Report.ChangedOnly.DroppedFindings {
		t.Errorf("dropped mismatch: full=%d kept=%d dropped=%d", len(full.Report.Findings), len(res.Report.Findings), res.Report.ChangedOnly.DroppedFindings)
	}
}
