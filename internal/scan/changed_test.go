package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initRepo(t *testing.T, dir string) {
	t.Helper()
	gitRun(t, dir, "init", "-q", "-b", "main")
	gitRun(t, dir, "config", "user.email", "test@example.com")
	gitRun(t, dir, "config", "user.name", "Test")
	gitRun(t, dir, "config", "commit.gpgsign", "false")
}

func TestValidateSince(t *testing.T) {
	for _, ok := range []string{"", "HEAD", "HEAD~1", "main", "v1.0.0", "abc123", "origin/main", "HEAD^"} {
		if err := ValidateSince(ok); err != nil {
			t.Errorf("ValidateSince(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"--upload-pack=evil", "-p", "--output=/tmp/x", "HEAD\nmain", "a\x00b", "a b", strings.Repeat("a", 300)} {
		if err := ValidateSince(bad); err == nil {
			t.Errorf("ValidateSince(%q) = nil, want error", bad)
		}
	}
}

func TestChangedFilesRealRepo(t *testing.T) {
	root := t.TempDir()
	initRepo(t, root)
	writeScanFile(t, root, "infra/main.tf", scanTF)
	writeScanFile(t, root, ".github/workflows/deploy.yml", scanWorkflow)
	writeScanFile(t, root, "README.md", "hello\n")
	gitRun(t, root, "add", ".")
	gitRun(t, root, "commit", "-q", "-m", "initial")

	// Clean tree: no changes.
	cs, err := ChangedFiles(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.Files) != 0 {
		t.Errorf("clean tree files = %v, want none", cs.Files)
	}

	// Modify one tracked file, add an untracked one.
	writeScanFile(t, root, "infra/main.tf", scanTF+"\n# changed\n")
	writeScanFile(t, root, "infra/new.tf", "# untracked\n")
	cs, err = ChangedFiles(root, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"infra/main.tf", "infra/new.tf"}
	if strings.Join(cs.Files, ",") != strings.Join(want, ",") {
		t.Errorf("files = %v, want %v", cs.Files, want)
	}
	if !cs.Contains("infra/main.tf") || !cs.Contains("infra/new.tf") || cs.Contains(".github/workflows/deploy.yml") {
		t.Errorf("Contains mismatch for %v", cs.Files)
	}

	// Commit the change and ask for --since HEAD~1.
	gitRun(t, root, "add", ".")
	gitRun(t, root, "commit", "-q", "-m", "second")
	cs, err = ChangedFiles(root, "HEAD~1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cs.Files, ",") != "infra/main.tf,infra/new.tf" {
		t.Errorf("since HEAD~1 files = %v", cs.Files)
	}
	if cs.Since != "HEAD~1" {
		t.Errorf("since = %q", cs.Since)
	}

	// Unknown ref is a clear error.
	if _, err := ChangedFiles(root, "does-not-exist-ref"); err == nil || !strings.Contains(err.Error(), "not a known commit or ref") {
		t.Errorf("unknown ref err = %v", err)
	}
	// Option-like ref is rejected before invoking git.
	if _, err := ChangedFiles(root, "--output=/tmp/x"); err == nil || !strings.Contains(err.Error(), "must not start with '-'") {
		t.Errorf("option-like ref err = %v", err)
	}
}

func TestChangedFilesNestedRootAndNonRepo(t *testing.T) {
	// A plain directory is not a git repo (unless a parent happens to be one;
	// skip that case by checking git rev-parse first).
	plain := filepath.Join(t.TempDir(), "not-a-repo")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", plain, "rev-parse", "--show-toplevel").Output(); err == nil {
		t.Skipf("temp dir is inside a git repo: %s", out)
	}
	if _, err := ChangedFiles(plain, ""); err == nil || !strings.Contains(err.Error(), "inside a git repository") {
		t.Errorf("non-repo err = %v", err)
	}

	// Nested scan root inside a repo reports paths relative to the scan root.
	root := t.TempDir()
	initRepo(t, root)
	writeScanFile(t, root, "sub/infra/main.tf", scanTF)
	writeScanFile(t, root, "other/x.txt", "x\n")
	gitRun(t, root, "add", ".")
	gitRun(t, root, "commit", "-q", "-m", "initial")
	writeScanFile(t, root, "sub/infra/main.tf", scanTF+"\n# changed\n")
	writeScanFile(t, root, "other/x.txt", "y\n")
	cs, err := ChangedFiles(filepath.Join(root, "sub"), "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cs.Files, ",") != "infra/main.tf" {
		t.Errorf("nested root files = %v, want [infra/main.tf]", cs.Files)
	}
}

func TestChangedFilesRepoWithoutCommits(t *testing.T) {
	root := t.TempDir()
	initRepo(t, root)
	writeScanFile(t, root, "infra/main.tf", scanTF)
	writeScanFile(t, root, ".github/workflows/deploy.yml", scanWorkflow)
	// Staged file in a repo with no commits yet.
	gitRun(t, root, "add", "infra/main.tf")
	cs, err := ChangedFiles(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cs.Files, ",") != ".github/workflows/deploy.yml,infra/main.tf" {
		t.Errorf("unborn HEAD files = %v", cs.Files)
	}
}

func TestChangedOnlyScan(t *testing.T) {
	root := t.TempDir()
	initRepo(t, root)
	writeScanFile(t, root, "infra/main.tf", scanTF)
	writeScanFile(t, root, ".github/workflows/deploy.yml", scanWorkflow)
	// A second, unrelated workflow + role that is wildcard-broken.
	writeScanFile(t, root, "infra/other.tf", `resource "aws_iam_role" "other" {
  name = "other-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/payments:*"}}
  }]
}
EOF
}
`)
	gitRun(t, root, "add", ".")
	gitRun(t, root, "commit", "-q", "-m", "initial")
	ctx := &scancontext.Context{
		Schema: scancontext.SchemaV1, Repository: "acme/payments", DefaultBranch: "main",
		Branches: []string{"main"}, BranchesCollected: true,
		Environments: map[string]scancontext.EnvironmentInfo{}, EnvironmentsCollected: true,
	}

	// Full scan: infra/other.tf produces TG-001 + TG-002.
	full, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Report.Findings) != 2 {
		t.Fatalf("full findings = %+v", full.Report.Findings)
	}
	if full.Report.ChangedOnly != nil {
		t.Errorf("changed_only should be omitted on a full scan: %+v", full.Report.ChangedOnly)
	}

	// Modify only README.md: changed-only drops every file-based finding.
	writeScanFile(t, root, "README.md", "docs\n")
	clean, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", ChangedOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(clean.Report.Findings) != 0 {
		t.Errorf("changed-only (README only) findings = %+v, want none", clean.Report.Findings)
	}
	ci := clean.Report.ChangedOnly
	if ci == nil || ci.DroppedFindings != 2 || len(ci.Files) != 1 || ci.Files[0] != "README.md" || ci.Since != "" {
		t.Errorf("changed_only = %+v", ci)
	}

	// Touch infra/other.tf: its two findings are kept.
	writeScanFile(t, root, "infra/other.tf", mustRead(t, filepath.Join(root, "infra/other.tf"))+"\n# touched\n")
	kept, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", ChangedOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Report.Findings) != 2 || kept.Report.ChangedOnly == nil || kept.Report.ChangedOnly.DroppedFindings != 0 {
		t.Errorf("changed-only (other.tf touched) = findings %d changed_only %+v", len(kept.Report.Findings), kept.Report.ChangedOnly)
	}
	for _, f := range kept.Report.Findings {
		if !strings.Contains(f.Message, "other-role") {
			t.Errorf("unexpected finding kept: %+v", f)
		}
	}

	// Workflow-based findings: touch the workflow file only.
	writeScanFile(t, root, ".github/workflows/deploy.yml", scanWorkflow+"\n# touched\n")
	// deploy.yml itself is benign, so nothing is kept; but with --since HEAD the
	// commit diff is empty while the working tree has changes.
	gitRun(t, root, "checkout", "--", "infra/other.tf")
	wfOnly, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", ChangedOnly: true, Since: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	if len(wfOnly.Report.Findings) != 0 || wfOnly.Report.ChangedOnly == nil || wfOnly.Report.ChangedOnly.Since != "HEAD" || wfOnly.Report.ChangedOnly.DroppedFindings != 2 {
		t.Errorf("since HEAD (clean tracked, untracked README) = findings %d changed_only %+v", len(wfOnly.Report.Findings), wfOnly.Report.ChangedOnly)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFindingInChangedSetKeepsFilelessFindings(t *testing.T) {
	cs := &ChangedSet{Files: []string{"infra/main.tf"}, set: map[string]bool{"infra/main.tf": true}}
	// No workflow and no role => kept.
	if !findingInChangedSet(checks.Finding{ID: "TG-999-00000000"}, model.Model{}, cs) {
		t.Error("finding without a file must be kept")
	}
	// Workflow not changed => dropped.
	if findingInChangedSet(checks.Finding{Workflow: ".github/workflows/x.yml"}, model.Model{}, cs) {
		t.Error("unchanged workflow finding must be dropped")
	}
	// Role sourced from a changed file => kept.
	m := model.Model{Roles: []model.Role{{Name: "deploy", Account: "111122223333", Source: "infra/main.tf: aws_iam_role.deploy"}}}
	if !findingInChangedSet(checks.Finding{RoleARN: "arn:aws:iam::111122223333:role/deploy"}, m, cs) {
		t.Error("role from changed file must be kept")
	}
	// Role from an unchanged file => dropped.
	m2 := model.Model{Roles: []model.Role{{Name: "other", Account: "111122223333", Source: "infra/other.tf: aws_iam_role.other"}}}
	if findingInChangedSet(checks.Finding{RoleARN: "arn:aws:iam::111122223333:role/other"}, m2, cs) {
		t.Error("role from unchanged file must be dropped")
	}
	// Provider finding with source in path.
	pf := checks.Finding{Provider: "gcp", Path: []string{"repo:x/y", "gcp-provider:github", "source:infra/gcp.tf: google_iam_workload_identity_pool_provider.github"}}
	if findingInChangedSet(pf, model.Model{}, cs) {
		t.Error("provider finding from unchanged file must be dropped")
	}
	cs.set["infra/gcp.tf"] = true
	if !findingInChangedSet(pf, model.Model{}, cs) {
		t.Error("provider finding from changed file must be kept")
	}
}

func TestProfileInScan(t *testing.T) {
	root := t.TempDir()
	writeScanFile(t, root, ".github/workflows/pr.yml", `name: pr
on:
  pull_request_target:
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/pr-role
`)
	writeScanFile(t, root, "infra/main.tf", `resource "aws_iam_role" "pr" {
  name = "pr-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {"StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:acme/payments:pull_request"
    }}
  }]
}
EOF
}
resource "aws_iam_role_policy" "pr" {
  name = "s3-wild"
  role = aws_iam_role.pr.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:*"], Resource = ["arn:aws:s3:::bucket/*"] }]
  })
}
`)
	ctx := &scancontext.Context{
		Schema: scancontext.SchemaV1, Repository: "acme/payments", DefaultBranch: "main",
		Branches: []string{"main"}, BranchesCollected: true,
		Environments: map[string]scancontext.EnvironmentInfo{}, EnvironmentsCollected: true,
	}
	// Default: TG-003 critical + TG-005 medium.
	def, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if def.Report.Profile != "" {
		t.Errorf("default profile field = %q, want omitted", def.Report.Profile)
	}
	if len(def.Report.Findings) != 2 {
		t.Fatalf("default findings = %+v", def.Report.Findings)
	}
	// Strict: TG-005 medium -> high, both critical/high.
	strict, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", Profile: "strict"})
	if err != nil {
		t.Fatal(err)
	}
	if strict.Report.Profile != "strict" {
		t.Errorf("strict profile field = %q", strict.Report.Profile)
	}
	for _, f := range strict.Report.Findings {
		if f.RuleID == "TG-005" && f.Severity != "high" {
			t.Errorf("strict TG-005 severity = %q, want high", f.Severity)
		}
		if f.RuleID == "TG-003" && f.Severity != "critical" {
			t.Errorf("strict TG-003 severity = %q, want critical", f.Severity)
		}
	}
	// Permissive: TG-005 low, TG-003 high (no longer critical).
	perm, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", Profile: "permissive"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range perm.Report.Findings {
		if f.RuleID == "TG-005" && f.Severity != "low" {
			t.Errorf("permissive TG-005 severity = %q, want low", f.Severity)
		}
		if f.RuleID == "TG-003" && f.Severity != "high" {
			t.Errorf("permissive TG-003 severity = %q, want high", f.Severity)
		}
	}
	// Invalid profile is an error.
	if _, err := Run(Options{Root: root, Context: ctx, Profile: "loose"}); err == nil || !strings.Contains(err.Error(), "invalid profile") {
		t.Errorf("invalid profile err = %v", err)
	}
}
