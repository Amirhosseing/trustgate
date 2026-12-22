package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

const scanWorkflow = `name: deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/deploy
`

const scanTF = `resource "aws_iam_role" "deploy" {
  name = "deploy"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:acme/payments:ref:refs/heads/main"
        }
      }
    }
  ]
}
EOF
}

resource "aws_iam_role_policy" "deploy" {
  name = "read-one"
  role = aws_iam_role.deploy.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "arn:aws:s3:::acme-releases/index.html"
    }]
  })
}
`

func writeScanFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunWithContext(t *testing.T) {
	root := t.TempDir()
	writeScanFile(t, root, ".github/workflows/deploy.yml", scanWorkflow)
	writeScanFile(t, root, "infra/main.tf", scanTF)
	ctx := &scancontext.Context{
		Schema: scancontext.SchemaV1, Repository: "acme/payments", DefaultBranch: "main",
		Branches: []string{"main"}, BranchesCollected: true,
		Environments: map[string]scancontext.EnvironmentInfo{}, EnvironmentsCollected: true,
	}
	res, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Report.Repository.FullName() != "acme/payments" || res.Report.Repository.DefaultBranch != "main" {
		t.Errorf("repository = %+v", res.Report.Repository)
	}
	if len(res.Report.Findings) != 0 {
		t.Errorf("findings = %+v", res.Report.Findings)
	}
	if len(res.Report.Reachability) != 1 || res.Report.Summary.OIDCReachableRoles != 1 {
		t.Errorf("reachability = %+v summary=%+v", res.Report.Reachability, res.Report.Summary)
	}
	if !res.Report.ContextUsed || res.Report.GeneratedAt != "2026-12-17T00:00:00Z" {
		t.Errorf("context_used=%v generated_at=%q", res.Report.ContextUsed, res.Report.GeneratedAt)
	}
	if len(res.Report.Warnings) != 0 {
		t.Errorf("unexpected warnings = %v", res.Report.Warnings)
	}
	if len(res.FixPlan.Roles) != 1 || !strings.Contains(res.FixPlan.Roles[0].Diff, "--- trust-policy (current)") {
		t.Errorf("fix plan = %+v", res.FixPlan)
	}
	if len(res.Model.Workflows) != 1 || len(res.Model.Roles) != 1 || len(res.Graph.Graph.Nodes) == 0 {
		t.Errorf("model/graph incomplete: wf=%d roles=%d nodes=%d", len(res.Model.Workflows), len(res.Model.Roles), len(res.Graph.Graph.Nodes))
	}
}

func TestRunResolvesReusableWorkflowFindings(t *testing.T) {
	root := t.TempDir()
	writeScanFile(t, root, ".github/workflows/caller.yml", `name: caller
on:
  pull_request_target:
jobs:
  deploy:
    uses: ./.github/workflows/reusable.yml
    permissions:
      id-token: write
      contents: read
`)
	writeScanFile(t, root, ".github/workflows/reusable.yml", `on:
  workflow_call:
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - name: creds
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/pr-role
`)
	writeScanFile(t, root, "infra/main.tf", `resource "aws_iam_role" "pr" {
  name = "pr-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/payments:pull_request"
        }
      }
    }]
  })
}
`)
	ctx := &scancontext.Context{
		Schema: scancontext.SchemaV1, Repository: "acme/payments", DefaultBranch: "main",
		Branches: []string{"main"}, BranchesCollected: true,
		Environments: map[string]scancontext.EnvironmentInfo{}, EnvironmentsCollected: true,
	}
	res, err := Run(Options{Root: root, Context: ctx, Version: "test", GeneratedAt: "2026-12-17T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Report.Findings) != 1 {
		t.Fatalf("findings = %+v", res.Report.Findings)
	}
	f := res.Report.Findings[0]
	if f.RuleID != "TG-003" || f.Severity != "critical" || f.Workflow != ".github/workflows/caller.yml" || f.Job != "deploy" {
		t.Errorf("finding = %+v", f)
	}
	if f.RoleARN != "arn:aws:iam::111122223333:role/pr-role" {
		t.Errorf("role arn = %q", f.RoleARN)
	}
	if len(res.Report.Warnings) != 0 {
		t.Errorf("unexpected warnings = %v", res.Report.Warnings)
	}
}

func TestRunWithoutContextWarnsAndUsesLocalDefaults(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fixture-repo")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	writeScanFile(t, root, ".github/workflows/deploy.yml", scanWorkflow)
	writeScanFile(t, root, "infra/main.tf", scanTF)
	res, err := Run(Options{Root: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	warnText := strings.Join(res.Report.Warnings, "\n")
	for _, want := range []string{"repository owner/name could not be inferred", "TG-009", "TG-008"} {
		if !strings.Contains(warnText, want) {
			t.Errorf("warnings missing %q:\n%s", want, warnText)
		}
	}
	if res.Report.ContextUsed {
		t.Error("context_used should be false without context or collected data")
	}
	if res.Report.Repository.Name != "fixture-repo" || res.Report.Repository.DefaultBranch != "main" {
		t.Errorf("repository = %+v", res.Report.Repository)
	}
	if res.Report.GeneratedAt == "" {
		t.Error("generated_at should default to now")
	}
}

func TestRunErrors(t *testing.T) {
	if _, err := Run(Options{Root: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Error("expected error for missing root")
	}
	file := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(Options{Root: file}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("error = %v", err)
	}
}
