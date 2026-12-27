// Package selftest implements `trustgate doctor`: an offline self-test over
// synthetic fixtures that must trigger all thirteen checks and produce zero findings
// on a benign fixture. It uses a temporary directory and never touches the network.
package selftest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/scan"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

// Result is the outcome of the self-test.
type Result struct {
	OK             bool
	Output         string
	CoveredRules   int
	ExpectedRules  int
	Findings       int
	BenignFindings int
}

const fixtureTF = `resource "aws_iam_role" "wildcard" {
  name = "wildcard-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          }
          StringLike = {
            "token.actions.githubusercontent.com:sub" = "repo:acme/payments:*"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "wildcard_assume_admin" {
  name = "assume-admin"
  role = aws_iam_role.wildcard.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = "arn:aws:iam::111122223333:role/admin-role"
      }
    ]
  })
}

resource "aws_iam_role" "admin" {
  name                = "admin-role"
  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
  assume_role_policy  = <<EOF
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
    },
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111122223333:role/wildcard-role"},
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
}

data "aws_iam_policy_document" "no_aud" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:acme/payments:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "no_aud" {
  name               = "no-aud-role"
  assume_role_policy = data.aws_iam_policy_document.no_aud.json
}

resource "aws_iam_role" "overbroad" {
  name = "overbroad-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
            "token.actions.githubusercontent.com:sub" = "repo:acme/payments:ref:refs/heads/main"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "overbroad" {
  name = "s3-wild"
  role = aws_iam_role.overbroad.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:*"]
        Resource = ["arn:aws:s3:::payments-prod/*"]
      }
    ]
  })
}

resource "aws_iam_role" "pr" {
  name               = "pr-role"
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
          "token.actions.githubusercontent.com:sub": "repo:acme/payments:pull_request"
        }
      }
    }
  ]
}
EOF
}

resource "aws_iam_role" "cross" {
  name               = "cross-account-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::222233334444:oidc-provider/token.actions.githubusercontent.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:acme/payments:ref:refs/heads/main"
        }
      }
    },
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::333344445555:root"},
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
}

resource "aws_iam_role" "stale" {
  name               = "stale-role"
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
          "token.actions.githubusercontent.com:sub": "repo:acme/payments:ref:refs/heads/legacy"
        }
      }
    }
  ]
}
EOF
}
`

// GCP Workload Identity provider without an attribute_condition (TG-011) and a
// pull_request workflow that logs in to GCP (TG-013).
const fixtureFederationTF = `resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github-pool"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
  }
  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = ["https://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/github-pool/providers/github"]
  }
}

resource "google_service_account" "deploy" {
  account_id   = "deploy"
  display_name = "deploy"
}

resource "google_service_account_iam_member" "wif" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/github-pool/attribute.repository/acme/payments"
}

resource "azurerm_user_assigned_identity" "deploy" {
  name                = "deploy-identity"
  resource_group_name = "rg-payments"
}

resource "azurerm_federated_identity_credential" "wildcard" {
  name      = "wildcard"
  parent_id = azurerm_user_assigned_identity.deploy.id
  issuer    = "https://token.actions.githubusercontent.com"
  subject   = "repo:acme/payments:*"
  audience  = ["api://AzureADTokenExchange"]
}

resource "azurerm_role_assignment" "contributor" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000000"
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.deploy.principal_id
}
`

const fixtureFederationPR = `name: federation-pr
on:
  pull_request_target:
permissions:
  id-token: write
  contents: read
jobs:
  gcp:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: projects/123456789/locations/global/workloadIdentityPools/github-pool/providers/github
          service_account: deploy@demo.iam.gserviceaccount.com
  azure:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/login@v2
        with:
          client-id: 00000000-0000-0000-0000-000000000000
          tenant-id: 00000000-0000-0000-0000-000000000000
          subscription-id: 00000000-0000-0000-0000-000000000000
`

const fixtureEnvDeploy = `name: env-deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: prod
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/wildcard-role
  unused:
    runs-on: ubuntu-latest
    steps:
      - run: echo "no oidc here"
`

const fixtureForkPR = `name: fork-pr
on:
  pull_request_target:
permissions:
  id-token: write
jobs:
  pr:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/pr-role
`

const fixtureMainDeploy = `name: main-deploy
on:
  push:
    branches: [main]
jobs:
  main:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/admin-role
`

const benignTF = `resource "aws_iam_role" "deploy" {
  name = "benign-role"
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
          "token.actions.githubusercontent.com:sub": "repo:acme/benign:ref:refs/heads/main"
        }
      }
    }
  ]
}
EOF
}

resource "aws_iam_role_policy" "deploy" {
  name = "read-one-object"
  role = aws_iam_role.deploy.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "arn:aws:s3:::acme-releases/index.html"
      }
    ]
  })
}
`

const benignWorkflow = `name: benign
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/benign-role
`

// Run executes the offline doctor self-test.
func Run(version string) (Result, error) {
	var lines []string
	lines = append(lines, fmt.Sprintf("TrustGate doctor (version %s)", version))
	lines = append(lines, "mode: offline synthetic fixtures in a temp directory; no network access")

	root, err := os.MkdirTemp("", "trustgate-doctor-*")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(root)

	files := map[string]string{
		"terraform/main.tf":                   fixtureTF,
		"terraform/federation.tf":             fixtureFederationTF,
		".github/workflows/env-deploy.yml":    fixtureEnvDeploy,
		".github/workflows/fork-pr.yml":       fixtureForkPR,
		".github/workflows/main-deploy.yml":   fixtureMainDeploy,
		".github/workflows/federation-pr.yml": fixtureFederationPR,
	}
	for rel, content := range files {
		if err := writeFile(root, rel, content); err != nil {
			return Result{}, err
		}
	}
	ctx := &scancontext.Context{
		Schema:                scancontext.SchemaV1,
		Repository:            "acme/payments",
		DefaultBranch:         "main",
		Branches:              []string{"main"},
		BranchesCollected:     true,
		Environments:          map[string]scancontext.EnvironmentInfo{"prod": {Protected: false}},
		EnvironmentsCollected: true,
	}
	res, err := scan.Run(scan.Options{
		Root: root, Repo: "acme/payments", Context: ctx, Version: version, GeneratedAt: "2026-12-17T00:00:00Z",
	})
	if err != nil {
		return Result{}, err
	}

	rules := checks.Rules()
	coverage := map[string]int{}
	for _, f := range res.Report.Findings {
		coverage[f.RuleID]++
	}
	covered := 0
	for _, rule := range rules {
		n := coverage[rule.ID]
		if n > 0 {
			covered++
		}
		sev := rule.Severity
		for _, f := range res.Report.Findings {
			if f.RuleID == rule.ID {
				sev = f.Severity
				break
			}
		}
		lines = append(lines, fmt.Sprintf("  %s  %-8s findings=%d  %s", rule.ID, sev, n, rule.Title))
	}
	s := res.Report.Summary
	lines = append(lines, fmt.Sprintf("workflows=%d jobs=%d oidc_jobs=%d roles=%d findings=%d (critical=%d high=%d medium=%d low=%d)",
		s.Workflows, s.Jobs, s.OIDCJobs, s.Roles, s.Findings, s.Critical, s.High, s.Medium, s.Low))
	lines = append(lines, fmt.Sprintf("rule coverage on self-test: %d/%d", covered, len(rules)))

	// Benign fixture must have zero findings.
	benignRoot, err := os.MkdirTemp("", "trustgate-doctor-benign-*")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(benignRoot)
	benignFiles := map[string]string{
		"terraform/main.tf":            benignTF,
		".github/workflows/deploy.yml": benignWorkflow,
	}
	for rel, content := range benignFiles {
		if err := writeFile(benignRoot, rel, content); err != nil {
			return Result{}, err
		}
	}
	benignCtx := &scancontext.Context{
		Schema: scancontext.SchemaV1, Repository: "acme/benign", DefaultBranch: "main",
		Branches: []string{"main"}, BranchesCollected: true,
		Environments: map[string]scancontext.EnvironmentInfo{}, EnvironmentsCollected: true,
	}
	benignRes, err := scan.Run(scan.Options{
		Root: benignRoot, Repo: "acme/benign", Context: benignCtx, Version: version, GeneratedAt: "2026-12-17T00:00:00Z",
	})
	if err != nil {
		return Result{}, err
	}
	lines = append(lines, fmt.Sprintf("benign fixture findings: %d", len(benignRes.Report.Findings)))
	for _, f := range benignRes.Report.Findings {
		lines = append(lines, fmt.Sprintf("  unexpected benign finding: %s %s: %s", f.ID, f.RuleID, f.Message))
	}

	ok := covered == len(rules)
	// Exact self-test expectations guard against accidental rule regressions.
	// 10 AWS findings + TG-011 (high) + TG-012 (high) + 2 TG-013 (critical: one
	// pull_request_target GCP login, one Azure login) = 14 findings.
	if len(res.Report.Findings) != 14 {
		ok = false
		lines = append(lines, fmt.Sprintf("  expected 14 self-test findings, got %d", len(res.Report.Findings)))
	}
	for _, want := range []struct{ RuleID, Severity string }{
		{"TG-003", "critical"}, {"TG-006", "critical"}, {"TG-010", "critical"},
		{"TG-011", "high"}, {"TG-012", "high"}, {"TG-013", "critical"},
	} {
		found := false
		for _, f := range res.Report.Findings {
			if f.RuleID == want.RuleID && f.Severity == want.Severity {
				found = true
				break
			}
		}
		if !found {
			ok = false
			lines = append(lines, fmt.Sprintf("  expected %s with severity %s", want.RuleID, want.Severity))
		}
	}
	if len(benignRes.Report.Findings) != 0 {
		ok = false
	}
	if len(res.FixPlan.Roles) == 0 {
		ok = false
		lines = append(lines, "  expected at least one least-privilege trust policy suggestion")
	}
	// Deterministic fix diff sanity: every suggested role diff must be non-empty.
	for _, rf := range res.FixPlan.Roles {
		if strings.TrimSpace(rf.Diff) == "" {
			ok = false
			lines = append(lines, "  empty trust-policy diff for "+rf.RoleARN)
		}
	}
	// Verify explain data: every finding must carry a path.
	for _, f := range res.Report.Findings {
		if len(f.Path) == 0 {
			ok = false
			lines = append(lines, "  finding without explain path: "+f.ID)
		}
	}
	status := "OK"
	if !ok {
		status = "FAILED"
	}
	lines = append(lines, "status: "+status)
	return Result{
		OK: ok, Output: strings.Join(lines, "\n") + "\n",
		CoveredRules: covered, ExpectedRules: len(rules), Findings: len(res.Report.Findings),
		BenignFindings: len(benignRes.Report.Findings),
	}, nil
}

func writeFile(root, rel, content string) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(content), 0o644)
}
