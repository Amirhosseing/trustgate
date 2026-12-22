package terraform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tfFixture = `
provider "aws" {
  region = "us-east-1"
}

resource "aws_iam_role" "alpha" {
  name                = "alpha-role"
  path                = "/platform/"
  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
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

resource "aws_iam_policy" "reader" {
  name = "payments-reader"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::payments/index.html" }]
  })
}

resource "aws_iam_role_policy_attachment" "alpha_reader" {
  role       = aws_iam_role.alpha.name
  policy_arn = aws_iam_policy.reader.arn
}

resource "aws_iam_role_policy" "alpha_inline" {
  name = "inline-extra"
  role = aws_iam_role.alpha.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sqs:SendMessage", Resource = "*" }]
  })
}

data "aws_iam_policy_document" "doc_trust" {
  statement {
    sid     = "GitHub"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::222233334444:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:acme/payments:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "doc" {
  name               = "doc-role"
  assume_role_policy = data.aws_iam_policy_document.doc_trust.json
}

resource "aws_iam_policy" "shared" {
  name = "shared-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "ec2:DescribeInstances", Resource = "*" }]
  })
}

resource "aws_iam_policy_attachment" "shared" {
  name       = "shared"
  policy_arn = aws_iam_policy.shared.arn
  roles      = [aws_iam_role.doc.name]
}
`

func writeTF(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseDir(t *testing.T) {
	dir := t.TempDir()
	writeTF(t, dir, "main.tf", tfFixture)
	// Files under an ignored directory must not be parsed.
	writeTF(t, filepath.Join(dir, "vendor"), "ignored.tf", `resource "aws_iam_role" "x" { name = "x" }`)
	roles, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(roles) != 2 {
		t.Fatalf("roles = %d: %+v", len(roles), roles)
	}
	alpha, doc := roles[0], roles[1]
	if alpha.Source != "main.tf: aws_iam_role.alpha" {
		t.Fatalf("first role source = %q", alpha.Source)
	}
	if alpha.Name != "platform/alpha-role" {
		t.Errorf("alpha name = %q", alpha.Name)
	}
	if alpha.TrustError != "" {
		t.Fatalf("alpha trust error: %s", alpha.TrustError)
	}
	if len(alpha.Trust.Statement) != 1 {
		t.Fatalf("alpha trust statements = %d", len(alpha.Trust.Statement))
	}
	st := alpha.Trust.Statement[0]
	if st.Action[0] != "sts:AssumeRoleWithWebIdentity" || st.Principal.Federated[0] != "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" {
		t.Errorf("alpha trust statement = %+v", st)
	}
	if got := st.Condition["StringEquals"]["token.actions.githubusercontent.com:sub"]; len(got) != 1 || got[0] != "repo:acme/payments:ref:refs/heads/main" {
		t.Errorf("alpha sub condition = %v", got)
	}
	if len(alpha.Policies) != 3 {
		t.Fatalf("alpha policies = %d: %+v", len(alpha.Policies), alpha.Policies)
	}
	if alpha.Policies[0].Kind != "managed" || alpha.Policies[0].Name != "AdministratorAccess" {
		t.Errorf("policy[0] = %+v", alpha.Policies[0])
	}
	if alpha.Policies[1].Kind != "customer_managed" || alpha.Policies[1].Document == nil || alpha.Policies[1].Document.Statement[0].Action[0] != "s3:GetObject" {
		t.Errorf("policy[1] = %+v", alpha.Policies[1])
	}
	if alpha.Policies[2].Kind != "inline" || alpha.Policies[2].Name != "inline-extra" || alpha.Policies[2].Document == nil {
		t.Errorf("policy[2] = %+v", alpha.Policies[2])
	}

	if doc.Name != "doc-role" || doc.TrustError != "" {
		t.Fatalf("doc role = %+v", doc)
	}
	dst := doc.Trust.Statement[0]
	if dst.Sid != "GitHub" {
		t.Errorf("data doc sid = %q", dst.Sid)
	}
	if got := dst.Condition["StringEquals"]["token.actions.githubusercontent.com:sub"]; len(got) != 1 || got[0] != "repo:acme/payments:ref:refs/heads/main" {
		t.Errorf("data doc condition = %+v", dst.Condition)
	}
	if len(dst.Condition["StringEquals"]["token.actions.githubusercontent.com:aud"]) != 0 {
		t.Errorf("doc trust should not have aud: %+v", dst.Condition)
	}
	if len(doc.Policies) != 1 || doc.Policies[0].Name != "shared-policy" || doc.Policies[0].Document == nil || doc.Policies[0].Document.Statement[0].Action[0] != "ec2:DescribeInstances" {
		t.Errorf("doc policies = %+v", doc.Policies)
	}
}

func TestTerraformVariablesAndLocals(t *testing.T) {
	dir := t.TempDir()
	writeTF(t, dir, "variables.tf", `
variable "repo" {
  type    = string
  default = "acme/payments"
}

variable "branch" {
  default = "main"
}

variable "aud" {
  default = "sts.amazonaws.com"
}

variable "role_name" {
  default = "deploy-role"
}

variable "provider_account" {
  default = "111122223333"
}
`)
	writeTF(t, dir, "locals.tf", `
locals {
  sub_prefix = "repo:${var.repo}"
  sub        = "${local.sub_prefix}:ref:refs/heads/${var.branch}"
  provider   = "arn:aws:iam::${var.provider_account}:oidc-provider/token.actions.githubusercontent.com"
  actions    = ["s3:GetObject", "s3:ListBucket"]
}

locals {
  bucket_arn = "arn:aws:s3:::acme-releases/*"
}
`)
	writeTF(t, dir, "main.tf", `
resource "aws_iam_role" "deploy" {
  name = var.role_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = local.provider }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = var.aud
            "token.actions.githubusercontent.com:sub" = local.sub
          }
        }
      }
    ]
  })
}

resource "aws_iam_role" "heredoc" {
  name               = "heredoc-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "${local.provider}"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "${var.aud}",
          "token.actions.githubusercontent.com:sub": "${local.sub}"
        }
      }
    }
  ]
}
EOF
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.provider]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.sub]
    }
  }
}

resource "aws_iam_role" "data_doc" {
  name               = "data-doc-role"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy" "deploy" {
  name = "s3-read"
  role = aws_iam_role.deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.actions
      Resource = local.bucket_arn
    }]
  })
}
`)

	roles, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(roles) != 3 {
		t.Fatalf("roles = %d: %+v", len(roles), roles)
	}
	for _, role := range roles {
		if role.TrustError != "" {
			t.Errorf("%s: trust error: %s", role.Name, role.TrustError)
			continue
		}
		if len(role.Trust.Statement) != 1 {
			t.Errorf("%s: trust statements = %d", role.Name, len(role.Trust.Statement))
			continue
		}
		st := role.Trust.Statement[0]
		if got := st.Principal.Federated; len(got) != 1 || got[0] != "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" {
			t.Errorf("%s: federated principal = %v", role.Name, got)
		}
		if got := st.Condition["StringEquals"]["token.actions.githubusercontent.com:sub"]; len(got) != 1 || got[0] != "repo:acme/payments:ref:refs/heads/main" {
			t.Errorf("%s: sub condition = %v", role.Name, got)
		}
	}
	byName := map[string]int{}
	for i, r := range roles {
		byName[r.Name] = i
	}
	deployIdx, ok := byName["deploy-role"]
	if !ok {
		t.Fatalf("role name from var.role_name not resolved: %+v", roles)
	}
	deploy := roles[deployIdx]
	if got := deploy.Trust.Statement[0].Condition["StringEquals"]["token.actions.githubusercontent.com:aud"]; len(got) != 1 || got[0] != "sts.amazonaws.com" {
		t.Errorf("aud condition = %v", got)
	}
	if len(deploy.Policies) != 1 || deploy.Policies[0].Document == nil {
		t.Fatalf("deploy policies = %+v", deploy.Policies)
	}
	stmt := deploy.Policies[0].Document.Statement[0]
	if len(stmt.Action) != 2 || stmt.Action[0] != "s3:GetObject" || stmt.Action[1] != "s3:ListBucket" {
		t.Errorf("local actions = %v", stmt.Action)
	}
	if len(stmt.Resource) != 1 || stmt.Resource[0] != "arn:aws:s3:::acme-releases/*" {
		t.Errorf("local resource = %v", stmt.Resource)
	}

	// Variables without defaults / unresolved expressions must fail closed, not guess.
	unresolvedDir := t.TempDir()
	writeTF(t, unresolvedDir, "main.tf", `
variable "repo" {
  type = string
}

resource "aws_iam_role" "unresolved" {
  name = "unresolved-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:sub" = "repo:${var.repo}:ref:refs/heads/main"
        }
      }
    }]
  })
}
`)
	roles, warnings, err = ParseDir(unresolvedDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 1 || roles[0].TrustError == "" {
		t.Errorf("unresolved variable should fail closed: roles=%+v warnings=%v", roles, warnings)
	}
}

func TestTerraformErrorsAndWarnings(t *testing.T) {
	dir := t.TempDir()
	writeTF(t, dir, "bad.tf", `
resource "aws_iam_role" "bad" {
  name               = "bad-role"
  assume_role_policy = "{not json"
}

resource "aws_iam_role" "unknown_name" {
  name = var.role_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
    }]
  })
}

resource "aws_iam_role_policy" "orphan" {
  name   = "orphan"
  role   = "missing-role"
  policy = "{}"
}

data "aws_iam_policy_document" "unsupported" {
  source_policy_documents = ["[]"]
  statement {
    actions = ["s3:GetObject"]
    resources = ["arn:aws:s3:::bucket/*"]
  }
}

data "aws_iam_policy_document" "empty" {
}
`)
	roles, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	warnText := strings.Join(warnings, "\n")
	for _, want := range []string{
		"assume_role_policy is not valid policy JSON",
		"role name is not a literal",
		"role reference could not be resolved",
		"source_policy_documents",
		"has no statement blocks",
	} {
		if !strings.Contains(warnText, want) {
			t.Errorf("warnings missing %q:\n%s", want, warnText)
		}
	}
	if len(roles) != 2 {
		t.Fatalf("roles = %d", len(roles))
	}
	var bad, unknownFound bool
	for _, r := range roles {
		if r.Name == "bad-role" && r.TrustError != "" {
			bad = true
		}
		if r.Name == "unknown_name" && r.TrustError == "" {
			unknownFound = true
		}
	}
	if !bad || !unknownFound {
		t.Errorf("roles = %+v", roles)
	}

	// Syntax error in one file is reported as a warning, others still parse.
	syntaxDir := t.TempDir()
	writeTF(t, syntaxDir, "broken.tf", `resource "aws_iam_role" "x" {`)
	writeTF(t, syntaxDir, "ok.tf", `resource "aws_iam_role" "ok" {
  name = "ok-role"
  assume_role_policy = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
}`)
	roles, warnings, err = ParseDir(syntaxDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 1 || len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "broken.tf") {
		t.Errorf("syntax handling roles=%d warnings=%v", len(roles), warnings)
	}
}
