# Baseline IaC for the drift fixture. The live snapshot in
# examples/aws-import/snapshot.json differs from this file:
#   - deploy: trust policy was narrowed from repo:acme/payments:* to
#     ref:refs/heads/main; s3:ListBucket was removed from the inline policy;
#     PowerUserAccess was detached and AdministratorAccess was attached.
#   - legacy-wildcard: unchanged (wildcard trust).
#   - removed-role: deleted in AWS.
#   - unreferenced-app: created outside IaC.

resource "aws_iam_role" "deploy" {
  name = "deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:acme/payments:*"
        }
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        }
      }
    }]
  })
  managed_policy_arns = ["arn:aws:iam::aws:policy/PowerUserAccess"]
}

resource "aws_iam_role_policy" "deploy_read_one" {
  name = "read-one"
  role = aws_iam_role.deploy.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = "arn:aws:s3:::acme-releases/index.html"
    }]
  })
}

resource "aws_iam_role" "legacy_wildcard" {
  name = "legacy-wildcard"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:acme/payments:*"
        }
      }
    }]
  })
}

resource "aws_iam_role" "removed" {
  name = "removed-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/payments:ref:refs/heads/main"
        }
      }
    }]
  })
}
