# Intentionally vulnerable example: wildcard OIDC subject, missing audience
# condition, over-broad S3 policy, and an unprotected environment.
# Run `trustgate scan examples/wildcard-sub`.

resource "aws_iam_role" "wildcard_deploy" {
  name = "wildcard-deploy"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringLike = {
            "token.actions.githubusercontent.com:sub" = "repo:acme/payments:*"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "deploy_bucket" {
  name = "deploy-bucket"
  role = aws_iam_role.wildcard_deploy.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:*"]
        Resource = ["arn:aws:s3:::acme-prod-artifacts/*"]
      }
    ]
  })
}
