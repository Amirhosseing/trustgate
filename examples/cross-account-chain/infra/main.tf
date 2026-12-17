# Intentionally vulnerable example: CI role in account 111122223333 chains into
# an administrator role in account 222233334444 through a cross-account trust.
# Run `trustgate scan examples/cross-account-chain`.

resource "aws_iam_role" "ci_runner" {
  name = "ci-runner"

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
      },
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

resource "aws_iam_role_policy" "ci_promote" {
  name = "promote-production"
  role = aws_iam_role.ci_runner.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sts:AssumeRole"]
        Resource = ["arn:aws:iam::222233334444:role/prod-admin"]
      }
    ]
  })
}

resource "aws_iam_role" "prod_admin" {
  name                = "prod-admin"
  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::111122223333:role/ci-runner"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
}
