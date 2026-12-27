# aws-import (drift fixture)

A synthetic AWS IAM snapshot in `trustgate.aws-import/v1` format, the local
Terraform baseline it drifted from, and a baseline scan report with an embedded
model (`baseline.json`).

| File | Purpose |
|---|---|
| `snapshot.json` | Point-in-time IAM snapshot: 3 roles (`deploy`, `legacy-wildcard`, `unreferenced-app`), inline/attached policy documents, and the GitHub OIDC provider. This is the same shape `trustgate collect aws` emits. |
| `iac/main.tf` | Baseline Terraform: `deploy` trusts `repo:acme/payments:*`, has inline policy `read-one` with `s3:GetObject` + `s3:ListBucket`, and attaches `PowerUserAccess`; `legacy-wildcard` trusts `repo:acme/payments:*`; `removed-role` exists. |
| `baseline.json` | `trustgate scan examples/aws-import/iac --repo acme/payments --out json --fail-on none --now 2026-12-27T00:00:00Z --embed-model` output. |

Drift between `iac/main.tf` and `snapshot.json` (all offline):

```sh
trustgate drift --baseline examples/aws-import/baseline.json \
  --import examples/aws-import/snapshot.json
```

Expected (exit code 2):

- **Added**: `unreferenced-app` role (created outside IaC); `AdministratorAccess` attached to `deploy`.
- **Removed**: `removed-role`; `PowerUserAccess` detached from `deploy`.
- **Changed**: `deploy` trust policy (`StringLike repo:acme/payments:*` → `StringEquals ref:refs/heads/main`); `deploy` inline policy `read-one` (`s3:ListBucket` removed); `legacy-wildcard` trust policy (added `aud` condition).

Use the snapshot as an extra IAM source for a scan (no AWS credentials or network):

```sh
trustgate scan . --repo acme/payments --aws-import examples/aws-import/snapshot.json
```
