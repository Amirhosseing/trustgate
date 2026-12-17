# Example: cross-account role chain to production admin

**Scenario:** the release workflow assumes `arn:aws:iam::111122223333:role/ci-runner`
through GitHub OIDC. That role's identity policy allows `sts:AssumeRole` on
`arn:aws:iam::222233334444:role/prod-admin`, whose trust policy accepts the CI role
ARN and which carries `AdministratorAccess`. The context file supplies the role
accounts (the target role has no OIDC provider to infer from).

**Expected findings**

| Rule | Severity | Why |
|---|---|---|
| `TG-006` | critical | OIDC-reachable `ci-runner` can assume the administrator role `prod-admin` |
| `TG-007` | medium | `prod-admin` trusts a principal in another account (`111122223333`) |
| `TG-010` | high | `prod-admin` attaches `AdministratorAccess` (not directly OIDC-reachable) |

**Try it**

```sh
trustgate scan examples/cross-account-chain --repo acme/payments \
  --context examples/cross-account-chain/context.json --out md

trustgate graph examples/cross-account-chain --repo acme/payments \
  --context examples/cross-account-chain/context.json --out mermaid

trustgate explain TG-006-13623922 --root examples/cross-account-chain \
  --repo acme/payments --context examples/cross-account-chain/context.json
```

The fix plan scopes `ci-runner`'s trust to exact `main` subjects with `aud`, and
recommends removing the chain and replacing `AdministratorAccess` with least privilege.
