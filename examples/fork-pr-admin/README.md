# Example: fork PR can assume an administrator role

**Scenario:** `pr-preview` runs on `pull_request_target` with `id-token: write` and
assumes `arn:aws:iam::111122223333:role/pr-admin`. The role trust policy allows the
GitHub subject `repo:acme/payments:pull_request` and the role has
`AdministratorAccess` attached. Any fork pull request that reaches the OIDC step can
request the same subject and obtain administrator credentials.

**Expected findings**

| Rule | Severity | Why |
|---|---|---|
| `TG-003` | critical | `pull_request_target` job matches a role trust that accepts `pull_request` |
| `TG-010` | critical | the OIDC-reachable role attaches `AdministratorAccess` |

**Try it**

```sh
trustgate scan examples/fork-pr-admin --repo acme/payments \
  --context examples/fork-pr-admin/context.json --out md

trustgate explain TG-003-f122fe59 --root examples/fork-pr-admin \
  --repo acme/payments --context examples/fork-pr-admin/context.json

trustgate fix examples/fork-pr-admin --repo acme/payments \
  --context examples/fork-pr-admin/context.json
```

The fix output removes the `pull_request` subject in favor of exact `main` subjects
and recommends job-level `id-token: write` plus removing `AdministratorAccess`.
