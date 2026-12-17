# Example: wildcard subject and broad deploy role

**Scenario:** a push deployment uses the GitHub environment `prod`. The role trust
allows `StringLike repo:acme/payments:*` (every branch, tag, environment and PR in
the repository) and does not constrain `aud`. The role's inline policy allows
`s3:*` on the artifact bucket path, `id-token: write` is granted to a non-OIDC
`notify` job at the workflow level, and repository context reports `prod` has no
protection rules.

**Expected findings**

| Rule | Severity | Why |
|---|---|---|
| `TG-001` | high | trust uses `StringLike` with `repo:acme/payments:*` |
| `TG-002` | medium | no `aud` condition in the trust policy |
| `TG-004` | low | `notify` job inherits `id-token: write` without an OIDC step |
| `TG-005` | medium | inline policy allows `s3:*` on `arn:aws:s3:::acme-prod-artifacts/*` |
| `TG-008` | high | the trusted environment `prod` is reported unprotected |

**Try it**

```sh
trustgate scan examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json --out md

trustgate fix examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json
```

`fix` suggests an exact `environment:prod` subject with `aud` `sts.amazonaws.com`
and moving `id-token: write` to the `deploy` job only.
