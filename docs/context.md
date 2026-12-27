# Context evidence (`trustgate.context/v1`)

TrustGate's scan pipeline is offline: `scan`, `explain`, `graph`, `fix` and `doctor` never use the network. Two checks need facts that are not in workflow or IaC files:

- **Branches** — which branches actually exist, for `TG-009` stale-branch trust.
- **Environment protection** — whether a GitHub environment has protection rules or a deployment branch policy, for `TG-008`.
- **Role accounts** — optional AWS account IDs for roles whose account cannot be inferred from an OIDC provider ARN, a workflow ARN, or an `--aws-import` snapshot ARN, for `TG-007` cross-account trust and `TG-006` chain ARNs.

Context is independent of the other optional inputs: `--baseline` (previous report), `--profile` (policy profile), `--changed-only` (git diff filter) and `--aws-import` (read-only AWS IAM snapshot). They can be combined; `scan` itself still never touches the network.

You can provide these facts with a context JSON file.

## Generating a context file

```sh
# Public repository (unauthenticated; rate limits apply)
trustgate context --repo acme/payments --output context.json

# Private repository or higher rate limits: use a read-only token
# (fine-grained: repository metadata/contents read + Actions/environments read as needed)
export GITHUB_TOKEN=...
trustgate context --repo acme/payments --output context.json
```

`trustgate context` reads `GITHUB_TOKEN`, then `GH_TOKEN`. It only sends `GET` requests to:

- `GET /repos/{owner}/{repo}` — default branch
- `GET /repos/{owner}/{repo}/branches?per_page=100&page=N` — branch names (up to 10 pages)
- `GET /repos/{owner}/{repo}/environments?per_page=100&page=N` — environment names and protection metadata (up to 10 pages)

The token is not written to the context file. `--api-url` or `GITHUB_API_URL` can point at a GitHub Enterprise API; only use an API URL you trust, because the token is sent there.

If the environments endpoint is denied (HTTP 403/404), context is still produced with `environments_collected: false` and a warning; `TG-008` is then skipped.

### How protection is classified

An environment is marked `"protected": true` when the API reports at least one item in `protection_rules` **or** a non-null `deployment_branch_policy`. The rule types are stored in `rules`.

This is a useful approximation, not a guarantee: custom deployment policies, organization rulesets and required reviewers configured in unusual ways should be verified in repository settings.

## Schema

```json
{
  "schema": "trustgate.context/v1",
  "repository": "acme/payments",
  "default_branch": "main",
  "branches": ["main", "release/v1"],
  "branches_collected": true,
  "environments": {
    "prod": {"protected": true, "rules": ["required_reviewers"]},
    "staging": {"protected": false}
  },
  "environments_collected": true,
  "role_accounts": {
    "prod-admin": "222233334444"
  },
  "fetched_at": "2026-12-17T00:00:00Z",
  "warnings": []
}
```

| Field | Meaning |
|---|---|
| `schema` | Optional on input; if present must be `trustgate.context/v1` |
| `repository` | `owner/repo` used for OIDC subjects when `--repo` is not passed |
| `default_branch` | Default branch used for `schedule` subjects (fallback: `main`) |
| `branches` | Known branch names (without `refs/heads/`) |
| `branches_collected` | `true` makes the branch list authoritative, including an intentionally empty list. Loading a non-empty `branches` array sets it to `true`; the `context` command always sets `true` |
| `environments` | Map of environment name → `{protected, rules}` |
| `environments_collected` | `true` means environment data was collected. Loading a non-empty `environments` map sets it to `true`; the `context` command sets `true` even for an empty map |
| `role_accounts` | Optional map of role name → 12-digit AWS account ID |
| `fetched_at` | Informational timestamp |
| `warnings` | Warnings from the fetcher (for example environments unavailable) |

Unknown fields are ignored by `encoding/json`; unknown schema values are rejected. The file is data only — TrustGate never executes anything from it.

## Behavior matrix

| Situation | `TG-008` | `TG-009` | Repository identity |
|---|---|---|---|
| `--context` with branches + environments collected | Evaluated; only listed unprotected environments fire | Evaluated against context branches (empty list = all branch trusts stale) | `--repo`, else context `repository`, else local git root, else directory name |
| `--context` with branches only | Skipped + warning | Evaluated | Same |
| No context, scan root is a git top level | Skipped + warning | Evaluated against local + `origin` branch refs | `--repo`, else `origin` remote, else directory name |
| No context, scan root is not a git top level | Skipped + warning | Skipped + warning | `--repo`, else directory name + warning |

Local git metadata is used **only** when the scan root itself is the top level of a clone (`git rev-parse --show-toplevel` equals the root after path normalization). This prevents inheriting a remote or branch list from an unrelated parent repository (for example a dotfiles repository in a home directory). TrustGate runs only local read commands: `git rev-parse`, `git remote get-url origin` and `git for-each-ref`; it never fetches.

## Role account resolution order

For each parsed role, the account used in `arn:aws:iam::<account>:role/<name>` is determined by:

1. `role_accounts[role_name]` from context;
2. the account in a GitHub OIDC provider ARN (`arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com`) referenced by the role's trust policy (if multiple, the lowest sorted account is used);
3. the account in a workflow `role-to-assume` ARN that matches the role name (adopted when the role account is still unknown);
4. otherwise the role ARN is rendered as `arn:aws:iam::<unknown-account>:role/<name>` and checks needing a known account (for example `TG-007`) are skipped for that role.

## Manual context files

For tests, demos or air-gapped environments you can write the JSON by hand (see `examples/*/context.json`). Keep real context files out of commits when they reveal internal environment names or account IDs; `.gitignore` ignores common report/inventory names but not a file literally named `context.json`, so store engagement context outside the repository or in a private location.
