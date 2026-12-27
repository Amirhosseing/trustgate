# Examples

These directories are intentionally vulnerable. They exist to demonstrate TrustGate findings, explanations and fixes; do not copy them into real repositories.

| Example | Scenario | Findings (rule / severity) |
|---|---|---|
| [`fork-pr-admin`](fork-pr-admin/) | `pull_request_target` + `id-token: write` can assume an administrator role whose trust accepts `pull_request` | `TG-003` critical, `TG-010` critical |
| [`wildcard-sub`](wildcard-sub/) | `StringLike repo:acme/payments:*`, missing `aud`, `s3:*`, workflow-level `id-token: write` with an unused job, unprotected `prod` environment | `TG-001` high, `TG-008` high, `TG-002` medium, `TG-005` medium, `TG-004` low |
| [`cross-account-chain`](cross-account-chain/) | CI role in account `111122223333` can assume `prod-admin` in `222233334444` with `AdministratorAccess` | `TG-006` critical, `TG-010` high, `TG-007` medium |
| [`gcp-azure-federation`](gcp-azure-federation/) | `pull_request_target` logs in to GCP WIF and Azure with wildcard-subject providers | `TG-013` critical ×2, `TG-011` high (gcp), `TG-012` high (azure) |
| [`aws-import`](aws-import/) | Not a scan example: synthetic `trustgate.aws-import/v1` snapshot, Terraform baseline and embedded-model baseline report for offline `drift` | drift: 2 added, 2 removed, 2 changed |

All examples use the synthetic repository `acme/payments`, documentation AWS account IDs (`111122223333`, `222233334444`, `333344445555`) and no real credentials or targets. `gcp-azure-federation` additionally uses documentation project numbers (`123456789`) and zeroed subscription/tenant/client IDs.

Run one:

```sh
trustgate scan examples/fork-pr-admin --repo acme/payments \
  --context examples/fork-pr-admin/context.json --out md

trustgate fix examples/fork-pr-admin --repo acme/payments \
  --context examples/fork-pr-admin/context.json
```

Each example README lists its expected findings and suggested commands. Finding IDs are deterministic; copy an ID from `scan` output or JSON for `trustgate explain`.
