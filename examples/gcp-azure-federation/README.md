# gcp-azure-federation

A `pull_request_target` workflow logs in to GCP (Workload Identity Federation) and Azure (federated identity credential) with `id-token: write`. Both providers trust a wildcard GitHub subject for `acme/payments`, so fork-originated pull requests can obtain GCP and Azure tokens.

Run it offline:

```sh
trustgate scan examples/gcp-azure-federation --repo acme/payments \
  --context examples/gcp-azure-federation/context.json --fail-on none
```

| Rule | Severity | Why |
|---|---|---|
| `TG-011` | high | GCP provider `attribute_condition` is `assertion.sub == "repo:acme/payments:*"` (wildcard) |
| `TG-012` | high | Azure federated credential subject is `repo:acme/payments:*` (wildcard) |
| `TG-013` | critical (x2) | `pull_request_target` jobs can obtain `repo:acme/payments:pull_request`, which both providers trust |

No AWS resources are involved; this example exercises the GCP/Azure provider checks only.
