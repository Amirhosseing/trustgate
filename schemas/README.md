# TrustGate schemas

| Schema id | File | Produced by | `$id` |
|---|---|---|---|
| `trustgate.report/v1` | [`trustgate.report.v1.schema.json`](trustgate.report.v1.schema.json) | `trustgate scan --out json` | `https://github.com/Amirhosseing/trustgate/blob/main/schemas/trustgate.report.v1.schema.json` |
| `trustgate.aws-import/v1` | [`trustgate.aws-import.v1.schema.json`](trustgate.aws-import.v1.schema.json) | `trustgate collect aws` (or a hand-written fixture) | `https://github.com/Amirhosseing/trustgate/blob/main/schemas/trustgate.aws-import.v1.schema.json` |
| `trustgate.drift/v1` | [`trustgate.drift.v1.schema.json`](trustgate.drift.v1.schema.json) | `trustgate drift --out json` | `https://github.com/Amirhosseing/trustgate/blob/main/schemas/trustgate.drift.v1.schema.json` |

All three use JSON Schema draft 2020-12 and leave `additionalProperties` open.

## `trustgate.report/v1`

The schema describes the JSON report document: top-level `schema`, `tool`, `generated_at`, `repository`, `summary`, `findings`, `roles`, `reachability`, `context_used`, and the optional `assume_edges`, `unresolved_roles`, `warnings`, `baseline`, `profile` (`permissive`/`balanced`/`strict`), `changed_only` (`since`, `files`, `dropped_findings`) and `model` (embedded normalized model from `--embed-model`) objects. Findings may carry `provider` (`gcp`/`azure`) for `TG-011` … `TG-013`. It covers **only** the `trustgate.report/v1` scan report; SARIF, Markdown, Mermaid and the `trustgate.context/v1` context file have separate formats.

## `trustgate.aws-import/v1`

Read-only AWS IAM snapshot emitted by `trustgate collect aws` (or a fixture such as [`examples/aws-import/snapshot.json`](../examples/aws-import/snapshot.json)): `schema`, `provider: "aws"`, `account`, `region`, `collected_at`, `source`, `roles[]` (name, ARN, `trust_policy`, `inline_policies[]`, `attached_policies[]` with default-version documents) and `oidc_providers[]`. Usable as `scan --aws-import FILE` and `drift --import FILE` input.

## `trustgate.drift/v1`

Drift report emitted by `trustgate drift --out json`: `schema`, `baseline`, `snapshot` (`live` or `import:<path>`), `account`, `region`, `summary` (`added`/`removed`/`changed` counts), `added`/`removed`/`changed` arrays of `{kind: role|trust_policy|policy, name, role, policy, policy_kind, details[]}` and optional `warnings`.

## Versioning and compatibility

- The schema id ends in `/v1`. Within v1, changes are **additive**: new optional fields, new checks/rules (`TG-011` and up), new `event` values, and new optional objects may be added at any time.
- Consumers **must ignore unknown properties**; `additionalProperties` is intentionally left open in the schema.
- Removing or renaming fields, changing a field's type or meaning, narrowing `severity`/`status` values, or changing the `schema` constant requires a new schema id (`trustgate.report/v2`) and a corresponding schema file.
- `findings[].id` remains a deterministic `TG-00N-<8 hex>` string and is the baseline match key; `findings[].severity` is one of `critical`, `high`, `medium`, `low`, `info`; `findings[].status` is `new` or `existing` when a baseline is applied.

## Validation in CI

`go test ./...` runs the tests in [`internal/schemacheck`](../internal/schemacheck), a standard-library-only validator for the draft 2020-12 subset used by these schemas (`type`, `required`, `properties`, `items`, `enum`, `const`, `pattern`, `minimum`, `maximum`, `additionalProperties`, `anyOf`, `oneOf`, local `$ref`). It validates the committed example reports under [`examples/`](examples/) against the report schema, validates `examples/aws-import/snapshot.json`, `examples/aws-import/baseline.json` and `schemas/examples/aws-import/trustgate.drift.v1.json` against their schemas, and checks that malformed reports/imports/drift documents are rejected.

The example reports are deterministic outputs of the tool (fixed `--now`) and are regenerated from the repository root with:

```sh
go run ./cmd/trustgate scan examples/cross-account-chain --repo acme/payments \
  --context examples/cross-account-chain/context.json --out json --fail-on none \
  --now 2026-12-17T00:00:00Z \
  --output schemas/examples/trustgate.report.v1.cross-account-chain.json

go run ./cmd/trustgate scan examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json --out json --fail-on none \
  --now 2026-12-17T00:00:00Z --output /tmp/wildcard-sub.json
go run ./cmd/trustgate scan examples/wildcard-sub --repo acme/payments \
  --context examples/wildcard-sub/context.json --baseline /tmp/wildcard-sub.json \
  --out json --fail-on none --now 2026-12-17T00:00:00Z \
  --output schemas/examples/trustgate.report.v1.baseline.json
```

Drift and import examples are regenerated offline from the fixture:

```sh
go run ./cmd/trustgate scan examples/aws-import/iac --repo acme/payments \
  --out json --fail-on none --now 2026-12-27T00:00:00Z --embed-model \
  --output examples/aws-import/baseline.json
go run ./cmd/trustgate drift --baseline examples/aws-import/baseline.json \
  --import examples/aws-import/snapshot.json --out json \
  --output schemas/examples/aws-import/trustgate.drift.v1.json   # exits 2 (drift present)
```

When the report, import or drift output changes, update the schemas and regenerate the examples in the same pull request.
