# TrustGate report schemas

| | |
|---|---|
| **Schema id** | `trustgate.report/v1` (Go: `report.SchemaV1` in `internal/report/report.go`) |
| **File** | [`trustgate.report.v1.schema.json`](trustgate.report.v1.schema.json) |
| **`$id`** | `https://github.com/Amirhosseing/trustgate/blob/main/schemas/trustgate.report.v1.schema.json` |
| **Dialect** | JSON Schema draft 2020-12 |
| **Produced by** | `trustgate scan --out json` |

The schema describes the JSON report document: top-level `schema`, `tool`, `generated_at`, `repository`, `summary`, `findings`, `roles`, `reachability`, `context_used`, and the optional `assume_edges`, `unresolved_roles`, `warnings` and `baseline` objects. It covers **only** the `trustgate.report/v1` scan report; SARIF, Markdown, Mermaid and the `trustgate.context/v1` context file have separate formats.

## Versioning and compatibility

- The schema id ends in `/v1`. Within v1, changes are **additive**: new optional fields, new checks/rules (`TG-011` and up), new `event` values, and new optional objects may be added at any time.
- Consumers **must ignore unknown properties**; `additionalProperties` is intentionally left open in the schema.
- Removing or renaming fields, changing a field's type or meaning, narrowing `severity`/`status` values, or changing the `schema` constant requires a new schema id (`trustgate.report/v2`) and a corresponding schema file.
- `findings[].id` remains a deterministic `TG-00N-<8 hex>` string and is the baseline match key; `findings[].severity` is one of `critical`, `high`, `medium`, `low`, `info`; `findings[].status` is `new` or `existing` when a baseline is applied.

## Validation in CI

`go test ./...` runs the tests in [`internal/schemacheck`](../internal/schemacheck), a standard-library-only validator for the draft 2020-12 subset used by this schema (`type`, `required`, `properties`, `items`, `enum`, `const`, `pattern`, `minimum`, `maximum`, `additionalProperties`, `anyOf`, `oneOf`, local `$ref`). It validates the committed example reports under [`examples/`](examples/) against the schema and checks that malformed reports are rejected.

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

When the report output changes, update the schema and regenerate the examples in the same pull request.
