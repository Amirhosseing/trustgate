# Benchmark and evidence

This page records how to reproduce TrustGate's offline behavior on its own synthetic fixtures and on this repository, with honest results. Numbers below were measured on 2026-12-27 on a Windows 11 x64 workstation (Go 1.27.5, `go build` release flags not used — a normal local build) and are indicative only; re-run the commands to measure your own machine.

Nothing here claims external adoption or third-party performance comparisons.

## Method

All commands run from the repository root after building the binary:

```sh
go build -o bin/trustgate ./cmd/trustgate
```

1. **Doctor self-test** — synthetic fixtures in a temp directory, all 13 rules, plus a benign fixture:

   ```sh
   time ./bin/trustgate doctor
   ```

2. **Self-scan** — scan this repository (its own `.github/workflows/`, `examples/` Terraform and CloudFormation) and count findings. All findings come from the intentionally vulnerable examples; there is no other IaC in the repository.

   ```sh
   ./bin/trustgate scan . --repo acme/trustgate --out json --fail-on none \
     --now 2026-12-27T00:00:00Z --output /tmp/self.json
   python3 -c "import json; r=json.load(open('/tmp/self.json')); print(r['summary']); print([(f['rule_id'], f['severity']) for f in r['findings']])"
   ```

   The scan of `.` prints one warning because `examples/aws-import/iac/main.tf` has no GitHub OIDC provider ARN and no context file, so `prod-admin` resolves to `<unknown-account>`; that is expected for a context-free scan.

3. **Example assertions** — the four scan examples:

   ```sh
   for ex in fork-pr-admin wildcard-sub cross-account-chain gcp-azure-federation; do
     ./bin/trustgate scan "examples/$ex" --repo acme/payments --context "examples/$ex/context.json" \
       --out json --output "/tmp/$ex.json" --fail-on none --now 2026-12-17T00:00:00Z
   done
   ```

4. **Profiles on one example** (`examples/wildcard-sub`):

   ```sh
   for p in strict permissive; do
     ./bin/trustgate scan examples/wildcard-sub --repo acme/payments \
       --context examples/wildcard-sub/context.json --profile "$p" --out json \
       --output "/tmp/$p.json" --fail-on none --now 2026-12-17T00:00:00Z
   done
   ```

5. **Offline AWS import + drift** (no credentials, no network):

   ```sh
   ./bin/trustgate scan examples/aws-import/iac --repo acme/payments --out json \
     --fail-on none --now 2026-12-27T00:00:00Z --embed-model --output /tmp/drift-baseline.json
   ./bin/trustgate drift --baseline /tmp/drift-baseline.json \
     --import examples/aws-import/snapshot.json --out json --output /tmp/drift.json || test $? -eq 2
   ```

6. **Changed-only** inside a git checkout (run from the repository root, after committing a change to one example file):

   ```sh
   ./bin/trustgate scan examples/gcp-azure-federation --repo acme/payments \
     --context examples/gcp-azure-federation/context.json --changed-only --since HEAD~1 \
     --out json --fail-on none
   ```

## Results (2026-12-27, Windows 11 x64, Go 1.27.5)

| Measurement | Result |
|---|---|
| `trustgate doctor` | exit 0; `rule coverage on self-test: 13/13`; 14 findings (5 critical, 4 high, 3 medium, 2 low); benign fixture 0 findings; `status: OK`; ~0.8 s wall time including temp-dir setup and two scans |
| `trustgate scan . --repo acme/trustgate` | 13 findings, 7 roles, 4 workflows, 1 warning (unknown-account role in `examples/aws-import/iac`); ~0.5 s wall time. Every finding is from `examples/`: `TG-001` ×3 (high), `TG-010` ×2 (high), `TG-002` ×2 (medium), `TG-005` ×2 (medium), `TG-004` ×2 (low), `TG-011` ×1 (high, `examples/gcp-azure-federation`), `TG-012` ×1 (high, `examples/gcp-azure-federation`) |
| `examples/fork-pr-admin` | 2 findings: `TG-003` critical, `TG-010` critical |
| `examples/wildcard-sub` | 5 findings: `TG-001` high, `TG-008` high, `TG-002` medium, `TG-005` medium, `TG-004` low |
| `examples/cross-account-chain` | 3 findings: `TG-006` critical, `TG-007` medium, `TG-010` high |
| `examples/gcp-azure-federation` | 4 findings: `TG-013` critical ×2, `TG-011` high, `TG-012` high |
| `wildcard-sub --profile strict` | 5 findings, same IDs: `TG-001` critical, `TG-008` critical, `TG-002` high, `TG-005` high, `TG-004` medium |
| `wildcard-sub --profile permissive` | 4 findings (`TG-004` dropped): `TG-001` medium, `TG-008` medium, `TG-002` low, `TG-005` low |
| `drift` on `examples/aws-import` | exit 2; added=2, removed=2, changed=2 (trust policy + inline policy changed; `AdministratorAccess` added, `PowerUserAccess` removed; `unreferenced-app` added, `removed-role` removed) |
| `go test ./...` | all packages pass offline; git-dependent tests create temporary repositories; AWS client tests use `httptest` servers |

Self-scan findings are intentional: they are the vulnerable example fixtures committed under `examples/` (and the `examples/aws-import/iac/main.tf` baseline used for drift). The repository's own workflows and release configuration produce no findings other than `TG-004` on `release.yml` (the release job grants `id-token: write` for keyless cosign/attestations, which TrustGate's AWS-oriented OIDC detection does not classify as a role assumption — a known false-positive class for non-AWS OIDC use).

## What is not measured

- No live AWS calls were made for this benchmark; `collect aws` and `drift --live` are covered by offline `httptest` tests only.
- No external repositories were scanned, so there are no false-positive/false-negative rates on real-world code.
- Timings are single runs on one machine, not statistically controlled; they include process startup and filesystem cache effects.
