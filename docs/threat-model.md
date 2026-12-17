# Threat model

TrustGate is designed to run on untrusted repository content, including pull requests from forks, in CI and on developer laptops. Its own attack surface is therefore small by design and documented here.

## Assets to protect

1. **Developer/CI workstation or runner** — no arbitrary code execution, no credential exfiltration, no unbounded resource consumption while scanning.
2. **Cloud accounts** — TrustGate never authenticates to AWS and never requests OIDC tokens; it only reads local configuration files.
3. **GitHub token** (only for the optional `context` command) — least-privilege read token should be used; it must not leak into output files or to unintended hosts.
4. **Integrity of reports** — findings and paths must not be fabricated by parser confusion; untrusted text must not become executable when rendered.
5. **Secrets in repository files** — scanned files are not uploaded anywhere by `scan`; reports contain parsed policy fragments, role/workflow names and paths, and must still be treated as sensitive engagement data.

## Trust boundaries and untrusted inputs

| Input | Trust level | Handling |
|---|---|---|
| Workflow YAML, Terraform HCL, CloudFormation JSON/YAML | Untrusted repository content | Parsed as data with size limits. YAML alias expansion has a visit budget (200,000 nodes) and depth limit (64). HCL evaluation provides only `jsonencode`; variables/locals/functions other than that are unresolved and produce warnings or `TrustError`. No file/exec/env functions are available. CloudFormation and JSON are capped at 2 MiB; workflows at 1 MiB |
| File names/paths | Untrusted | Used only as labels/source strings in reports; never executed or passed to a shell |
| Git repository metadata | Semi-trusted local filesystem | Used only when the scan root is the git top level; fixed commands `git rev-parse`, `git remote get-url origin`, `git for-each-ref` with `GIT_TERMINAL_PROMPT=0`; no network; failures are ignored |
| `--context` file | User-provided data | JSON parsed into typed structs; unknown fields ignored; schema validated when present; no execution |
| GitHub API responses (`context` command only) | Untrusted network data from configured API host | Bounded reads (4 MiB per response, 10 pages); parsed as JSON; branch names and environment names treated as data. The API host defaults to `https://api.github.com`; `--api-url`/`GITHUB_API_URL` overrides are trusted configuration. The token is sent only to that host |
| CLI arguments / environment | Trusted operator input | Parsed with Go `flag`; path and output are used with ordinary filesystem APIs |

## Specific risks and mitigations

### Malicious repository content causing code execution

There is no execution of hooks, scripts, expressions or binaries from scanned files. Terraform evaluation is restricted to a sandboxed cty evaluation context with one pure function (`jsonencode`). HCL `file()`, `templatefile()`, `env()`, `run()` and provider functions are not registered and therefore fail closed (unresolved).

### Denial of service while parsing

- Workflow/Terraform/CloudFormation file sizes are bounded (see table). Larger files are skipped with a warning.
- YAML anchors/aliases are expanded with a node budget and recursion depth limit, including self-referential aliases; exceeding the budget truncates conversion rather than exhausting memory. A regression test covers an alias-expansion bomb.
- HCL parsing is bounded by file size; the HCL parser itself has no recursive evaluation from user functions.
- Role-chain enumeration is capped (4 hops, 100 chains). Lists are sorted deterministically.
- The GitHub context fetcher limits pages and response bytes and uses a 15-second HTTP timeout.
- Remaining limits: extremely many small files can still consume time proportional to total input size; the analysis has no global file-count cap. Run it on repositories you trust enough to parse in CI.

### Token leakage in `context` command

- The token is read from `GITHUB_TOKEN` or `GH_TOKEN` and placed only in the `Authorization` header for requests to the configured API base URL.
- It is never written to `context.json`, logs or reports.
- A malicious `--api-url`/`GITHUB_API_URL` can receive the token; treat these settings as trusted configuration. Prefer the default `https://api.github.com`.
- Use a fine-grained token with read-only repository/actions metadata access. Do not pass cloud credentials to the step; none are needed.

### Parser confusion / false findings

- Unknown or unsupported constructs produce explicit warnings or `TrustError` instead of silent guesses. Examples: `${{ vars.ROLE }}` in `role-to-assume`, `var.*` role names, CloudFormation `Fn::Sub` policy documents, unsupported `data.aws_iam_policy_document` features, reusable workflow callees.
- Unresolved workflow role ARNs appear under `unresolved_roles` rather than being silently dropped.
- Missing branch/environment evidence skips `TG-009`/`TG-008` with a warning instead of assuming safety or danger.
- Findings are reachability leads; they are not proof of exploitability. Review paths and account context before making production changes.

### Report injection

- JSON reports are produced by `encoding/json` with proper escaping.
- Markdown reports put target-controlled values (paths, ARNs, messages) in plain text/code spans; there is no HTML rendering. GitHub sanitizes rendered Markdown. Treat generated reports as untrusted content when pasting elsewhere, and review before posting to public issues.
- SARIF is JSON; logical/physical locations contain parsed file paths/labels.
- `fix` output contains policy JSON and unified diffs in fenced blocks. A malicious repository could choose unusual file names; review `fix` output before applying. TrustGate never applies edits itself.

### Supply chain / CI

- `go.mod` has two direct dependencies (HashiCorp HCL and `gopkg.in/yaml.v3`) and a small transitive set; `go.sum` pins hashes.
- CI uses `actions/checkout@v4` and `actions/setup-go@v5`; for high-assurance repositories pin third-party actions to full commit SHAs (including in `action.yml`).
- Release archives are built from tagged commits with `CGO_ENABLED=0`, version metadata injected via ldflags, and a `checksums.txt` file.
- The composite action builds TrustGate from the action version referenced by `uses:`; pin to a tag or SHA you trust.

## What TrustGate does not protect against

- It does not validate whether your actual AWS account matches the IaC files, nor whether the OIDC provider exists or has the right client-ID/thumbprint configuration.
- It does not simulate SCPs, permission boundaries, session policies, resource policies, `Deny` statements, `NotAction`/`NotResource` semantics, AWS condition keys other than GitHub `sub`/`aud`, or AWS managed policies beyond a small known-name list.
- It does not verify that a workflow's `if:` conditions, branch protection, environment approvals or required reviewers actually hold at runtime.
- It does not cover GitLab CI, GCP, Azure, Vault, Kubernetes, or non-GitHub OIDC issuers in v0.1.0.
- It does not inspect secrets or redact arbitrary secrets in policy JSON; do not commit real secrets to IaC files.

## Safe testing

- All tests and `doctor` use synthetic files, temporary directories and local `httptest` servers only; no public network calls occur in tests or CI.
- Use `examples/` or construct synthetic workflows/Terraform with reserved domains and documentation account IDs (`111122223333`, `222233334444`, `333344445555`).
- Never include real engagement scopes, cloud account inventories, credentials or customer names in issues or pull requests.

## Reporting a vulnerability

Follow [SECURITY.md](../SECURITY.md). Include a minimal reproduction using synthetic files/local servers; never attach real credentials or customer data.
