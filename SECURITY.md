# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes (alpha) |
| < 0.2 | No |

TrustGate is alpha software. Fixes are applied to the latest release and `main`.

## Release assets and verification

Every release asset (each archive, its CycloneDX 1.5 SBOM `*.cdx.json`, and `checksums.txt`) is covered by a GitHub build-provenance attestation and a keyless cosign signature bundle (`<asset>.sigstore.json`). The release workflow verifies both before publishing, and the same checks can be run locally:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify <asset> --repo Amirhosseing/trustgate
cosign verify-blob --bundle <asset>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/trustgate/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <asset>
```

See [Verifying releases](README.md#verifying-releases) for the full walkthrough. Report suspected supply-chain or workflow issues through the private vulnerability reporting process described under "Reporting a vulnerability" below.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction using synthetic workflows/Terraform/CloudFormation files, a synthetic context JSON and local `httptest` servers where relevant (no real targets, cloud credentials, tokens or engagement data).
- Whether the issue affects parsing, OIDC matching, reachability/chains, checks, fixes, reports, the `context` command (network/token handling), the composite action or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Code execution, shell injection or network access from scanned repository content during `scan`/`explain`/`graph`/`fix`/`doctor`.
- Resource exhaustion (alias bombs, unbounded reads/loops, parser crashes/panics) triggered by crafted repository files or context JSON.
- `context` command token leakage: token sent to unintended hosts, written to output/logs, or included in generated reports.
- Silent false negatives caused by unsupported syntax being treated as safe (missing warnings/errors where the docs claim one).
- Report/HTML/SARIF/Markdown injection that becomes executable in a consuming tool.
- Supply-chain issues in this repository's workflows, release script or `action.yml`.
- Scans mutating repository files (they must not).

## Out of scope

- False positives/negatives from documented limitations (Terraform variables/locals/modules, CloudFormation intrinsics, opaquely managed AWS policies, SCPs/permission boundaries, reusable-workflow callees, job `if:` conditions; see Limitations in README and `docs/checks.md`).
- Findings about third-party infrastructure. Report those to the asset owner; do not exploit them.
- Vulnerabilities in dependencies that are already fixed upstream; open a normal issue or Dependabot alert.
- Attacks that require the operator to pass a malicious `--api-url` together with a real token, or to run `trustgate` on untrusted binary files rather than repository text (documented trusted configuration).

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, service interruption and unauthorized target traffic while testing this project. Use only synthetic repository files, local servers and temporary directories when researching TrustGate itself.
