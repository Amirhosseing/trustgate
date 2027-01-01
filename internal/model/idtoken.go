package model

import (
	"regexp"
	"strings"
)

// idTokenActions are actions that request a GitHub OIDC token for something
// other than a cloud role: signing, attestation, trusted publishing or Pages.
// Installers such as sigstore/cosign-installer are left out because they do not
// request one.
var idTokenActions = []string{
	"actions/attest",
	"actions/attest-build-provenance",
	"actions/attest-sbom",
	"actions/deploy-pages",
	"pypa/gh-action-pypi-publish",
	"rubygems/configure-rubygems-credentials",
	"rubygems/release-gem",
	"rust-lang/crates-io-auth-action",
	"sigstore/gh-action-sigstore-python",
}

// idTokenActionInputs are actions that request a token only when an input has
// the given value.
var idTokenActionInputs = map[string][2]string{
	"codecov/codecov-action": {"use_oidc", "true"},
	"hashicorp/vault-action": {"method", "jwt"},
	"ossf/scorecard-action":  {"publish_results", "true"},
}

var idTokenCommands = []*regexp.Regexp{
	regexp.MustCompile(`\bcosign\s+(sign|sign-blob|attest|attest-blob)\b`),
	regexp.MustCompile(`\bnpm\s+publish\b[^\n;&|]*--provenance\b`),
	regexp.MustCompile(`\bmcp-publisher\s+login\s+github-oidc\b`),
	regexp.MustCompile(`\bACTIONS_ID_TOKEN_REQUEST_(URL|TOKEN)\b`),
}

// UsesIDTokenOutsideCloud reports whether a step of the job visibly needs
// id-token: write for a purpose other than assuming a cloud role.
func (j Job) UsesIDTokenOutsideCloud() bool {
	for _, st := range j.Steps {
		action, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(st.Uses)), "@")
		for _, known := range idTokenActions {
			if action == known {
				return true
			}
		}
		if input, ok := idTokenActionInputs[action]; ok && strings.EqualFold(strings.TrimSpace(st.With[input[0]]), input[1]) {
			return true
		}
		run := withoutComments(st.Run)
		for _, re := range idTokenCommands {
			if re.MatchString(run) {
				return true
			}
		}
	}
	return false
}

// withoutComments joins continued lines and drops shell comment lines, so a
// command that is only mentioned in a comment does not count.
func withoutComments(run string) string {
	run = strings.ReplaceAll(strings.ReplaceAll(run, "\r\n", "\n"), "\\\n", " ")
	lines := strings.Split(run, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}
