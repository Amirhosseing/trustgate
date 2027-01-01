package model

import "testing"

func TestUsesIDTokenOutsideCloud(t *testing.T) {
	for _, tc := range []struct {
		name string
		step Step
		want bool
	}{
		{"attestation", Step{Uses: "actions/attest-build-provenance@v3"}, true},
		{"pages deploy", Step{Uses: "actions/deploy-pages@v5"}, true},
		{"pypi", Step{Uses: "PyPA/gh-action-pypi-publish@release/v1"}, true},
		{"scorecard publishing", Step{Uses: "ossf/scorecard-action@v2", With: map[string]string{"publish_results": "true"}}, true},
		{"scorecard local", Step{Uses: "ossf/scorecard-action@v2", With: map[string]string{"publish_results": "false"}}, false},
		{"cosign", Step{Run: "for f in *; do\n  cosign sign-blob --yes \"$f\"\ndone"}, true},
		{"npm provenance", Step{Run: "npm publish --access public \\\n  --provenance"}, true},
		{"npm plain", Step{Run: "npm publish"}, false},
		{"mcp registry", Step{Run: "./mcp-publisher login github-oidc"}, true},
		{"raw request", Step{Run: `curl "$ACTIONS_ID_TOKEN_REQUEST_URL"`}, true},
		{"cosign installer only", Step{Uses: "sigstore/cosign-installer@v4"}, false},
		{"cosign verify", Step{Run: "cosign verify-blob --bundle b f"}, false},
		{"comment", Step{Run: "# cosign sign later\ngo test ./..."}, false},
		{"pages upload", Step{Uses: "actions/upload-pages-artifact@v5"}, false},
		{"lookalike action", Step{Uses: "evil/actions/attest@v1"}, false},
		{"tests", Step{Run: "go test ./..."}, false},
	} {
		if got := (Job{Steps: []Step{tc.step}}).UsesIDTokenOutsideCloud(); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
}
