package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeIAMServer is a minimal read-only IAM Query API server for CLI tests.
func fakeIAMServer(t *testing.T) *httptest.Server {
	t.Helper()
	esc := func(s string) string {
		r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
		return r.Replace(s)
	}
	trustDeploy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/payments:ref:refs/heads/main"}}}]}`
	trustWildcard := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/payments:*"}}}]}`
	adminDoc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIATEST/") {
			t.Errorf("unexpected Authorization header: %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("X-Amz-Security-Token") != "session-token-value" {
			t.Errorf("missing session token header")
		}
		_ = r.ParseForm()
		action := r.Form.Get("Action")
		switch action {
		case "ListRoles":
			w.Write([]byte(`<ListRolesResponse><ListRolesResult><IsTruncated>false</IsTruncated><Roles><member><RoleName>deploy</RoleName><Arn>arn:aws:iam::111122223333:role/deploy</Arn></member><member><RoleName>legacy-wildcard</RoleName><Arn>arn:aws:iam::111122223333:role/legacy-wildcard</Arn></member></Roles></ListRolesResult></ListRolesResponse>`))
		case "GetRole":
			trust := trustDeploy
			name := r.Form.Get("RoleName")
			if name == "legacy-wildcard" {
				trust = trustWildcard
			}
			w.Write([]byte(`<GetRoleResponse><GetRoleResult><Role><RoleName>` + esc(name) + `</RoleName><Arn>arn:aws:iam::111122223333:role/` + esc(name) + `</Arn><AssumeRolePolicyDocument>` + esc(trust) + `</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>`))
		case "ListRolePolicies":
			w.Write([]byte(`<ListRolePoliciesResponse><ListRolePoliciesResult><IsTruncated>false</IsTruncated><PolicyNames></PolicyNames></ListRolePoliciesResult></ListRolePoliciesResponse>`))
		case "ListAttachedRolePolicies":
			if r.Form.Get("RoleName") == "deploy" {
				w.Write([]byte(`<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><IsTruncated>false</IsTruncated><AttachedPolicies><member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedPolicies></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>`))
				return
			}
			w.Write([]byte(`<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><IsTruncated>false</IsTruncated><AttachedPolicies></AttachedPolicies></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>`))
		case "GetPolicy":
			w.Write([]byte(`<GetPolicyResponse><GetPolicyResult><Policy><PolicyName>AdministratorAccess</PolicyName><Arn>arn:aws:iam::aws:policy/AdministratorAccess</Arn><DefaultVersionId>v1</DefaultVersionId></Policy></GetPolicyResult></GetPolicyResponse>`))
		case "GetPolicyVersion":
			w.Write([]byte(`<GetPolicyVersionResponse><GetPolicyVersionResult><PolicyVersion><VersionId>v1</VersionId><Document>` + esc(adminDoc) + `</Document></PolicyVersion></GetPolicyVersionResult></GetPolicyVersionResponse>`))
		case "ListOpenIDConnectProviders":
			w.Write([]byte(`<ListOpenIDConnectProvidersResponse><ListOpenIDConnectProvidersResult><IsTruncated>false</IsTruncated><OpenIDConnectProviderList><member><Arn>arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com</Arn></member></OpenIDConnectProviderList></ListOpenIDConnectProvidersResult></ListOpenIDConnectProvidersResponse>`))
		case "GetOpenIDConnectProvider":
			w.Write([]byte(`<GetOpenIDConnectProviderResponse><GetOpenIDConnectProviderResult><Url>token.actions.githubusercontent.com</Url><ClientIDList><member>sts.amazonaws.com</member></ClientIDList></GetOpenIDConnectProviderResult></GetOpenIDConnectProviderResponse>`))
		default:
			w.WriteHeader(400)
			w.Write([]byte(`<ErrorResponse><Error><Code>InvalidAction</Code><Message>unexpected action ` + esc(action) + `</Message></Error></ErrorResponse>`))
		}
	}))
}

func setTestAWSEnv(t *testing.T, env map[string]string) {
	t.Helper()
	old := envLookup
	oldEndpoint := awsEndpointOverride
	envLookup = func(k string) string { return env[k] }
	t.Cleanup(func() {
		envLookup = old
		awsEndpointOverride = oldEndpoint
	})
}

func TestCollectAWSAndScanWithImport(t *testing.T) {
	srv := fakeIAMServer(t)
	defer srv.Close()
	setTestAWSEnv(t, map[string]string{
		"AWS_ACCESS_KEY_ID": "AKIATEST", "AWS_SECRET_ACCESS_KEY": "secret-value-not-logged",
		"AWS_SESSION_TOKEN": "session-token-value", "AWS_REGION": "us-east-1",
	})
	awsEndpointOverride = srv.URL

	outFile := filepath.Join(t.TempDir(), "aws-import.json")
	code, stdout, stderr := runCLI("collect", "aws", "--region", "us-east-1", "--profile", "dev", "--output", outFile, "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("collect aws code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	if !strings.Contains(stderr, "informational only") {
		t.Errorf("expected --profile note on stderr: %q", stderr)
	}
	if strings.Contains(stdout, "secret-value-not-logged") || strings.Contains(stderr, "secret-value-not-logged") {
		t.Error("secret leaked to output")
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-value-not-logged", "session-token-value", "AKIATEST"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("import file contains secret %q", secret)
		}
	}
	var imp struct {
		Schema      string `json:"schema"`
		Provider    string `json:"provider"`
		Account     string `json:"account"`
		CollectedAt string `json:"collected_at"`
		Roles       []struct {
			Name           string `json:"name"`
			TrustPolicy    any    `json:"trust_policy"`
			AttachedPolicy []struct {
				Name     string `json:"name"`
				Document any    `json:"document"`
			} `json:"attached_policies"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(data, &imp); err != nil {
		t.Fatal(err)
	}
	if imp.Schema != "trustgate.aws-import/v1" || imp.Provider != "aws" || imp.Account != "111122223333" || imp.CollectedAt != "2026-12-27T00:00:00Z" || len(imp.Roles) != 2 {
		t.Fatalf("import = %+v", imp)
	}

	// Scan a repo that only has a workflow (no IaC) using the import as IAM input.
	root := t.TempDir()
	writeFileForTest(t, root, ".github/workflows/deploy.yml", `name: deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/deploy
  other:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/legacy-wildcard
`)
	ctxPath := filepath.Join(t.TempDir(), "context.json")
	writeFileForTest(t, filepath.Dir(ctxPath), "context.json", cliContext)

	code, out, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--aws-import", outFile, "--out", "json", "--fail-on", "none", "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("scan --aws-import code=%d stderr=%q", code, errOut)
	}
	var rep struct {
		Schema  string `json:"schema"`
		Summary struct {
			Roles    int `json:"roles"`
			Findings int `json:"findings"`
		} `json:"summary"`
		Findings []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			RoleARN  string `json:"role_arn"`
		} `json:"findings"`
		Roles []struct {
			Name   string `json:"name"`
			Source string `json:"source"`
		} `json:"roles"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("scan JSON invalid: %v\n%s", err, out)
	}
	if rep.Summary.Roles != 2 || rep.Summary.Findings != 3 {
		t.Errorf("summary = %+v, findings=%+v", rep.Summary, rep.Findings)
	}
	// deploy: TG-010 critical (reachable + AdministratorAccess), legacy-wildcard:
	// TG-001 high (wildcard sub) and TG-002 medium (no aud). No unresolved roles.
	rules := map[string]int{}
	for _, f := range rep.Findings {
		rules[f.RuleID+"|"+f.Severity]++
	}
	if rules["TG-010|critical"] != 1 || rules["TG-001|high"] != 1 || rules["TG-002|medium"] != 1 {
		t.Errorf("findings = %+v", rep.Findings)
	}
	if len(rep.Roles) != 2 || !strings.HasPrefix(rep.Roles[0].Source, "aws-import: ") {
		t.Errorf("roles = %+v", rep.Roles)
	}
}

func TestCollectAWSErrorsAndMissingCreds(t *testing.T) {
	setTestAWSEnv(t, map[string]string{})
	if code, _, errOut := runCLI("collect", "aws", "--region", "us-east-1"); code != 1 || !strings.Contains(errOut, "AWS credentials not found") {
		t.Errorf("missing creds: code=%d stderr=%q", code, errOut)
	}
	if code, _, _ := runCLI("collect"); code != 0 {
		t.Errorf("collect help should exit 0")
	}
	if code, _, errOut := runCLI("collect", "gcp"); code != 1 || !strings.Contains(errOut, "only 'aws' is supported") {
		t.Errorf("collect gcp: code=%d stderr=%q", code, errOut)
	}
	// A server returning AccessDenied produces a clean error with no secrets.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied for test</Message></Error></ErrorResponse>`))
	}))
	defer srv.Close()
	setTestAWSEnv(t, map[string]string{"AWS_ACCESS_KEY_ID": "AKIATEST", "AWS_SECRET_ACCESS_KEY": "top-secret-value", "AWS_REGION": "us-east-1"})
	awsEndpointOverride = srv.URL
	code, _, errOut := runCLI("collect", "aws", "--region", "us-east-1")
	if code != 1 || !strings.Contains(errOut, "AccessDenied") {
		t.Errorf("access denied: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(errOut, "top-secret-value") || strings.Contains(errOut, "AKIATEST") {
		t.Errorf("stderr leaks credentials: %q", errOut)
	}
	// Bad --now.
	if code, _, _ := runCLI("collect", "aws", "--now", "bad"); code != 1 {
		t.Errorf("bad now code=%d", code)
	}
}

func writeFileForTest(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDriftCommand(t *testing.T) {
	base := filepath.Join("..", "..", "examples", "aws-import", "baseline.json")
	snap := filepath.Join("..", "..", "examples", "aws-import", "snapshot.json")

	// Text drift: exit 2 because drift exists.
	code, out, errOut := runCLI("drift", "--baseline", base, "--import", snap)
	if code != 2 {
		t.Fatalf("drift code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"TrustGate drift", "Summary: added=2 removed=2 changed=2", "[ROLE] unreferenced-app", "[ROLE] removed-role", "[TRUST_POLICY]", "AdministratorAccess", "PowerUserAccess"} {
		if !strings.Contains(out, want) {
			t.Errorf("drift text missing %q:\n%s", want, out)
		}
	}

	// JSON drift.
	code, out, errOut = runCLI("drift", "--baseline", base, "--import", snap, "--out", "json")
	if code != 2 {
		t.Fatalf("drift json code=%d stderr=%q", code, errOut)
	}
	var rep struct {
		Schema  string `json:"schema"`
		Summary struct {
			Added   int `json:"added"`
			Removed int `json:"removed"`
			Changed int `json:"changed"`
		} `json:"summary"`
		Added   []map[string]any `json:"added"`
		Removed []map[string]any `json:"removed"`
		Changed []map[string]any `json:"changed"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("drift JSON invalid: %v\n%s", err, out)
	}
	if rep.Schema != "trustgate.drift/v1" || rep.Summary.Added != 2 || rep.Summary.Removed != 2 || rep.Summary.Changed != 2 {
		t.Errorf("drift summary = %+v", rep.Summary)
	}

	// No drift: baseline produced from the snapshot itself.
	// (Use a baseline report of the snapshot import via scan --aws-import --embed-model.)
	emptyRepo := t.TempDir()
	writeFileForTest(t, emptyRepo, "README.md", "no workflows\n")
	sameBaseline := filepath.Join(t.TempDir(), "same-baseline.json")
	code, _, errOut = runCLI("scan", emptyRepo, "--repo", "acme/payments", "--aws-import", snap, "--out", "json", "--embed-model", "--fail-on", "none", "--output", sameBaseline, "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("scan for baseline code=%d stderr=%q", code, errOut)
	}
	code, out, errOut = runCLI("drift", "--baseline", sameBaseline, "--import", snap)
	if code != 0 || !strings.Contains(out, "No drift detected.") {
		t.Errorf("no-drift code=%d stderr=%q out=%q", code, errOut, out)
	}

	// --live uses the same read-only IAM client against a local fake server.
	srv := fakeIAMServer(t)
	defer srv.Close()
	setTestAWSEnv(t, map[string]string{"AWS_ACCESS_KEY_ID": "AKIATEST", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "session-token-value", "AWS_REGION": "us-east-1"})
	awsEndpointOverride = srv.URL
	code, out, errOut = runCLI("drift", "--baseline", base, "--live", "--region", "us-east-1", "--out", "json")
	if code != 2 {
		t.Fatalf("drift --live code=%d stderr=%q out=%q", code, errOut, out)
	}
	var liveRep struct {
		Schema   string `json:"schema"`
		Snapshot string `json:"snapshot"`
		Summary  struct {
			Added   int `json:"added"`
			Removed int `json:"removed"`
			Changed int `json:"changed"`
		} `json:"summary"`
		Added []struct {
			Name string `json:"name"`
		} `json:"added"`
	}
	if err := json.Unmarshal([]byte(out), &liveRep); err != nil {
		t.Fatalf("drift --live JSON invalid: %v\n%s", err, out)
	}
	if liveRep.Schema != "trustgate.drift/v1" || liveRep.Snapshot != "live" {
		t.Errorf("live drift header = %+v", liveRep)
	}
	// The fake live IAM has deploy + legacy-wildcard; against the fixture baseline
	// deploy keeps AdministratorAccess and read-one (policy diff vs IaC), and
	// legacy-wildcard matches. unreferenced-app and removed-role are absent from
	// live, so removed-role is removed.
	foundAdded := false
	for _, a := range liveRep.Added {
		if a.Name == "unreferenced-app" {
			foundAdded = true
		}
	}
	if foundAdded {
		t.Errorf("live snapshot has no unreferenced-app: %+v", liveRep.Added)
	}
	if liveRep.Summary.Added+liveRep.Summary.Removed+liveRep.Summary.Changed == 0 {
		t.Errorf("expected live drift against fixture baseline: %+v", liveRep.Summary)
	}
	// A live snapshot of the same fake IAM compared against a baseline scanned
	// from that live import must show no drift.
	liveBase := filepath.Join(t.TempDir(), "live-base.json")
	if code, _, errOut := runCLI("scan", emptyRepo, "--repo", "acme/payments", "--aws-import", snap, "--out", "json", "--embed-model", "--fail-on", "none", "--output", liveBase, "--now", "2026-12-27T00:00:00Z"); code != 0 {
		t.Fatalf("scan live base code=%d stderr=%q", code, errOut)
	}
	// (The fixture snapshot has one more role than the fake IAM, so compare the
	// live-collected import against itself instead.)
	liveImport := filepath.Join(t.TempDir(), "live-import.json")
	if code, _, errOut := runCLI("collect", "aws", "--region", "us-east-1", "--output", liveImport, "--now", "2026-12-27T00:00:00Z"); code != 0 {
		t.Fatalf("collect live code=%d stderr=%q", code, errOut)
	}
	selfBase := filepath.Join(t.TempDir(), "self-base.json")
	if code, _, errOut := runCLI("scan", emptyRepo, "--repo", "acme/payments", "--aws-import", liveImport, "--out", "json", "--embed-model", "--fail-on", "none", "--output", selfBase, "--now", "2026-12-27T00:00:00Z"); code != 0 {
		t.Fatalf("scan self base code=%d stderr=%q", code, errOut)
	}
	if code, out, errOut := runCLI("drift", "--baseline", selfBase, "--live", "--region", "us-east-1", "--out", "json"); code != 0 || !strings.Contains(out, `"summary": {`) || !strings.Contains(out, `"added": 0`) {
		t.Errorf("self live drift: code=%d stderr=%q out=%s", code, errOut, out)
	}

	// Argument validation.
	if code, _, errOut := runCLI("drift", "--import", snap); code != 1 || !strings.Contains(errOut, "--baseline FILE is required") {
		t.Errorf("missing baseline: code=%d stderr=%q", code, errOut)
	}
	if code, _, errOut := runCLI("drift", "--baseline", base); code != 1 || !strings.Contains(errOut, "specify exactly one of --import FILE or --live") {
		t.Errorf("no source: code=%d stderr=%q", code, errOut)
	}
	if code, _, _ := runCLI("drift", "--baseline", base, "--import", snap, "--live"); code != 1 {
		t.Errorf("both sources should fail")
	}
	if code, _, errOut := runCLI("drift", "--baseline", base, "--import", filepath.Join(t.TempDir(), "nope.json")); code != 1 || !strings.Contains(errOut, "load --import") {
		t.Errorf("missing import: code=%d stderr=%q", code, errOut)
	}
	if code, _, _ := runCLI("drift", "--baseline", base, "--import", snap, "--out", "yaml"); code != 1 {
		t.Errorf("bad out should fail")
	}
	if code, _, _ := runCLI("drift", "--help"); code != 0 {
		t.Errorf("drift help should exit 0")
	}
	if code, _, _ := runCLI("drift", "extra", "--baseline", base, "--import", snap); code != 1 {
		t.Errorf("extra args should fail")
	}
}

func TestScanProfileChangedOnlyAWSImportCLI(t *testing.T) {
	// --profile validation and output.
	root, ctxPath := setupFixture(t)
	code, out, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--profile", "loose")
	if code != 1 || !strings.Contains(errOut, "invalid profile") {
		t.Errorf("invalid profile: code=%d stderr=%q", code, errOut)
	}
	code, out, errOut = runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "json", "--fail-on", "none", "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("default scan code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, `"profile"`) || strings.Contains(out, `"changed_only"`) {
		t.Errorf("default scan JSON should omit profile/changed_only:\n%s", out)
	}
	// Strict raises TG-002 medium -> high; default --fail-on high now exits 2.
	code, out, errOut = runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--profile", "strict", "--out", "json", "--now", "2026-12-27T00:00:00Z")
	if code != 2 {
		t.Fatalf("strict scan code=%d stderr=%q", code, errOut)
	}
	var rep struct {
		Profile  string `json:"profile"`
		Findings []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Profile != "strict" || len(rep.Findings) != 2 {
		t.Errorf("strict report = %+v", rep)
	}
	for _, f := range rep.Findings {
		if f.RuleID == "TG-002" && f.Severity != "high" {
			t.Errorf("strict TG-002 severity = %q, want high", f.Severity)
		}
	}
	// Balanced is explicit but leaves severities unchanged.
	code, out, _ = runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--profile", "balanced", "--out", "json", "--fail-on", "none", "--now", "2026-12-27T00:00:00Z")
	if code != 0 || !strings.Contains(out, `"profile": "balanced"`) || !strings.Contains(out, `"severity": "medium"`) {
		t.Errorf("balanced scan: code=%d out=%s", code, out)
	}
	// Permissive drops nothing here but lowers TG-001 high -> medium: default --fail-on high exits 0.
	code, _, _ = runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--profile", "permissive")
	if code != 0 {
		t.Errorf("permissive scan code=%d, want 0", code)
	}
	// Text output mentions the profile.
	_, text, _ := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--profile", "strict", "--fail-on", "none")
	if !strings.Contains(text, "Profile: strict") {
		t.Errorf("text report missing Profile line:\n%s", text)
	}

	// --since without --changed-only is rejected; option-like refs are rejected.
	if code, _, errOut := runCLI("scan", root, "--since", "HEAD"); code != 1 || !strings.Contains(errOut, "--since requires --changed-only") {
		t.Errorf("since without changed-only: code=%d stderr=%q", code, errOut)
	}
	if code, _, errOut := runCLI("scan", root, "--changed-only", "--since", "--upload-pack=evil"); code != 1 || !strings.Contains(errOut, "must not start with '-'") {
		t.Errorf("option-like since: code=%d stderr=%q", code, errOut)
	}
	// --changed-only outside a git repo is a clear error.
	plain := filepath.Join(t.TempDir(), "plain")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", plain, "rev-parse", "--show-toplevel").Output(); err == nil {
		t.Skipf("temp dir inside git repo: %s", out)
	}
	if code, _, errOut := runCLI("scan", plain, "--changed-only"); code != 1 || !strings.Contains(errOut, "inside a git repository") {
		t.Errorf("changed-only outside git: code=%d stderr=%q", code, errOut)
	}

	// Real temp git repo: clean tree drops everything, touching a file keeps its findings.
	repoDir := t.TempDir()
	gitCmd := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitCmd("init", "-q", "-b", "main")
	writeFileForTest(t, repoDir, ".github/workflows/deploy.yml", cliWorkflow)
	writeFileForTest(t, repoDir, "infra/main.tf", cliTF)
	writeFileForTest(t, repoDir, "README.md", "hello\n")
	gitCmd("add", ".")
	gitCmd("commit", "-q", "-m", "init")
	// Clean tree: zero findings, dropped=2, changed_only present.
	code, out, errOut = runCLI("scan", repoDir, "--repo", "acme/payments", "--context", ctxPath, "--changed-only", "--out", "json", "--fail-on", "high", "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("changed-only clean code=%d stderr=%q", code, errOut)
	}
	var changedRep struct {
		Summary struct {
			Findings int `json:"findings"`
		} `json:"summary"`
		ChangedOnly *struct {
			Since           string   `json:"since"`
			Files           []string `json:"files"`
			DroppedFindings int      `json:"dropped_findings"`
		} `json:"changed_only"`
		Findings []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &changedRep); err != nil {
		t.Fatal(err)
	}
	if changedRep.ChangedOnly == nil || changedRep.ChangedOnly.DroppedFindings != 2 || len(changedRep.ChangedOnly.Files) != 0 || changedRep.ChangedOnly.Files == nil {
		t.Errorf("clean changed_only = %+v\n%s", changedRep.ChangedOnly, out)
	}
	// Modify infra/main.tf: both findings (TG-001 + TG-002) are kept and fail at high.
	writeFileForTest(t, repoDir, "infra/main.tf", cliTF+"\n# touched\n")
	code, out, errOut = runCLI("scan", repoDir, "--repo", "acme/payments", "--context", ctxPath, "--changed-only", "--out", "json", "--fail-on", "high", "--now", "2026-12-27T00:00:00Z")
	if code != 2 {
		t.Fatalf("changed-only touched code=%d stderr=%q", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &changedRep); err != nil {
		t.Fatal(err)
	}
	if changedRep.Summary.Findings != 2 || changedRep.ChangedOnly == nil || changedRep.ChangedOnly.DroppedFindings != 0 || len(changedRep.ChangedOnly.Files) != 1 || changedRep.ChangedOnly.Files[0] != "infra/main.tf" {
		t.Errorf("touched changed_only = %+v\n%s", changedRep.ChangedOnly, out)
	}
	// Commit and use --since HEAD~1: the committed file is the changed set.
	gitCmd("add", ".")
	gitCmd("commit", "-q", "-m", "touch tf")
	code, out, _ = runCLI("scan", repoDir, "--repo", "acme/payments", "--context", ctxPath, "--changed-only", "--since", "HEAD~1", "--out", "json", "--fail-on", "none", "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("since code=%d", code)
	}
	if err := json.Unmarshal([]byte(out), &changedRep); err != nil {
		t.Fatal(err)
	}
	if changedRep.ChangedOnly == nil || changedRep.ChangedOnly.Since != "HEAD~1" || changedRep.Summary.Findings != 2 {
		t.Errorf("since changed_only = %+v\n%s", changedRep.ChangedOnly, out)
	}
	// Text and Markdown mention changed-only.
	_, text, _ = runCLI("scan", repoDir, "--repo", "acme/payments", "--context", ctxPath, "--changed-only", "--since", "HEAD~1", "--fail-on", "none")
	if !strings.Contains(text, "Changed-only: since=HEAD~1") {
		t.Errorf("text missing changed-only line:\n%s", text)
	}
	_, md, _ := runCLI("scan", repoDir, "--repo", "acme/payments", "--context", ctxPath, "--changed-only", "--since", "HEAD~1", "--out", "md", "--fail-on", "none")
	if !strings.Contains(md, "| Changed-only |") {
		t.Errorf("markdown missing changed-only row:\n%s", md)
	}

	// --aws-import with a bad file is a clear error.
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"nope"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("scan", root, "--aws-import", bad); code != 1 || !strings.Contains(errOut, "load --aws-import") {
		t.Errorf("bad aws-import: code=%d stderr=%q", code, errOut)
	}
	var _ = bytes.MinRead
}
