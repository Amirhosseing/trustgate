package scancontext

import (
	stdctx "context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseGitRemote(t *testing.T) {
	cases := []struct {
		remote, owner, name string
		ok                  bool
	}{
		{"https://github.com/acme/payments.git", "acme", "payments", true},
		{"https://github.com/acme/payments", "acme", "payments", true},
		{"git@github.com:acme/payments.git", "acme", "payments", true},
		{"ssh://git@github.com/acme/payments.git", "acme", "payments", true},
		{"https://github.com/acme/payments/", "acme", "payments", true},
		{"not-a-remote", "", "", false},
		{"https://github.com/onlyowner", "", "", false},
	}
	for _, c := range cases {
		owner, name, ok := ParseGitRemote(c.remote)
		if owner != c.owner || name != c.name || ok != c.ok {
			t.Errorf("ParseGitRemote(%q) = %q,%q,%v", c.remote, owner, name, ok)
		}
	}
}

func TestInferRepository(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my-repo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	repo, inferred := InferRepository(dir, "flag-org/flag-repo", "ctx-org/ctx-repo")
	if repo != "flag-org/flag-repo" || !inferred {
		t.Errorf("flag repo = %q inferred=%v", repo, inferred)
	}
	repo, inferred = InferRepository(dir, "", "ctx-org/ctx-repo")
	if repo != "ctx-org/ctx-repo" || !inferred {
		t.Errorf("context repo = %q inferred=%v", repo, inferred)
	}
	repo, inferred = InferRepository(dir, "", "")
	if repo != "my-repo" || inferred {
		t.Errorf("fallback repo = %q inferred=%v", repo, inferred)
	}
}

func TestLoadAndMergeContext(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "context.json")
	data := `{"schema":"trustgate.context/v1","repository":"acme/payments","branches":["release","main"],"environments":{"prod":{"protected":false}},"role_accounts":{"deploy":"111122223333"}}`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.BranchesCollected || len(c.Branches) != 2 || c.Branches[0] != "main" || c.Branches[1] != "release" {
		t.Errorf("branches = %v collected=%v", c.Branches, c.BranchesCollected)
	}
	if !c.EnvironmentsCollected || c.Environments["prod"].Protected {
		t.Errorf("environments = %+v", c.Environments)
	}
	if c.RoleAccount("deploy") != "111122223333" || c.RoleAccount("missing") != "" {
		t.Errorf("role accounts = %v", c.RoleAccounts)
	}

	// A context with branches is authoritative over local branches.
	merged := MergeLocalBranches(c, []string{"local-only"})
	if len(merged.Branches) != 2 {
		t.Errorf("context branches should win: %v", merged.Branches)
	}
	// An empty context gets local branches.
	empty := &Context{}
	merged = MergeLocalBranches(empty, []string{"main"})
	if !merged.BranchesCollected || len(merged.Branches) != 1 {
		t.Errorf("local branches not merged: %+v", merged)
	}
	// Explicitly collected empty branch list is not overwritten.
	knownEmpty := &Context{BranchesCollected: true}
	merged = MergeLocalBranches(knownEmpty, []string{"main"})
	if len(merged.Branches) != 0 {
		t.Errorf("collected empty branch list overwritten: %+v", merged)
	}

	// Invalid schema.
	if err := os.WriteFile(path, []byte(`{"schema":"trustgate.context/v2"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "unsupported context schema") {
		t.Errorf("invalid schema error = %v", err)
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("expected missing file error")
	}
}

func TestFetchContext(t *testing.T) {
	var sawAuth, sawUA bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer test-token" {
			sawAuth = true
		}
		if strings.HasPrefix(r.Header.Get("User-Agent"), "trustgate") {
			sawUA = true
		}
		switch r.URL.Path {
		case "/repos/acme/payments":
			_, _ = w.Write([]byte(`{"default_branch":"main"}`))
		case "/repos/acme/payments/branches":
			_, _ = w.Write([]byte(`[{"name":"release"},{"name":"main"}]`))
		case "/repos/acme/payments/environments":
			_, _ = w.Write([]byte(`{"environments":[
				{"name":"prod","protection_rules":[{"type":"required_reviewers"}]},
				{"name":"staging","protection_rules":[]},
				{"name":"team","protection_rules":[],"deployment_branch_policy":{"protected_branches":true}}
			]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	c, err := FetchContext(stdctx.Background(), FetchOptions{
		Repository: "acme/payments", Token: "test-token", APIURL: srv.URL, HTTPClient: srv.Client(), Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawAuth || !sawUA {
		t.Errorf("headers missing auth=%v ua=%v", sawAuth, sawUA)
	}
	if c.Schema != SchemaV1 || c.Repository != "acme/payments" || c.DefaultBranch != "main" {
		t.Errorf("context = %+v", c)
	}
	if len(c.Branches) != 2 || c.Branches[0] != "main" || c.Branches[1] != "release" || !c.BranchesCollected {
		t.Errorf("branches = %v", c.Branches)
	}
	if !c.Environments["prod"].Protected || len(c.Environments["prod"].Rules) != 1 || c.Environments["prod"].Rules[0] != "required_reviewers" {
		t.Errorf("prod env = %+v", c.Environments["prod"])
	}
	if c.Environments["staging"].Protected {
		t.Errorf("staging should be unprotected: %+v", c.Environments["staging"])
	}
	if !c.Environments["team"].Protected {
		t.Errorf("team branch policy should count as protected: %+v", c.Environments["team"])
	}
	if c.FetchedAt != "2026-12-17T00:00:00Z" || !c.EnvironmentsCollected {
		t.Errorf("fetched_at=%q env_collected=%v", c.FetchedAt, c.EnvironmentsCollected)
	}
}

func TestFetchContextDegradesWithoutEnvironmentAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/payments":
			_, _ = w.Write([]byte(`{"default_branch":"main"}`))
		case "/repos/acme/payments/branches":
			_, _ = w.Write([]byte(`[{"name":"main"}]`))
		case "/repos/acme/payments/environments":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := FetchContext(stdctx.Background(), FetchOptions{Repository: "acme/payments", APIURL: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if c.EnvironmentsCollected || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "HTTP 403") {
		t.Errorf("context = %+v", c)
	}
	if len(c.Branches) != 1 || !c.BranchesCollected {
		t.Errorf("branches should still be fetched: %+v", c)
	}
	// Ensure JSON round-trips with the collected flag.
	b, _ := json.Marshal(c)
	if !strings.Contains(string(b), `"branches_collected":true`) {
		t.Errorf("json = %s", b)
	}
}

func TestFetchContextErrors(t *testing.T) {
	if _, err := FetchContext(stdctx.Background(), FetchOptions{Repository: "bad"}); err == nil {
		t.Error("expected owner/repo validation error")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()
	if _, err := FetchContext(stdctx.Background(), FetchOptions{Repository: "acme/missing", APIURL: srv.URL, HTTPClient: srv.Client()}); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("error = %v", err)
	}
}

func TestLocalBranchesNonGitDir(t *testing.T) {
	if got := LocalBranches(t.TempDir()); len(got) != 0 {
		t.Errorf("non-git dir local branches = %v", got)
	}
}
