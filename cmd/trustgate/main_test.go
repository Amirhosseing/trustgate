package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cliWorkflow = `name: deploy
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
          role-to-assume: arn:aws:iam::111122223333:role/wildcard
`

const cliTF = `resource "aws_iam_role" "wildcard" {
  name = "wildcard"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/payments:*"}
      }
    }
  ]
}
EOF
}
`

const cliContext = `{
  "schema": "trustgate.context/v1",
  "repository": "acme/payments",
  "default_branch": "main",
  "branches": ["main"],
  "branches_collected": true,
  "environments": {},
  "environments_collected": true
}`

func setupFixture(t *testing.T) (root, ctxPath string) {
	t.Helper()
	root = t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".github/workflows/deploy.yml", cliWorkflow)
	write("infra/main.tf", cliTF)
	ctxPath = filepath.Join(t.TempDir(), "context.json")
	if err := os.WriteFile(ctxPath, []byte(cliContext), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, ctxPath
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errBuf bytes.Buffer
	code = run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestMetaCommands(t *testing.T) {
	if code, out, _ := runCLI(); code != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("no args: code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI("help"); code != 0 || !strings.Contains(out, "trustgate scan") {
		t.Errorf("help: code=%d", code)
	}
	if code, _, _ := runCLI("nope"); code != 1 {
		t.Errorf("unknown command code=%d", code)
	}
	if code, out, _ := runCLI("version"); code != 0 || !strings.Contains(out, "trustgate") {
		t.Errorf("version: code=%d out=%q", code, out)
	}
	code, out, _ := runCLI("version", "--json")
	var v map[string]string
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v["name"] != "trustgate" {
		t.Errorf("version json: code=%d out=%q", code, out)
	}
	code, out, _ = runCLI("checks", "--json")
	var rules []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &rules) != nil || len(rules) != 13 || rules[0]["id"] != "TG-001" {
		t.Errorf("checks json: code=%d len=%d out=%q", code, len(rules), out)
	}
	code, out, _ = runCLI("checks")
	if code != 0 || !strings.Contains(out, "TG-013") || !strings.Contains(out, "SEVERITY") {
		t.Errorf("checks text: code=%d out=%q", code, out)
	}
	// checks --profile shows the remapped severities and dropped rules.
	code, out, _ = runCLI("checks", "--profile", "strict")
	if code != 0 || !strings.Contains(out, "TG-002") || !strings.Contains(out, "high") || strings.Contains(out, "dropped") {
		t.Errorf("checks strict: code=%d out=%q", code, out)
	}
	code, out, _ = runCLI("checks", "--profile", "permissive")
	if code != 0 || !strings.Contains(out, "dropped") {
		t.Errorf("checks permissive: code=%d out=%q", code, out)
	}
	if code, _, errOut := runCLI("checks", "--profile", "loose"); code != 1 || !strings.Contains(errOut, "invalid profile") {
		t.Errorf("checks bad profile: code=%d stderr=%q", code, errOut)
	}
	if code, _, _ := runCLI("checks", "extra"); code != 1 {
		t.Errorf("checks extra arg code=%d", code)
	}
}

func TestDoctor(t *testing.T) {
	code, out, errOut := runCLI("doctor")
	if code != 0 {
		t.Fatalf("doctor code=%d stderr=%q stdout=%s", code, errOut, out)
	}
	for _, want := range []string{"rule coverage on self-test: 13/13", "benign fixture findings: 0", "status: OK"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor missing %q:\n%s", want, out)
		}
	}
}

func TestScanFormatsAndThresholds(t *testing.T) {
	root, ctxPath := setupFixture(t)

	// Default --fail-on high: high finding => exit 2. Flags after the path must work.
	code, out, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "json", "--now", "2026-12-17T00:00:00Z")
	if code != 2 {
		t.Fatalf("scan code=%d stderr=%q", code, errOut)
	}
	var rep struct {
		Schema      string `json:"schema"`
		GeneratedAt string `json:"generated_at"`
		Repository  struct {
			Owner string `json:"owner"`
			Name  string `json:"name"`
		} `json:"repository"`
		Summary struct {
			Findings int `json:"findings"`
			High     int `json:"high"`
			Medium   int `json:"medium"`
		} `json:"summary"`
		Findings []struct {
			ID       string `json:"id"`
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("scan JSON invalid: %v\n%s", err, out)
	}
	if rep.Schema != "trustgate.report/v1" || rep.GeneratedAt != "2026-12-17T00:00:00Z" || rep.Repository.Owner != "acme" || rep.Repository.Name != "payments" {
		t.Errorf("report header = %+v", rep)
	}
	if rep.Summary.Findings != 2 || rep.Summary.High != 1 || rep.Summary.Medium != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	if len(rep.Findings) != 2 || rep.Findings[0].RuleID != "TG-001" || rep.Findings[1].RuleID != "TG-002" {
		t.Errorf("findings = %+v", rep.Findings)
	}
	firstID := rep.Findings[0].ID

	cases := []struct {
		failOn string
		want   int
	}{
		{"critical", 0},
		{"high", 2},
		{"medium", 2},
		{"low", 2},
		{"none", 0},
	}
	for _, c := range cases {
		code, _, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--fail-on", c.failOn)
		if code != c.want {
			t.Errorf("fail-on %s: code=%d want=%d stderr=%q", c.failOn, code, c.want, errOut)
		}
	}
	if code, _, _ := runCLI("scan", root, "--fail-on", "bad"); code != 1 {
		t.Errorf("invalid fail-on code=%d", code)
	}
	if code, _, _ := runCLI("scan", filepath.Join(root, "missing")); code != 1 {
		t.Errorf("missing root code=%d", code)
	}
	if code, _, _ := runCLI("scan", root, "--out", "xml"); code != 1 {
		t.Errorf("invalid out code=%d", code)
	}
	if code, _, _ := runCLI("scan", "--bogus", root); code != 1 {
		t.Errorf("unknown flag code=%d", code)
	}
	if code, _, _ := runCLI("scan", root, "--now", "yesterday"); code != 1 {
		t.Errorf("invalid now code=%d", code)
	}

	// Formats and file outputs.
	fmtDir := t.TempDir()
	formats := []struct {
		format string
		file   string
		want   string
	}{
		{"text", "report.txt", "Findings:"},
		{"md", "report.md", "# TrustGate report"},
		{"sarif", "report.sarif", "\"version\": \"2.1.0\""},
		{"mermaid", "graph.mmd", "flowchart LR"},
	}
	for _, f := range formats {
		outFile := filepath.Join(fmtDir, f.file)
		code, _, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", f.format, "--output", outFile, "--fail-on", "none")
		if code != 0 {
			t.Errorf("format %s: code=%d stderr=%q", f.format, code, errOut)
			continue
		}
		data, err := os.ReadFile(outFile)
		if err != nil {
			t.Errorf("format %s: %v", f.format, err)
			continue
		}
		if !strings.Contains(string(data), f.want) {
			t.Errorf("format %s missing %q:\n%s", f.format, f.want, data)
		}
	}

	// Explain: exact ID, unique prefix, and missing ID.
	code, out, errOut = runCLI("explain", firstID, "--root", root, "--repo", "acme/payments", "--context", ctxPath)
	if code != 0 {
		t.Fatalf("explain code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Finding: " + firstID, "Title: Wildcard OIDC subject", "Severity: high", "Path:", "Evidence:", "Recommendation:"} {
		if !strings.Contains(out, want) {
			t.Errorf("explain missing %q:\n%s", want, out)
		}
	}
	prefix := firstID[:len(firstID)-2]
	if code, out, _ := runCLI("explain", prefix, "--root", root, "--repo", "acme/payments", "--context", ctxPath); code != 0 || !strings.Contains(out, firstID) {
		t.Errorf("explain prefix: code=%d out=%q", code, out)
	}
	if code, _, _ := runCLI("explain", "TG-999-00000000", "--root", root, "--repo", "acme/payments"); code != 1 {
		t.Errorf("explain missing code=%d", code)
	}
	if code, _, _ := runCLI("explain", "--root", root); code != 1 {
		t.Errorf("explain no args code=%d", code)
	}
}

func TestScanBaseline(t *testing.T) {
	root, ctxPath := setupFixture(t)
	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "baseline.json")
	code, _, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "json", "--output", basePath, "--fail-on", "none", "--now", "2026-12-17T00:00:00Z")
	if code != 0 {
		t.Fatalf("baseline scan code=%d stderr=%q", code, errOut)
	}
	baseSARIFPath := filepath.Join(tmp, "baseline.sarif")
	if code, _, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "sarif", "--output", baseSARIFPath, "--fail-on", "none"); code != 0 {
		t.Fatalf("baseline sarif code=%d stderr=%q", code, errOut)
	}

	// Without baseline, high finding fails the scan.
	if code, _, _ := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--fail-on", "high"); code != 2 {
		t.Fatalf("scan without baseline code=%d, want 2", code)
	}
	// All findings already in baseline: exit 0 and JSON/text report new/existing counts.
	code, out, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "json", "--baseline", basePath, "--now", "2026-12-17T00:00:00Z")
	if code != 0 {
		t.Fatalf("scan with baseline code=%d stderr=%q", code, errOut)
	}
	type baselineReport struct {
		Summary struct {
			Findings         int `json:"findings"`
			NewFindings      int `json:"new_findings"`
			ExistingFindings int `json:"existing_findings"`
		} `json:"summary"`
		Baseline *struct {
			New           int `json:"new"`
			Existing      int `json:"existing"`
			BaselineTotal int `json:"baseline_total"`
		} `json:"baseline"`
		Findings []struct {
			ID       string `json:"id"`
			RuleID   string `json:"rule_id"`
			Baseline bool   `json:"baseline"`
			Status   string `json:"status"`
		} `json:"findings"`
	}
	var rep baselineReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("baseline JSON invalid: %v\n%s", err, out)
	}
	if rep.Summary.Findings != 2 || rep.Summary.NewFindings != 0 || rep.Summary.ExistingFindings != 2 {
		t.Errorf("baseline summary = %+v", rep.Summary)
	}
	if rep.Baseline == nil || rep.Baseline.New != 0 || rep.Baseline.Existing != 2 || rep.Baseline.BaselineTotal != 2 {
		t.Errorf("baseline info = %+v", rep.Baseline)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		if !f.Baseline || f.Status != "existing" {
			t.Errorf("finding should be marked existing: %+v", f)
		}
	}

	code, text, _ := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--baseline", basePath)
	if code != 0 {
		t.Fatalf("text baseline scan code=%d", code)
	}
	for _, want := range []string{"new=0 existing=2", "Baseline: applied", "[BASELINE] TG-001", "existing findings do not fail the scan"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "[NEW]") {
		t.Errorf("text report should not mark baseline findings as new:\n%s", text)
	}

	// Build filtered baselines from the original report.
	raw, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	var full map[string]any
	if err := json.Unmarshal(raw, &full); err != nil {
		t.Fatal(err)
	}
	allFindings, _ := full["findings"].([]any)
	filtered := func(keepRule string) string {
		copyMap := map[string]any{}
		for k, v := range full {
			copyMap[k] = v
		}
		var kept []any
		for _, item := range allFindings {
			m, _ := item.(map[string]any)
			if m["rule_id"] == keepRule {
				kept = append(kept, item)
			}
		}
		copyMap["findings"] = kept
		b, err := json.Marshal(copyMap)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(tmp, "keep-"+keepRule+".json")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keepTG001 := filtered("TG-001") // TG-002 (medium) is new
	keepTG002 := filtered("TG-002") // TG-001 (high) is new

	// New finding below threshold => exit 0; counters show 1 new / 1 existing.
	code, out, _ = runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "json", "--baseline", keepTG001, "--fail-on", "high")
	if code != 0 {
		t.Fatalf("partial baseline below threshold code=%d want 0", code)
	}
	var partial baselineReport
	if err := json.Unmarshal([]byte(out), &partial); err != nil {
		t.Fatal(err)
	}
	if partial.Summary.NewFindings != 1 || partial.Summary.ExistingFindings != 1 || partial.Baseline == nil || partial.Baseline.New != 1 || partial.Baseline.Existing != 1 || partial.Baseline.BaselineTotal != 1 {
		t.Errorf("partial baseline summary=%+v baseline=%+v", partial.Summary, partial.Baseline)
	}
	for _, f := range partial.Findings {
		if f.RuleID == "TG-002" && (f.Baseline || f.Status != "new") {
			t.Errorf("TG-002 should be new: %+v", f)
		}
		if f.RuleID == "TG-001" && (!f.Baseline || f.Status != "existing") {
			t.Errorf("TG-001 should be existing: %+v", f)
		}
	}
	// New medium finding fails at --fail-on medium.
	if code, _, _ := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--baseline", keepTG001, "--fail-on", "medium"); code != 2 {
		t.Errorf("new finding at threshold code=%d want 2", code)
	}
	code, text, _ = runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--baseline", keepTG001, "--fail-on", "high")
	if code != 0 || !strings.Contains(text, "[NEW] TG-002") || !strings.Contains(text, "[BASELINE] TG-001") {
		t.Errorf("partial text report code=%d:\n%s", code, text)
	}
	// New high finding fails at default --fail-on high.
	if code, _, _ := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--baseline", keepTG002, "--fail-on", "high"); code != 2 {
		t.Errorf("new high finding code=%d want 2", code)
	}

	// SARIF keeps stable fingerprints across baseline/no-baseline scans.
	sarifOut := filepath.Join(tmp, "baseline-scan.sarif")
	if code, _, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "sarif", "--output", sarifOut, "--baseline", basePath, "--fail-on", "none"); code != 0 {
		t.Fatalf("sarif baseline code=%d stderr=%q", code, errOut)
	}
	type sarifDoc struct {
		Runs []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]any    `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	readSARIF := func(path string) sarifDoc {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var d sarifDoc
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		if len(d.Runs) != 1 || len(d.Runs[0].Results) != 2 {
			t.Fatalf("sarif results = %+v", d)
		}
		return d
	}
	plain := readSARIF(baseSARIFPath)
	baselined := readSARIF(sarifOut)
	for i := range plain.Runs[0].Results {
		a, b := plain.Runs[0].Results[i], baselined.Runs[0].Results[i]
		if a.RuleID != b.RuleID {
			t.Errorf("result order mismatch: %s vs %s", a.RuleID, b.RuleID)
		}
		if a.PartialFingerprints["trustgateFindingId"] == "" || a.PartialFingerprints["trustgateFindingId"] != b.PartialFingerprints["trustgateFindingId"] {
			t.Errorf("fingerprints not stable: %v vs %v", a.PartialFingerprints, b.PartialFingerprints)
		}
		if a.PartialFingerprints["trustgateFindingKey"] == "" || a.PartialFingerprints["trustgateFindingKey"] != b.PartialFingerprints["trustgateFindingKey"] {
			t.Errorf("keys not stable: %v vs %v", a.PartialFingerprints, b.PartialFingerprints)
		}
		if b.Properties["status"] != "existing" || b.Properties["baseline"] != true {
			t.Errorf("sarif baseline properties = %+v", b.Properties)
		}
	}

	// Invalid/missing baseline is an error (exit 1).
	badPath := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"schema":"wrong","findings":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--baseline", badPath); code != 1 || !strings.Contains(errOut, "load baseline") {
		t.Errorf("invalid baseline code=%d stderr=%q", code, errOut)
	}
	if code, _, _ := runCLI("scan", root, "--repo", "acme/payments", "--context", ctxPath, "--baseline", filepath.Join(tmp, "nope.json")); code != 1 {
		t.Errorf("missing baseline code=%d", code)
	}
}

func TestGraphAndFixCommands(t *testing.T) {
	root, ctxPath := setupFixture(t)
	code, out, errOut := runCLI("graph", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "json")
	if code != 0 {
		t.Fatalf("graph json code=%d stderr=%q", code, errOut)
	}
	var g struct {
		Nodes []map[string]any `json:"nodes"`
		Edges []map[string]any `json:"edges"`
	}
	if err := json.Unmarshal([]byte(out), &g); err != nil || len(g.Nodes) < 5 || len(g.Edges) < 4 {
		t.Fatalf("graph json invalid: err=%v nodes=%d edges=%d\n%s", err, len(g.Nodes), len(g.Edges), out)
	}
	code, out, _ = runCLI("graph", root, "--repo", "acme/payments", "--context", ctxPath)
	if code != 0 || !strings.HasPrefix(out, "flowchart LR") {
		t.Errorf("graph mermaid: code=%d out=%q", code, out)
	}
	outFile := filepath.Join(t.TempDir(), "graph.mmd")
	if code, _, _ := runCLI("graph", root, "--repo", "acme/payments", "--context", ctxPath, "--output", outFile); code != 0 {
		t.Errorf("graph output code=%d", code)
	}
	if _, err := os.Stat(outFile); err != nil {
		t.Errorf("graph output file: %v", err)
	}
	if code, _, _ := runCLI("graph", root, "--out", "dot"); code != 1 {
		t.Errorf("graph bad format code=%d", code)
	}

	code, out, errOut = runCLI("fix", root, "--repo", "acme/payments", "--context", ctxPath)
	if code != 0 {
		t.Fatalf("fix md code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"# TrustGate least-privilege suggestions", "Trust policy diffs", "```diff", "Workflow permissions"} {
		if !strings.Contains(out, want) {
			t.Errorf("fix md missing %q:\n%s", want, out)
		}
	}
	code, out, _ = runCLI("fix", root, "--repo", "acme/payments", "--context", ctxPath, "--out", "json")
	if code != 0 {
		t.Fatalf("fix json code=%d", code)
	}
	var plan struct {
		Roles []struct {
			RoleARN string `json:"role_arn"`
			Diff    string `json:"diff"`
		} `json:"roles"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil || len(plan.Roles) != 1 || plan.Roles[0].RoleARN != "arn:aws:iam::111122223333:role/wildcard" {
		t.Errorf("fix json invalid: err=%v plan=%+v out=%s", err, plan, out)
	}
	if code, _, _ := runCLI("fix", root, "--out", "yaml"); code != 1 {
		t.Errorf("fix bad format code=%d", code)
	}
}

func TestContextCommand(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/payments":
			_, _ = w.Write([]byte(`{"default_branch":"main"}`))
		case "/repos/acme/payments/branches":
			_, _ = w.Write([]byte(`[{"name":"main"}]`))
		case "/repos/acme/payments/environments":
			_, _ = w.Write([]byte(`{"environments":[{"name":"prod","protection_rules":[{"type":"required_reviewers"}]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	outFile := filepath.Join(t.TempDir(), "context.json")
	code, out, errOut := runCLI("context", "--repo", "acme/payments", "--api-url", srv.URL, "--output", outFile, "--now", "2026-12-17T00:00:00Z")
	if code != 0 {
		t.Fatalf("context code=%d stderr=%q stdout=%q", code, errOut, out)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Schema                string   `json:"schema"`
		Repository            string   `json:"repository"`
		DefaultBranch         string   `json:"default_branch"`
		Branches              []string `json:"branches"`
		BranchesCollected     bool     `json:"branches_collected"`
		EnvironmentsCollected bool     `json:"environments_collected"`
		Environments          map[string]struct {
			Protected bool `json:"protected"`
		} `json:"environments"`
		FetchedAt string `json:"fetched_at"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if c.Schema != "trustgate.context/v1" || c.Repository != "acme/payments" || c.DefaultBranch != "main" || len(c.Branches) != 1 || !c.BranchesCollected || !c.EnvironmentsCollected || !c.Environments["prod"].Protected || c.FetchedAt != "2026-12-17T00:00:00Z" {
		t.Errorf("context = %+v", c)
	}
	if code, _, _ := runCLI("context"); code != 1 {
		t.Errorf("context missing repo code=%d", code)
	}
	if code, _, _ := runCLI("context", "--repo", "acme/payments", "--api-url", srv.URL, "--now", "bad"); code != 1 {
		t.Errorf("context bad now code=%d", code)
	}
	// stdout output when --output is omitted (use the fixture server's env/default fallback via --api-url).
	code, out, _ = runCLI("context", "--repo", "acme/payments", "--api-url", srv.URL)
	if code != 0 || !strings.Contains(out, "trustgate.context/v1") {
		t.Errorf("context stdout: code=%d out=%q", code, out)
	}
}
