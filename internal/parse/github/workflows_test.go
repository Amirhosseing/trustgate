package github

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/model"
)

const sampleWorkflow = `name: Deploy
on:
  push:
    branches: [main, "release/*"]
  pull_request_target:
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    name: Deploy
    environment:
      name: prod
    runs-on: ubuntu-latest
    steps:
      - name: creds
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/deploy
          audience: sts.amazonaws.com
      - name: custom
        run: aws sts assume-role-with-web-identity --role-arn $ROLE --audience custom-aud
        env:
          ROLE: arn:aws:iam::111122223333:role/custom
  unused:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
  reusable:
    uses: ./.github/workflows/other.yml
    permissions:
      id-token: write
`

func TestParseWorkflow(t *testing.T) {
	wf, err := ParseFile(".github/workflows/deploy.yml", []byte(sampleWorkflow))
	if err != nil {
		t.Fatal(err)
	}
	if wf.Name != "Deploy" {
		t.Errorf("name = %q", wf.Name)
	}
	if len(wf.Triggers) != 2 {
		t.Fatalf("triggers = %+v", wf.Triggers)
	}
	if wf.Triggers[0].Event != "pull_request_target" || wf.Triggers[1].Event != "push" {
		t.Fatalf("trigger events = %+v", wf.Triggers)
	}
	if got := wf.Triggers[1].Branches; len(got) != 2 || got[0] != "main" || got[1] != "release/*" {
		t.Errorf("push branches = %v", got)
	}
	if !wf.Permissions.IDTokenWrite() {
		t.Error("workflow should grant id-token: write")
	}
	if len(wf.Jobs) != 3 {
		t.Fatalf("jobs = %d", len(wf.Jobs))
	}
	byID := map[string]model.Job{}
	for _, job := range wf.Jobs {
		byID[job.ID] = job
	}
	deploy, unused, reusable := byID["deploy"], byID["unused"], byID["reusable"]
	if deploy.ID != "deploy" || deploy.Environment != "prod" || !deploy.OIDCWrite {
		t.Errorf("deploy job = %+v", deploy)
	}
	if len(deploy.OIDCUsage) != 2 {
		t.Fatalf("deploy OIDC usage = %+v", deploy.OIDCUsage)
	}
	if deploy.OIDCUsage[0].RoleARN != "arn:aws:iam::111122223333:role/deploy" || deploy.OIDCUsage[0].Audience != "sts.amazonaws.com" || deploy.OIDCUsage[0].Step != "creds" {
		t.Errorf("first assumption = %+v", deploy.OIDCUsage[0])
	}
	if deploy.OIDCUsage[1].RoleARN != "arn:aws:iam::111122223333:role/custom" || deploy.OIDCUsage[1].Audience != "custom-aud" {
		t.Errorf("second assumption = %+v", deploy.OIDCUsage[1])
	}
	if unused.ID != "unused" || unused.OIDCWrite || len(unused.OIDCUsage) != 0 {
		t.Errorf("unused job = %+v", unused)
	}
	if !reusable.OIDCWrite || reusable.Uses == "" {
		t.Errorf("reusable job = %+v", reusable)
	}
	warnText := strings.Join(wf.Warnings, "\n")
	if !strings.Contains(warnText, "reusable workflow") {
		t.Errorf("expected reusable workflow warning, got %q", warnText)
	}
}

func TestParseTriggersForms(t *testing.T) {
	cases := []struct {
		yaml string
		want []string
	}{
		{"on: push\njobs: {}\n", []string{"push"}},
		{"on: [push, pull_request]\njobs: {}\n", []string{"push", "pull_request"}},
		{"on:\n  workflow_dispatch:\n  release:\n    types: [published]\n", []string{"release", "workflow_dispatch"}},
		{"\"on\":\n  push:\n    tags: ['v*']\n    branches: ['!main']\n", []string{"push"}},
	}
	for _, c := range cases {
		wf, err := ParseFile("w.yml", []byte(c.yaml))
		if err != nil {
			t.Fatalf("%v: %v", c.yaml, err)
		}
		if len(wf.Triggers) != len(c.want) {
			t.Fatalf("triggers = %+v, want %v", wf.Triggers, c.want)
		}
		for i := range c.want {
			if wf.Triggers[i].Event != c.want[i] {
				t.Errorf("trigger[%d] = %q, want %q", i, wf.Triggers[i].Event, c.want[i])
			}
		}
	}
}

func TestOIDCWarnings(t *testing.T) {
	wf, err := ParseFile("w.yml", []byte(`on: push
jobs:
  no-perm:
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/deploy
  expr:
    permissions:
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.ROLE_ARN }}
  no-role:
    permissions:
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-region: us-east-1
  non-arn:
    permissions:
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: "not-an-arn"
`))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]int{}
	for i, job := range wf.Jobs {
		byID[job.ID] = i
	}
	noPerm := wf.Jobs[byID["no-perm"]]
	expr := wf.Jobs[byID["expr"]]
	if len(noPerm.OIDCUsage) != 1 || noPerm.OIDCWrite {
		t.Errorf("no-perm job = %+v", noPerm)
	}
	if len(expr.OIDCUsage) != 0 {
		t.Errorf("expression role should not be evaluated: %+v", expr.OIDCUsage)
	}
	warnText := strings.Join(wf.Warnings, "\n")
	for _, want := range []string{
		"does not grant id-token: write",
		"not a literal ARN",
		"without a role-to-assume input",
		"not an AWS role ARN",
	} {
		if !strings.Contains(warnText, want) {
			t.Errorf("warnings missing %q:\n%s", want, warnText)
		}
	}
}

func TestYAMLAliasExpansionIsBounded(t *testing.T) {
	// A small document whose alias expansion would be enormous without a budget.
	bomb := `on: push
x-a: &a ["x","x","x","x","x","x","x","x","x","x"]
x-b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
x-c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
x-d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
x-e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
x-f: [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]
jobs: {}
`
	wf, err := ParseFile("bomb.yml", []byte(bomb))
	if err != nil {
		t.Fatalf("alias-heavy workflow should parse without error: %v", err)
	}
	if len(wf.Triggers) != 1 || wf.Triggers[0].Event != "push" {
		t.Errorf("triggers = %+v", wf.Triggers)
	}
}

func TestReusableWorkflowResolution(t *testing.T) {
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(wfDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("caller.yml", `name: caller
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  deploy:
    uses: ./.github/workflows/reusable-deploy.yml
    permissions:
      id-token: write
      contents: read
  dollar:
    uses: $/.github/workflows/reusable-deploy.yml
    permissions:
      id-token: write
  denied:
    uses: ./.github/workflows/reusable-deny.yml
    permissions:
      id-token: write
  no-grant:
    uses: ./.github/workflows/reusable-deploy.yml
  cross:
    uses: other/repo/.github/workflows/remote.yml@v1
    permissions:
      id-token: write
  missing:
    uses: ./.github/workflows/missing.yml
    permissions:
      id-token: write
  self:
    uses: ./.github/workflows/caller.yml
    permissions:
      id-token: write
`)
	write("reusable-deploy.yml", `on:
  workflow_call:
jobs:
  deploy:
    environment: prod
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - name: creds
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/deploy
  inner:
    uses: ./.github/workflows/reusable-inner.yml
    permissions:
      id-token: write
`)
	write("reusable-inner.yml", `on:
  workflow_call:
jobs:
  assume:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - name: inner-creds
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/inner
`)
	write("reusable-deny.yml", `on:
  workflow_call:
permissions:
  contents: read
jobs:
  assume:
    runs-on: ubuntu-latest
    steps:
      - name: creds
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/denied
`)

	wfs, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected parse warnings: %v", warnings)
	}
	byPath := map[string]model.Workflow{}
	for _, wf := range wfs {
		byPath[wf.Path] = wf
	}
	caller := byPath[".github/workflows/caller.yml"]
	jobs := map[string]model.Job{}
	for _, j := range caller.Jobs {
		jobs[j.ID] = j
	}

	for _, id := range []string{"deploy", "dollar"} {
		job := jobs[id]
		if len(job.OIDCUsage) != 2 {
			t.Fatalf("caller job %s OIDC usage = %+v", id, job.OIDCUsage)
		}
		var sawDeploy, sawInner bool
		for _, a := range job.OIDCUsage {
			switch a.RoleARN {
			case "arn:aws:iam::111122223333:role/deploy":
				sawDeploy = true
				if a.Step != "creds" || a.Audience != "sts.amazonaws.com" || a.Environment != "prod" || a.SourceWorkflow != ".github/workflows/reusable-deploy.yml" || a.SourceJob != "deploy" {
					t.Errorf("caller job %s deploy assumption = %+v", id, a)
				}
			case "arn:aws:iam::111122223333:role/inner":
				sawInner = true
				if a.Step != "inner-creds" || a.Environment != "" || a.SourceWorkflow != ".github/workflows/reusable-inner.yml" || a.SourceJob != "assume" {
					t.Errorf("caller job %s inner assumption = %+v", id, a)
				}
			default:
				t.Errorf("unexpected assumption %+v", a)
			}
		}
		if !sawDeploy || !sawInner {
			t.Errorf("caller job %s missing assumptions: deploy=%v inner=%v", id, sawDeploy, sawInner)
		}
	}
	if len(jobs["denied"].OIDCUsage) != 0 {
		t.Errorf("callee that downgrades permissions should not add usage: %+v", jobs["denied"].OIDCUsage)
	}
	if len(jobs["no-grant"].OIDCUsage) != 0 {
		t.Errorf("caller that does not grant id-token should not add usage: %+v", jobs["no-grant"].OIDCUsage)
	}
	if len(jobs["cross"].OIDCUsage) != 0 || len(jobs["missing"].OIDCUsage) != 0 || len(jobs["self"].OIDCUsage) != 0 {
		t.Errorf("unresolved calls should not add usage: cross=%+v missing=%+v self=%+v", jobs["cross"].OIDCUsage, jobs["missing"].OIDCUsage, jobs["self"].OIDCUsage)
	}
	warnText := strings.Join(caller.Warnings, "\n")
	for _, want := range []string{
		"cross-repository callees are not resolved",
		"not found among parsed workflows",
		"recursively; call skipped",
	} {
		if !strings.Contains(warnText, want) {
			t.Errorf("caller warnings missing %q:\n%s", want, warnText)
		}
	}
	if strings.Contains(warnText, "OIDC usage inside the callee is not resolved") {
		t.Errorf("resolved caller should not keep the generic unresolved warning:\n%s", warnText)
	}
}

func TestParseDir(t *testing.T) {
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(wfDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ok.yml", "on: push\njobs:\n  a:\n    steps:\n      - run: echo hi\n")
	write("bad.yaml", "on: [push\n")
	write("notes.txt", "ignored")
	wfs, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(wfs) != 1 || wfs[0].Path != ".github/workflows/ok.yml" {
		t.Fatalf("workflows = %+v", wfs)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "bad.yaml") {
		t.Fatalf("warnings = %v", warnings)
	}
	// Missing workflows directory is not an error.
	wfs, warnings, err = ParseDir(t.TempDir())
	if err != nil || len(wfs) != 0 || len(warnings) != 0 {
		t.Fatalf("missing dir: %v %v %v", wfs, warnings, err)
	}
}
