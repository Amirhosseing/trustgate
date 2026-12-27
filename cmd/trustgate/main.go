// Command trustgate is the CLI for offline CI-to-cloud OIDC identity trust auditing.
package main

import (
	stdctx "context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/trustgate/internal/awsimport"
	"github.com/Amirhosseing/trustgate/internal/baseline"
	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/fix"
	"github.com/Amirhosseing/trustgate/internal/report"
	"github.com/Amirhosseing/trustgate/internal/scan"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
	"github.com/Amirhosseing/trustgate/internal/selftest"
	"github.com/Amirhosseing/trustgate/internal/version"
)

const usageText = `TrustGate — map every path from a CI workflow to cloud privilege, then generate the least-privilege fix.

Usage:
  trustgate scan [flags] [path]        Audit workflows + Terraform/CloudFormation IAM (default path: .)
  trustgate explain <finding-id> [flags]
                                       Explain one finding's identity path and evidence
  trustgate graph [flags] [path]       Print the workflow -> subject -> role reachability graph
  trustgate fix [flags] [path]         Generate least-privilege trust-policy diffs and permissions guidance
  trustgate context --repo OWNER/REPO  Read branches + environment protection from GitHub API into context.json
  trustgate collect aws [flags]        Read-only AWS IAM inventory (SigV4 List/Get) into a trustgate.aws-import/v1 JSON file
  trustgate drift --baseline FILE (--import FILE | --live)
                                       Compare an AWS snapshot with a baseline scan report (added/removed/changed)
  trustgate checks [--json] [--profile NAME]
                                       List TG-001 .. TG-013 (optionally with profile severities)
  trustgate doctor                     Offline self-test (all 13 checks, synthetic fixtures, no network)
  trustgate version [--json]           Print version
  trustgate help                       Show this help

Scan flags:
  --repo OWNER/REPO        Repository identity for OIDC subjects (else context or git origin)
  --context FILE           Context JSON from 'trustgate context' (branches, environments, role accounts)
  --out FORMAT             text (default) | json | sarif | md | mermaid
  --output FILE            Write report to FILE instead of stdout
  --fail-on LEVEL          critical | high (default) | medium | low | none
  --baseline FILE          Previous trustgate JSON report; existing findings are marked and do not fail
  --profile NAME           Built-in policy profile: permissive | balanced | strict (default: none)
  --changed-only           Keep only findings whose workflow or IaC file changed (requires a git repo)
  --since REF              Git base ref for --changed-only (default: working tree vs HEAD)
  --aws-import FILE        Add roles from a trustgate.aws-import/v1 snapshot as an extra IAM source
  --now RFC3339            Fixed report timestamp (deterministic output/tests)

Exit codes: 0 success/below threshold, 1 error, 2 findings at or above --fail-on.
scan/explain/graph/fix/doctor are offline and need no credentials. Only 'context' (GitHub GET) and
'collect aws' / 'drift --live' (read-only AWS IAM List/Get with environment credentials) use the network.
`

var httpClient = http.Client{Timeout: 15 * time.Second}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "--version":
		return cmdVersion(rest, stdout, stderr)
	case "checks":
		return cmdChecks(rest, stdout, stderr)
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "graph":
		return cmdGraph(rest, stdout, stderr)
	case "fix":
		return cmdFix(rest, stdout, stderr)
	case "context":
		return cmdContext(rest, stdout, stderr)
	case "collect":
		return cmdCollect(rest, stdout, stderr)
	case "drift":
		return cmdDrift(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n%s", cmd, usageText)
		return 1
	}
}

// parseFlexible parses flags even when they appear after positional arguments.
func parseFlexible(fs *flag.FlagSet, args []string) error {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				flagArgs = append(flagArgs, a)
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				flagArgs = append(flagArgs, a)
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				flagArgs = append(flagArgs, a)
				continue
			}
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				flagArgs = append(flagArgs, args[i+1])
				i++
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	return fs.Parse(append(flagArgs, posArgs...))
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("trustgate "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

type commonFlags struct {
	repo    string
	context string
	now     string
}

func addCommonFlags(fs *flag.FlagSet, c *commonFlags) {
	fs.StringVar(&c.repo, "repo", "", "repository owner/name")
	fs.StringVar(&c.context, "context", "", "context JSON file")
	fs.StringVar(&c.now, "now", "", "fixed RFC3339 timestamp")
}

// applyContext fills context and timestamp fields on scan options from the
// common flags.
func (c *commonFlags) applyContext(opts *scan.Options) error {
	if c.context != "" {
		ctx, err := scancontext.Load(c.context)
		if err != nil {
			return fmt.Errorf("load context: %w", err)
		}
		opts.Context = ctx
	}
	if c.now != "" {
		t, err := time.Parse(time.RFC3339, c.now)
		if err != nil {
			return fmt.Errorf("invalid --now %q (want RFC3339): %w", c.now, err)
		}
		opts.Now = t
		opts.GeneratedAt = t.UTC().Format(time.RFC3339)
	}
	return nil
}

func (c *commonFlags) runScan(root string) (scan.Result, error) {
	opts := scan.Options{Root: root, Repo: c.repo, Version: version.Version}
	if err := c.applyContext(&opts); err != nil {
		return scan.Result{}, err
	}
	return scan.Run(opts)
}

func parseOrReport(fs *flag.FlagSet, args []string, stderr io.Writer) (bool, error) {
	if err := parseFlexible(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("version")
	asJSON := fs.Bool("json", false, "JSON output")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate version [--json]")
		return 0
	}
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]string{
			"name": "trustgate", "version": version.Version, "commit": version.Commit, "date": version.Date,
		}, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	fmt.Fprintf(stdout, "trustgate %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
	return 0
}

func cmdChecks(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("checks")
	asJSON := fs.Bool("json", false, "JSON output")
	profileName := fs.String("profile", "", "show rule severities as remapped by a policy profile")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate checks [--json] [--profile permissive|balanced|strict]")
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 1
	}
	profile, err := checks.ProfileByName(*profileName)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	rules := checks.Rules()
	drop := map[string]bool{}
	for _, id := range profile.Drop {
		drop[id] = true
	}
	if profile.Name != "" {
		// Apply the profile's remapping to the static rule severities and mark
		// dropped rules so the listing matches what a scan would report.
		for i := range rules {
			if sev, ok := profile.Remap[rules[i].ID]; ok && sev != "" {
				rules[i].Severity = sev
			}
			if drop[rules[i].ID] {
				rules[i].Severity = "dropped"
			}
		}
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rules, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	fmt.Fprintf(stdout, "TrustGate checks (%d)\n\n", len(rules))
	fmt.Fprintf(stdout, "%-8s %-9s %s\n", "ID", "SEVERITY", "TITLE")
	for _, r := range rules {
		fmt.Fprintf(stdout, "%-8s %-9s %s\n", r.ID, r.Severity, r.Title)
	}
	fmt.Fprintln(stdout, "\nRun 'trustgate checks --json' for descriptions, recommendations and tags.")
	return 0
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("scan")
	var common commonFlags
	addCommonFlags(fs, &common)
	out := fs.String("out", "text", "output format: text|json|sarif|md|mermaid")
	output := fs.String("output", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "high", "critical|high|medium|low|none")
	baselinePath := fs.String("baseline", "", "previous trustgate JSON report; existing findings do not fail the scan")
	profileName := fs.String("profile", "", "policy profile: permissive|balanced|strict")
	changedOnly := fs.Bool("changed-only", false, "only report findings in files changed in git (requires a git repository)")
	since := fs.String("since", "", "git base ref for --changed-only")
	awsImportPath := fs.String("aws-import", "", "AWS import snapshot (trustgate.aws-import/v1) to add as an IAM role source")
	embedModel := fs.Bool("embed-model", false, "embed the normalized model in the JSON report (used by drift)")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate scan [flags] [path]")
		return 0
	}
	threshold, err := parseThreshold(*failOn)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if _, err := checks.ProfileByName(*profileName); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *since != "" && !*changedOnly {
		fmt.Fprintln(stderr, "error: --since requires --changed-only")
		return 1
	}
	if *since != "" {
		if err := scan.ValidateSince(*since); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args()[1:], " "))
		return 1
	}
	opts := scan.Options{
		Root: root, Repo: common.repo, Version: version.Version,
		Profile: *profileName, ChangedOnly: *changedOnly, Since: *since, EmbedModel: *embedModel,
	}
	if err := common.applyContext(&opts); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *awsImportPath != "" {
		imp, err := awsimport.Load(*awsImportPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: load --aws-import: %v\n", err)
			return 1
		}
		opts.AWSImport = imp
	}
	res, err := scan.Run(opts)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *baselinePath != "" {
		set, err := baseline.Load(*baselinePath)
		if err != nil {
			fmt.Fprintf(stderr, "error: load baseline: %v\n", err)
			return 1
		}
		set.Apply(&res.Report)
	}
	format := strings.ToLower(*out)
	var data []byte
	switch format {
	case "text", "txt":
		data = []byte(report.RenderText(res.Report))
	case "json":
		data, err = report.RenderJSON(res.Report)
	case "sarif":
		data, err = report.RenderSARIF(res.Report)
	case "md", "markdown":
		data = []byte(report.RenderMarkdown(res.Report))
	case "mermaid":
		data = []byte(report.RenderMermaid(res.Graph.Graph))
	default:
		fmt.Fprintf(stderr, "error: unknown --out %q (want text, json, sarif, md, mermaid)\n", *out)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: render %s: %v\n", format, err)
		return 1
	}
	if err := writeOutput(*output, data, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if threshold >= 0 {
		for _, f := range res.Report.Findings {
			if f.Baseline {
				continue
			}
			if checks.SeverityRank(f.Severity) <= threshold {
				return 2
			}
		}
	}
	return 0
}

func parseThreshold(s string) (int, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "none" {
		return -1, nil
	}
	for i, sev := range checks.Severities {
		if sev == v {
			return i, nil
		}
	}
	return 0, fmt.Errorf("invalid --fail-on %q (want critical, high, medium, low or none)", s)
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("explain")
	var common commonFlags
	addCommonFlags(fs, &common)
	rootFlag := fs.String("root", ".", "repository root")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate explain <finding-id> [--root PATH] [--repo OWNER/REPO] [--context FILE]")
		return 0
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: explain requires exactly one finding ID (example: trustgate explain TG-003-abcd1234)")
		return 1
	}
	id := fs.Arg(0)
	res, err := common.runScan(*rootFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	var found *checks.Finding
	var prefixMatches []checks.Finding
	for i := range res.Report.Findings {
		f := res.Report.Findings[i]
		if strings.EqualFold(f.ID, id) {
			found = &res.Report.Findings[i]
			break
		}
		if strings.HasPrefix(strings.ToLower(f.ID), strings.ToLower(id)) {
			prefixMatches = append(prefixMatches, f)
		}
	}
	if found == nil && len(prefixMatches) == 1 {
		found = &prefixMatches[0]
	}
	if found == nil {
		if len(prefixMatches) > 1 {
			fmt.Fprintf(stderr, "error: finding %q is ambiguous; candidates:\n", id)
			for _, f := range prefixMatches {
				fmt.Fprintf(stderr, "  %s  %s\n", f.ID, f.Title)
			}
		} else {
			fmt.Fprintf(stderr, "error: finding %q not found in scan of %s (%d findings)\n", id, res.Report.Repository.FullName(), len(res.Report.Findings))
		}
		return 1
	}
	printFindingExplanation(stdout, *found)
	return 0
}

func printFindingExplanation(w io.Writer, f checks.Finding) {
	fmt.Fprintf(w, "Finding: %s\n", f.ID)
	fmt.Fprintf(w, "Title: %s\n", f.Title)
	fmt.Fprintf(w, "Severity: %s\n", f.Severity)
	fmt.Fprintf(w, "Rule: %s\n", f.RuleID)
	if f.RoleARN != "" {
		fmt.Fprintf(w, "Role: %s\n", f.RoleARN)
	}
	if f.Workflow != "" {
		fmt.Fprintf(w, "Workflow: %s", f.Workflow)
		if f.Job != "" {
			fmt.Fprintf(w, " (job %s)", f.Job)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "\nMessage:\n  %s\n", f.Message)
	fmt.Fprintln(w, "\nPath:")
	if len(f.Path) == 0 {
		fmt.Fprintln(w, "  (no path recorded)")
	}
	for i, step := range f.Path {
		fmt.Fprintf(w, "  %d. %s\n", i+1, step)
	}
	fmt.Fprintln(w, "\nEvidence:")
	if len(f.Evidence) == 0 {
		fmt.Fprintln(w, "  (none recorded)")
	}
	for _, ev := range f.Evidence {
		fmt.Fprintf(w, "  - %s\n", ev)
	}
	fmt.Fprintf(w, "\nRecommendation:\n  %s\n", f.Recommendation)
	if len(f.Tags) > 0 {
		fmt.Fprintf(w, "\nTags: %s\n", strings.Join(f.Tags, ", "))
	}
}

func cmdGraph(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("graph")
	var common commonFlags
	addCommonFlags(fs, &common)
	out := fs.String("out", "mermaid", "mermaid|json")
	output := fs.String("output", "", "output file")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate graph [flags] [path]")
		return 0
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	res, err := common.runScan(root)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	var data []byte
	switch strings.ToLower(*out) {
	case "mermaid", "mmd":
		data = []byte(report.RenderMermaid(res.Graph.Graph))
	case "json":
		data, err = json.MarshalIndent(res.Graph.Graph, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		data = append(data, '\n')
	default:
		fmt.Fprintf(stderr, "error: unknown --out %q (want mermaid or json)\n", *out)
		return 1
	}
	if err := writeOutput(*output, data, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func cmdFix(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("fix")
	var common commonFlags
	addCommonFlags(fs, &common)
	out := fs.String("out", "md", "md|json")
	output := fs.String("output", "", "output file")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate fix [flags] [path]")
		return 0
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	res, err := common.runScan(root)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	var data []byte
	switch strings.ToLower(*out) {
	case "md", "markdown":
		data = []byte(fix.Markdown(res.FixPlan))
	case "json":
		data, err = fix.JSON(res.FixPlan)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		data = append(data, '\n')
	default:
		fmt.Fprintf(stderr, "error: unknown --out %q (want md or json)\n", *out)
		return 1
	}
	if err := writeOutput(*output, data, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func cmdContext(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("context")
	repo := fs.String("repo", "", "repository owner/name (required)")
	apiURL := fs.String("api-url", "", "GitHub API URL (default https://api.github.com or GITHUB_API_URL)")
	output := fs.String("output", "", "output file (default stdout)")
	now := fs.String("now", "", "fixed RFC3339 timestamp")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate context --repo OWNER/REPO [--api-url URL] [--output FILE]")
		return 0
	}
	if strings.TrimSpace(*repo) == "" {
		fmt.Fprintln(stderr, "error: --repo OWNER/REPO is required")
		return 1
	}
	base := *apiURL
	if base == "" {
		base = os.Getenv("GITHUB_API_URL")
	}
	if base == "" {
		base = scancontext.DefaultAPIURL
	}
	opts := scancontext.FetchOptions{
		Repository: *repo,
		APIURL:     base,
		HTTPClient: &httpClient,
	}
	for _, env := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if t := strings.TrimSpace(os.Getenv(env)); t != "" {
			opts.Token = t
			break
		}
	}
	if *now != "" {
		t, err := time.Parse(time.RFC3339, *now)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --now %q: %v\n", *now, err)
			return 1
		}
		opts.Now = t
	}
	c, err := scancontext.FetchContext(stdctx.Background(), opts)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	for _, w := range c.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	data = append(data, '\n')
	if err := writeOutput(*output, data, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate doctor")
		return 0
	}
	res, err := selftest.Run(version.Version)
	if err != nil {
		fmt.Fprintf(stderr, "error: doctor failed to run: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, res.Output)
	if !res.OK {
		return 1
	}
	return 0
}

func writeOutput(path string, data []byte, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := stdout.Write(data)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
