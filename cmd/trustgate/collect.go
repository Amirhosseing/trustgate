package main

import (
	stdctx "context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Amirhosseing/trustgate/internal/awsimport"
	"github.com/Amirhosseing/trustgate/internal/drift"
)

// envLookup reads the standard AWS environment variables. It is a package
// variable so tests can inject synthetic credentials without touching the
// real process environment.
var envLookup = os.Getenv

// awsEndpointOverride allows tests (and enterprise proxies) to point the IAM
// client at a local httptest server. Empty uses the AWS IAM global endpoint.
var awsEndpointOverride string

const (
	// maxLiveImportBytes bounds `drift --live` snapshot collection output.
	maxLiveImportBytes        = 64 << 20
	collectAWSDefaultEndpoint = "https://iam.amazonaws.com"
)

// cmdCollect implements `trustgate collect aws`.
func cmdCollect(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, "Usage: trustgate collect aws --region REGION [--profile PROFILE] [--endpoint URL] [--output FILE] [--now RFC3339]")
		return 0
	}
	if args[0] != "aws" {
		fmt.Fprintf(stderr, "error: unknown collect target %q (only 'aws' is supported)\n", args[0])
		return 1
	}
	fs := newFlagSet("collect aws")
	region := fs.String("region", "", "AWS region for SigV4 credential scope (default: AWS_REGION or us-east-1)")
	profile := fs.String("profile", "", "informational AWS CLI profile name (credentials are read from the environment only)")
	endpoint := fs.String("endpoint", "", "IAM endpoint URL override (default: https://iam.amazonaws.com)")
	output := fs.String("output", "", "output file (default stdout)")
	now := fs.String("now", "", "fixed RFC3339 timestamp")
	if help, err := parseOrReport(fs, args[1:], stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate collect aws --region REGION [--profile PROFILE] [--endpoint URL] [--output FILE] [--now RFC3339]")
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 1
	}
	creds, err := awsimport.CredentialsFromEnv(envLookup)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	reg := strings.TrimSpace(*region)
	if reg == "" {
		reg = strings.TrimSpace(envLookup("AWS_REGION"))
	}
	if reg == "" {
		reg = strings.TrimSpace(envLookup("AWS_DEFAULT_REGION"))
	}
	if reg == "" {
		reg = awsimport.DefaultRegion
	}
	ep := strings.TrimSpace(*endpoint)
	if ep == "" {
		ep = strings.TrimSpace(awsEndpointOverride)
	}
	if ep == "" {
		ep = collectAWSDefaultEndpoint
	}
	var fixed time.Time
	if *now != "" {
		t, err := time.Parse(time.RFC3339, *now)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --now %q (want RFC3339): %v\n", *now, err)
			return 1
		}
		fixed = t
	}
	opts := awsimport.ClientOptions{
		Credentials: creds, Region: reg, Endpoint: ep,
		HTTPClient: &http.Client{Timeout: 20 * time.Second},
	}
	if !fixed.IsZero() {
		opts.Now = func() time.Time { return fixed }
	}
	client, err := awsimport.NewClient(opts)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	collectedAt := ""
	if !fixed.IsZero() {
		collectedAt = fixed.UTC().Format(time.RFC3339)
	}
	imp, err := client.Collect(stdctx.Background(), collectedAt)
	if err != nil {
		// Errors from the client never include credentials or Authorization headers.
		fmt.Fprintf(stderr, "error: collect aws: %v\n", err)
		return 1
	}
	for _, w := range imp.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	if *profile != "" {
		fmt.Fprintf(stderr, "note: --profile %s is informational only; credentials are read from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN in the environment\n", *profile)
	}
	data, err := imp.Marshal()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := writeOutput(*output, data, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

// cmdDrift implements `trustgate drift`.
func cmdDrift(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("drift")
	baselinePath := fs.String("baseline", "", "baseline trustgate.report/v1 JSON report (required)")
	importPath := fs.String("import", "", "AWS import snapshot (trustgate.aws-import/v1) to compare")
	live := fs.Bool("live", false, "collect a live read-only AWS IAM snapshot (requires AWS credentials and network)")
	region := fs.String("region", "", "AWS region for --live SigV4 scope")
	profile := fs.String("profile", "", "informational AWS CLI profile name for --live")
	endpoint := fs.String("endpoint", "", "IAM endpoint URL override for --live")
	out := fs.String("out", "text", "text | json")
	output := fs.String("output", "", "output file (default stdout)")
	now := fs.String("now", "", "fixed RFC3339 timestamp for --live")
	if help, err := parseOrReport(fs, args, stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if help {
		fmt.Fprintln(stdout, "Usage: trustgate drift --baseline report.json (--import snapshot.json | --live) [--region R] [--out text|json]")
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 1
	}
	if *baselinePath == "" {
		fmt.Fprintln(stderr, "error: --baseline FILE is required")
		return 1
	}
	if (*importPath == "") == !*live {
		fmt.Fprintln(stderr, "error: specify exactly one of --import FILE or --live")
		return 1
	}
	baselineJSON, err := os.ReadFile(*baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: read baseline: %v\n", err)
		return 1
	}
	var snap *awsimport.Import
	snapshotLabel := "import:" + *importPath
	if *live {
		creds, err := awsimport.CredentialsFromEnv(envLookup)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		reg := strings.TrimSpace(*region)
		if reg == "" {
			reg = strings.TrimSpace(envLookup("AWS_REGION"))
		}
		if reg == "" {
			reg = strings.TrimSpace(envLookup("AWS_DEFAULT_REGION"))
		}
		if reg == "" {
			reg = awsimport.DefaultRegion
		}
		ep := strings.TrimSpace(*endpoint)
		if ep == "" {
			ep = strings.TrimSpace(awsEndpointOverride)
		}
		if ep == "" {
			ep = collectAWSDefaultEndpoint
		}
		var fixed time.Time
		if *now != "" {
			t, err := time.Parse(time.RFC3339, *now)
			if err != nil {
				fmt.Fprintf(stderr, "error: invalid --now %q (want RFC3339): %v\n", *now, err)
				return 1
			}
			fixed = t
		}
		opts := awsimport.ClientOptions{Credentials: creds, Region: reg, Endpoint: ep, HTTPClient: &http.Client{Timeout: 20 * time.Second}}
		if !fixed.IsZero() {
			opts.Now = func() time.Time { return fixed }
		}
		client, err := awsimport.NewClient(opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		collectedAt := ""
		if !fixed.IsZero() {
			collectedAt = fixed.UTC().Format(time.RFC3339)
		}
		snap, err = client.Collect(stdctx.Background(), collectedAt)
		if err != nil {
			fmt.Fprintf(stderr, "error: collect aws: %v\n", err)
			return 1
		}
		snapshotLabel = "live"
		if *profile != "" {
			fmt.Fprintf(stderr, "note: --profile %s is informational only; credentials are read from the environment\n", *profile)
		}
	} else {
		snap, err = awsimport.Load(*importPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: load --import: %v\n", err)
			return 1
		}
	}
	rep, err := drift.Compare(baselineJSON, snap, drift.Options{
		BaselineLabel: *baselinePath, SnapshotLabel: snapshotLabel,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	var data []byte
	switch strings.ToLower(*out) {
	case "json":
		data, err = json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		data = append(data, '\n')
	case "text", "txt":
		data = []byte(drift.RenderText(rep))
	default:
		fmt.Fprintf(stderr, "error: unknown --out %q (want text or json)\n", *out)
		return 1
	}
	if err := writeOutput(*output, data, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	// Exit 2 when drift was detected so CI can gate on it.
	if rep.Summary.Added+rep.Summary.Removed+rep.Summary.Changed > 0 {
		return 2
	}
	return 0
}
