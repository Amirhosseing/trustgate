// Package report renders TrustGate scan results as text, JSON, SARIF, Markdown and Mermaid.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
)

// SchemaV1 is the scan report schema identifier.
const SchemaV1 = "trustgate.report/v1"

// ToolInfo identifies the generating tool.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Summary aggregates scan counts.
type Summary struct {
	Workflows          int `json:"workflows"`
	Jobs               int `json:"jobs"`
	OIDCJobs           int `json:"oidc_jobs"`
	Roles              int `json:"roles"`
	OIDCReachableRoles int `json:"oidc_reachable_roles"`
	Findings           int `json:"findings"`
	NewFindings        int `json:"new_findings"`
	ExistingFindings   int `json:"existing_findings"`
	Critical           int `json:"critical"`
	High               int `json:"high"`
	Medium             int `json:"medium"`
	Low                int `json:"low"`
	Info               int `json:"info"`
	ReachabilityPaths  int `json:"reachability_paths"`
	AssumeRoleEdges    int `json:"assume_role_edges"`
	UnresolvedRoleRefs int `json:"unresolved_role_refs"`
}

// BaselineInfo describes how a scan compared against a baseline report.
type BaselineInfo struct {
	New           int `json:"new"`
	Existing      int `json:"existing"`
	BaselineTotal int `json:"baseline_total"`
}

// ChangedOnlyInfo describes a --changed-only scan: the git ref used, the
// changed/untracked files considered, and how many findings were dropped
// because their file was not in the changed set.
type ChangedOnlyInfo struct {
	Since           string   `json:"since"`
	Files           []string `json:"files"`
	DroppedFindings int      `json:"dropped_findings"`
}

// ScanReport is the stable JSON schema for a scan.
type ScanReport struct {
	Schema          string                 `json:"schema"`
	Tool            ToolInfo               `json:"tool"`
	GeneratedAt     string                 `json:"generated_at"`
	Repository      model.Repository       `json:"repository"`
	Summary         Summary                `json:"summary"`
	Findings        []checks.Finding       `json:"findings"`
	Roles           []graph.ResolvedRole   `json:"roles"`
	Reachability    []graph.ReachEdge      `json:"reachability"`
	AssumeEdges     []graph.AssumeEdge     `json:"assume_edges,omitempty"`
	UnresolvedRoles []graph.UnresolvedRole `json:"unresolved_roles,omitempty"`
	Warnings        []string               `json:"warnings,omitempty"`
	ContextUsed     bool                   `json:"context_used"`
	Baseline        *BaselineInfo          `json:"baseline,omitempty"`
	// Profile is the built-in policy profile applied to findings (permissive,
	// balanced, strict). Omitted for the default scan (no --profile).
	Profile string `json:"profile,omitempty"`
	// ChangedOnly is present when --changed-only filtered findings.
	ChangedOnly *ChangedOnlyInfo `json:"changed_only,omitempty"`
	// Model is the normalized model (workflows, roles, trust/policy documents,
	// provider facts). It is only embedded when explicitly requested (used by
	// `trustgate drift --baseline` for trust/policy comparison).
	Model *model.Model `json:"model,omitempty"`
}

// BuildOptions configures report construction.
type BuildOptions struct {
	Version     string
	GeneratedAt string
	Model       model.Model
	Graph       graph.Result
	Findings    []checks.Finding
	ContextUsed bool
	Warnings    []string
	Profile     string
	ChangedOnly *ChangedOnlyInfo
	EmbedModel  bool
}

// Build assembles a deterministic report from scan outputs.
func Build(opts BuildOptions) ScanReport {
	r := ScanReport{
		Schema:          SchemaV1,
		Tool:            ToolInfo{Name: "trustgate", Version: opts.Version},
		GeneratedAt:     opts.GeneratedAt,
		Repository:      opts.Model.Repository,
		Findings:        opts.Findings,
		Roles:           opts.Graph.Roles,
		Reachability:    opts.Graph.Reach,
		AssumeEdges:     opts.Graph.Assume,
		UnresolvedRoles: opts.Graph.Unresolved,
		ContextUsed:     opts.ContextUsed,
		Profile:         opts.Profile,
		ChangedOnly:     opts.ChangedOnly,
	}
	if opts.EmbedModel {
		m := opts.Model
		r.Model = &m
	}
	if r.Findings == nil {
		r.Findings = []checks.Finding{}
	}
	if r.Roles == nil {
		r.Roles = []graph.ResolvedRole{}
	}
	if r.Reachability == nil {
		r.Reachability = []graph.ReachEdge{}
	}
	s := Summary{
		Workflows:          len(opts.Model.Workflows),
		Roles:              len(opts.Model.Roles),
		Findings:           len(opts.Findings),
		NewFindings:        len(opts.Findings),
		ReachabilityPaths:  len(opts.Graph.Reach),
		AssumeRoleEdges:    len(opts.Graph.Assume),
		UnresolvedRoleRefs: len(opts.Graph.Unresolved),
	}
	for _, wf := range opts.Model.Workflows {
		for _, job := range wf.Jobs {
			s.Jobs++
			if len(job.OIDCUsage) > 0 {
				s.OIDCJobs++
			}
		}
	}
	for _, role := range opts.Graph.Roles {
		if role.OIDCReachable {
			s.OIDCReachableRoles++
		}
	}
	for _, f := range opts.Findings {
		switch f.Severity {
		case "critical":
			s.Critical++
		case "high":
			s.High++
		case "medium":
			s.Medium++
		case "low":
			s.Low++
		case "info":
			s.Info++
		}
	}
	r.Summary = s

	warnings := append([]string{}, opts.Warnings...)
	warnings = append(warnings, opts.Model.Warnings...)
	warnings = append(warnings, opts.Graph.Warnings...)
	seen := map[string]bool{}
	for _, w := range warnings {
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		r.Warnings = append(r.Warnings, w)
	}
	sort.Strings(r.Warnings)
	return r
}

// RenderJSON renders the report as indented JSON.
func RenderJSON(r ScanReport) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderText renders a terminal-friendly report.
func RenderText(r ScanReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "TrustGate %s — CI-to-cloud identity trust audit\n", r.Tool.Version)
	fmt.Fprintf(&b, "Repository: %s", r.Repository.FullName())
	if r.Repository.DefaultBranch != "" {
		fmt.Fprintf(&b, " (default branch: %s)", r.Repository.DefaultBranch)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "Generated: %s\n", r.GeneratedAt)
	ctx := "not provided"
	if r.ContextUsed {
		ctx = "provided"
	}
	fmt.Fprintf(&b, "Context: %s\n", ctx)
	if r.Profile != "" {
		fmt.Fprintf(&b, "Profile: %s\n", r.Profile)
	}
	if r.ChangedOnly != nil {
		fmt.Fprintf(&b, "Changed-only: since=%s files=%d dropped_findings=%d\n", nonEmpty(r.ChangedOnly.Since, "(working tree)"), len(r.ChangedOnly.Files), r.ChangedOnly.DroppedFindings)
	}
	fmt.Fprintf(&b, "Summary: workflows=%d jobs=%d oidc_jobs=%d roles=%d oidc_reachable_roles=%d reachability_paths=%d findings=%d new=%d existing=%d (critical=%d high=%d medium=%d low=%d)\n",
		r.Summary.Workflows, r.Summary.Jobs, r.Summary.OIDCJobs, r.Summary.Roles, r.Summary.OIDCReachableRoles,
		r.Summary.ReachabilityPaths, r.Summary.Findings, r.Summary.NewFindings, r.Summary.ExistingFindings,
		r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low)
	if r.Baseline != nil {
		fmt.Fprintf(&b, "Baseline: applied (baseline findings=%d, new=%d, existing=%d; existing findings do not fail the scan)\n",
			r.Baseline.BaselineTotal, r.Baseline.New, r.Baseline.Existing)
	}
	b.WriteString("\n")
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
	} else {
		b.WriteString("Findings:\n")
		for _, f := range r.Findings {
			status := ""
			switch {
			case f.Baseline:
				status = "[BASELINE] "
			case f.Status == "new":
				status = "[NEW] "
			}
			fmt.Fprintf(&b, "  [%s] %s%s  %s\n", strings.ToUpper(f.Severity), status, f.ID, f.Title)
			fmt.Fprintf(&b, "    %s\n", f.Message)
			if len(f.Path) > 0 {
				fmt.Fprintf(&b, "    Path: %s\n", strings.Join(f.Path, " -> "))
			}
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "    Evidence: %s\n", ev)
			}
			fmt.Fprintf(&b, "    Recommendation: %s\n", f.Recommendation)
			b.WriteString("\n")
		}
	}
	if len(r.UnresolvedRoles) > 0 {
		b.WriteString("Unresolved role references (not found in parsed IAM):\n")
		for _, u := range r.UnresolvedRoles {
			fmt.Fprintf(&b, "  %s#%s -> %s\n", u.Workflow, u.Job, u.RoleARN)
		}
		b.WriteString("\n")
	}
	if len(r.Warnings) > 0 {
		b.WriteString("Warnings:\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "  - %s\n", w)
		}
	}
	return b.String()
}

// RenderMarkdown renders a report suitable for a pull request comment or artifact.
func RenderMarkdown(r ScanReport) string {
	var b strings.Builder
	b.WriteString("# TrustGate report\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("**No findings.**\n\n")
	} else {
		fmt.Fprintf(&b, "**%d finding(s):** %d critical, %d high, %d medium, %d low (%d new, %d existing in baseline)\n\n",
			r.Summary.Findings, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low,
			r.Summary.NewFindings, r.Summary.ExistingFindings)
	}
	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Repository | `%s` |\n", r.Repository.FullName())
	fmt.Fprintf(&b, "| Default branch | `%s` |\n", nonEmpty(r.Repository.DefaultBranch, "main"))
	fmt.Fprintf(&b, "| Generated | `%s` |\n", r.GeneratedAt)
	fmt.Fprintf(&b, "| Tool | `trustgate %s` |\n", r.Tool.Version)
	if r.Profile != "" {
		fmt.Fprintf(&b, "| Policy profile | `%s` |\n", r.Profile)
	}
	if r.ChangedOnly != nil {
		fmt.Fprintf(&b, "| Changed-only | since `%s`; %d changed file(s); %d finding(s) dropped |\n", nonEmpty(r.ChangedOnly.Since, "working tree"), len(r.ChangedOnly.Files), r.ChangedOnly.DroppedFindings)
	}
	fmt.Fprintf(&b, "| Workflows / jobs | %d / %d |\n", r.Summary.Workflows, r.Summary.Jobs)
	fmt.Fprintf(&b, "| OIDC jobs / reachable roles | %d / %d |\n", r.Summary.OIDCJobs, r.Summary.OIDCReachableRoles)
	fmt.Fprintf(&b, "| Roles parsed | %d |\n", r.Summary.Roles)
	fmt.Fprintf(&b, "| Context evidence | %s |\n\n", map[bool]string{true: "provided", false: "not provided"}[r.ContextUsed])

	if len(r.Findings) > 0 {
		b.WriteString("## Findings\n\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "### %s — %s (`%s`)\n\n", strings.ToUpper(f.Severity), f.Title, f.ID)
			if f.Baseline {
				b.WriteString("_Existing in baseline (does not fail the scan)._\n\n")
			} else if f.Status == "new" {
				b.WriteString("_New finding (not present in baseline)._\n\n")
			}
			fmt.Fprintf(&b, "%s\n\n", f.Message)
			if len(f.Path) > 0 {
				fmt.Fprintf(&b, "**Path:** `%s`\n\n", strings.Join(f.Path, "` → `"))
			}
			if len(f.Evidence) > 0 {
				b.WriteString("**Evidence:**\n\n")
				for _, ev := range f.Evidence {
					fmt.Fprintf(&b, "- %s\n", ev)
				}
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "**Recommendation:** %s\n\n", f.Recommendation)
		}
	}

	b.WriteString("## Roles\n\n")
	if len(r.Roles) == 0 {
		b.WriteString("No IAM roles parsed.\n\n")
	} else {
		b.WriteString("| Role | Account | OIDC reachable | Source |\n|---|---|---|---|\n")
		for _, role := range r.Roles {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | `%s` |\n", role.ARN, nonEmpty(role.Account, "unknown"), yesNo(role.OIDCReachable), role.Source)
		}
		b.WriteString("\n")
	}

	if len(r.Reachability) > 0 {
		b.WriteString("## Reachability paths\n\n")
		for _, re := range r.Reachability {
			var subs []string
			for _, s := range re.Subjects {
				subs = append(subs, s.Pattern+" ("+s.Event+")")
			}
			fmt.Fprintf(&b, "- `%s` job `%s` (%s) → `%s` via trust statement #%d; subject(s): `%s`; audience `%s`\n",
				re.Workflow, re.Job, re.Step, re.RoleARN, re.StatementIndex+1, strings.Join(subs, "`, `"), re.Audience)
		}
		b.WriteString("\n")
	}

	if len(r.UnresolvedRoles) > 0 {
		b.WriteString("## Unresolved role references\n\n")
		for _, u := range r.UnresolvedRoles {
			fmt.Fprintf(&b, "- `%s` job `%s`: workflow assumes `%s`, which was not found in parsed Terraform/CloudFormation\n", u.Workflow, u.Job, u.RoleARN)
		}
		b.WriteString("\n")
	}
	if len(r.Warnings) > 0 {
		b.WriteString("## Warnings\n\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "- %s\n", w)
		}
		b.WriteString("\n")
	}
	b.WriteString("---\n\nGenerated offline by TrustGate. No cloud credentials or network calls were used. Findings are static identity-reachability leads; verify account context and IAM semantics before changing production policies.\n")
	return b.String()
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
