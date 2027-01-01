// Package fix generates least-privilege trust policy suggestions and workflow
// permission guidance. It never edits files.
package fix

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/oidc"
)

// SubjectFix is a reachable OIDC subject that should be trusted exactly.
type SubjectFix struct {
	Pattern   string   `json:"pattern"`
	Event     string   `json:"event"`
	Audience  string   `json:"audience"`
	Workflows []string `json:"workflows"`
	Wildcard  bool     `json:"wildcard"`
}

// RoleFix contains the current and suggested trust policy for one role.
type RoleFix struct {
	Role            string               `json:"role"`
	RoleARN         string               `json:"role_arn"`
	ProviderARN     string               `json:"provider_arn,omitempty"`
	Subjects        []SubjectFix         `json:"subjects"`
	CurrentPolicy   model.PolicyDocument `json:"current_policy"`
	SuggestedPolicy model.PolicyDocument `json:"suggested_policy"`
	Diff            string               `json:"diff"`
	Notes           []string             `json:"notes,omitempty"`
}

// WorkflowFix is workflow permission guidance.
type WorkflowFix struct {
	Workflow          string   `json:"workflow"`
	TopLevelIDToken   bool     `json:"top_level_id_token_write"`
	OIDCJobs          []string `json:"oidc_jobs"`
	UnusedIDTokenJobs []string `json:"unused_id_token_jobs,omitempty"`
}

// Plan is the full fix output.
type Plan struct {
	Roles     []RoleFix     `json:"roles"`
	Workflows []WorkflowFix `json:"workflows"`
	Notes     []string      `json:"notes,omitempty"`
}

// Generate builds least-privilege suggestions from the analyzed model and graph.
func Generate(m model.Model, res graph.Result) Plan {
	var plan Plan
	roleSubjects := map[int]map[string]*SubjectFix{}
	for _, r := range res.Reach {
		if roleSubjects[r.RoleIndex] == nil {
			roleSubjects[r.RoleIndex] = map[string]*SubjectFix{}
		}
		for _, sub := range r.Subjects {
			key := sub.Pattern + "|" + r.Audience
			sf := roleSubjects[r.RoleIndex][key]
			if sf == nil {
				sf = &SubjectFix{
					Pattern: sub.Pattern, Event: sub.Event, Audience: r.Audience,
					Wildcard: strings.ContainsAny(sub.Pattern, "*?"),
				}
				roleSubjects[r.RoleIndex][key] = sf
			}
			sf.Workflows = appendUniqueString(sf.Workflows, r.Workflow+"#"+r.Job)
		}
	}

	indexes := make([]int, 0, len(roleSubjects))
	for idx := range roleSubjects {
		indexes = append(indexes, idx)
	}
	sort.Ints(indexes)
	for _, idx := range indexes {
		role := m.Roles[idx]
		arn := res.RoleARNs[idx]
		provider := ""
		for _, st := range role.Trust.Statement {
			if ids := oidc.GitHubProviderIdentifiers(st); len(ids) > 0 {
				provider = ids[0]
				break
			}
		}
		if provider == "" {
			account := res.RoleAccounts[idx]
			if account == "" {
				account = "<account>"
			}
			provider = "arn:aws:iam::" + account + ":oidc-provider/" + oidc.GitHubProviderHost
		}

		var subjects []SubjectFix
		for _, sf := range roleSubjects[idx] {
			sort.Strings(sf.Workflows)
			subjects = append(subjects, *sf)
		}
		sort.Slice(subjects, func(i, j int) bool {
			if subjects[i].Audience != subjects[j].Audience {
				return subjects[i].Audience < subjects[j].Audience
			}
			return subjects[i].Pattern < subjects[j].Pattern
		})

		suggested := model.PolicyDocument{Version: role.Trust.Version, Statement: nil}
		if suggested.Version == "" {
			suggested.Version = "2012-10-17"
		}
		// Preserve non-GitHub statements (for example service principals in the same trust policy).
		for _, st := range role.Trust.Statement {
			if !oidc.TargetsGitHubWebIdentity(st) {
				suggested.Statement = append(suggested.Statement, st)
			}
		}
		var notes []string
		for n, sf := range subjects {
			stmt := model.Statement{
				Sid:    fmt.Sprintf("TrustGateScoped%d", n+1),
				Effect: "Allow",
				Principal: model.Principal{
					Federated: model.StringList{provider},
				},
				Action: model.StringList{"sts:AssumeRoleWithWebIdentity"},
				Condition: map[string]map[string]model.StringList{
					"StringEquals": {
						"token.actions.githubusercontent.com:aud": model.StringList{sf.Audience},
					},
				},
			}
			subKey := "token.actions.githubusercontent.com:sub"
			if sf.Wildcard {
				stmt.Condition["StringLike"] = map[string]model.StringList{subKey: {sf.Pattern}}
				notes = append(notes, fmt.Sprintf("subject %q contains a wildcard derived from workflow triggers; narrow triggers or supply branch context to get an exact StringEquals subject", sf.Pattern))
			} else {
				stmt.Condition["StringEquals"][subKey] = model.StringList{sf.Pattern}
			}
			suggested.Statement = append(suggested.Statement, stmt)
		}
		if len(suggested.Statement) == 0 {
			// Unreachable trust policies are not given subject statements.
			notes = append(notes, "no reachable workflow subject; no OIDC trust statement suggested")
		}
		if role.TrustError != "" {
			notes = append(notes, "current trust policy could not be parsed: "+role.TrustError)
		}
		if strings.Contains(provider, "<unknown-account>") || strings.Contains(provider, "<account>") {
			notes = append(notes, "role account could not be determined from context, provider ARN or workflow; fill in the account in the suggested policy")
		}

		oldJSON := string(role.Trust.MarshalJSONIndent())
		newJSON := string(suggested.MarshalJSONIndent())
		diff := unifiedDiff("trust-policy (current)", "trust-policy (suggested)", oldJSON, newJSON)
		if diff == "" {
			diff = "(no change: current trust policy already matches the suggested statements)"
		}
		plan.Roles = append(plan.Roles, RoleFix{
			Role: role.Name, RoleARN: arn, ProviderARN: provider, Subjects: subjects,
			CurrentPolicy: role.Trust, SuggestedPolicy: suggested, Diff: diff, Notes: uniqueStrings(notes),
		})
	}

	for _, wf := range m.Workflows {
		fix := WorkflowFix{Workflow: wf.Path, TopLevelIDToken: wf.Permissions.IDTokenWrite()}
		for _, job := range wf.Jobs {
			if len(job.OIDCUsage) > 0 {
				fix.OIDCJobs = append(fix.OIDCJobs, job.ID)
			} else if job.OIDCWrite && job.Uses == "" && len(job.CloudLogins) == 0 && !job.UsesIDTokenOutsideCloud() {
				fix.UnusedIDTokenJobs = append(fix.UnusedIDTokenJobs, job.ID)
			}
		}
		sort.Strings(fix.OIDCJobs)
		sort.Strings(fix.UnusedIDTokenJobs)
		if len(fix.OIDCJobs) > 0 || len(fix.UnusedIDTokenJobs) > 0 || fix.TopLevelIDToken {
			plan.Workflows = append(plan.Workflows, fix)
		}
	}
	sort.Slice(plan.Workflows, func(i, j int) bool { return plan.Workflows[i].Workflow < plan.Workflows[j].Workflow })
	if len(plan.Roles) == 0 {
		plan.Notes = append(plan.Notes, "no role was proven reachable from a workflow; no trust-policy diff generated")
	}
	return plan
}

// Markdown renders the fix plan as a reviewable Markdown document.
func Markdown(plan Plan) string {
	var b strings.Builder
	b.WriteString("# TrustGate least-privilege suggestions\n\n")
	b.WriteString("These are review suggestions, not automatic edits. Run `trustgate scan` before and after applying changes in a pull request.\n\n")
	if len(plan.Notes) > 0 {
		b.WriteString("## Notes\n\n")
		for _, n := range plan.Notes {
			b.WriteString("- " + n + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("## Trust policy diffs\n\n")
	if len(plan.Roles) == 0 {
		b.WriteString("No reachable role trust policies to change.\n\n")
	}
	for _, rf := range plan.Roles {
		b.WriteString("### `" + rf.RoleARN + "`\n\n")
		if len(rf.Subjects) > 0 {
			b.WriteString("Reachable OIDC subjects:\n\n")
			for _, sf := range rf.Subjects {
				wild := ""
				if sf.Wildcard {
					wild = " (wildcard)"
				}
				b.WriteString(fmt.Sprintf("- `%s` — event `%s`, audience `%s`, jobs `%s`%s\n", sf.Pattern, sf.Event, sf.Audience, strings.Join(sf.Workflows, ", "), wild))
			}
			b.WriteString("\n")
		}
		for _, n := range rf.Notes {
			b.WriteString("- Note: " + n + "\n")
		}
		if len(rf.Notes) > 0 {
			b.WriteString("\n")
		}
		b.WriteString("```diff\n")
		b.WriteString(strings.TrimRight(rf.Diff, "\n"))
		b.WriteString("\n```\n\n")
	}
	b.WriteString("## Workflow permissions\n\n")
	if len(plan.Workflows) == 0 {
		b.WriteString("No OIDC workflow permission changes suggested.\n")
	}
	for _, wf := range plan.Workflows {
		b.WriteString("### `" + wf.Workflow + "`\n\n")
		if wf.TopLevelIDToken {
			b.WriteString("- Remove `id-token: write` from the top-level `permissions` block and grant it only to the OIDC jobs below.\n")
		}
		if len(wf.OIDCJobs) > 0 {
			b.WriteString("- Grant `id-token: write` at job level for: " + codeList(wf.OIDCJobs) + "\n")
			b.WriteString("\n```yaml\njobs:\n")
			for _, j := range wf.OIDCJobs {
				b.WriteString("  " + j + ":\n    permissions:\n      id-token: write\n      contents: read   # keep only the scopes this job needs\n")
			}
			b.WriteString("```\n\n")
		}
		if len(wf.UnusedIDTokenJobs) > 0 {
			b.WriteString("- Remove `id-token: write` from jobs without an OIDC step: " + codeList(wf.UnusedIDTokenJobs) + "\n\n")
		}
	}
	return b.String()
}

// JSON renders the plan as indented JSON.
func JSON(plan Plan) ([]byte, error) {
	return json.MarshalIndent(plan, "", "  ")
}

func appendUniqueString(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

func uniqueStrings(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range list {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func codeList(items []string) string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = "`" + it + "`"
	}
	return strings.Join(out, ", ")
}
