package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/oidc"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

type analyzer struct {
	m        model.Model
	ctx      *scancontext.Context
	res      graph.Result
	reachIdx map[int]bool
	findings []Finding
}

// Analyze runs TG-001 through TG-013 and returns deterministically sorted findings.
func Analyze(m model.Model, res graph.Result, ctx *scancontext.Context) []Finding {
	a := &analyzer{m: m, ctx: ctx, res: res, reachIdx: map[int]bool{}}
	for _, r := range res.Reach {
		a.reachIdx[r.RoleIndex] = true
	}
	a.checkWildcardSubject()
	a.checkAudience()
	a.checkForkPR()
	a.checkUnusedIDToken()
	a.checkOverbroadPolicies()
	a.checkRoleChaining()
	a.checkCrossAccount()
	a.checkUnprotectedEnvironment()
	a.checkStaleBranch()
	a.checkAdminPolicy()
	a.checkGCPWorkloadIdentity()
	a.checkAzureFederatedCredentials()
	a.checkFederatedPRReachability()
	sortFindings(a.findings)
	return a.findings
}

func newID(ruleID, key string) string {
	sum := sha256.Sum256([]byte(ruleID + "|" + key))
	return ruleID + "-" + hex.EncodeToString(sum[:])[:8]
}

func (a *analyzer) roleARN(i int) string {
	if i < len(a.res.RoleARNs) {
		return a.res.RoleARNs[i]
	}
	return a.m.Roles[i].ARN()
}

func (a *analyzer) roleAccount(i int) string {
	if i < len(a.res.RoleAccounts) {
		return a.res.RoleAccounts[i]
	}
	if a.ctx != nil {
		return a.ctx.RoleAccount(a.m.Roles[i].Name)
	}
	return ""
}

func (a *analyzer) add(ruleID, severity, key, message string, f Finding) {
	rule, _ := RuleByID(ruleID)
	f.ID = newID(ruleID, key)
	f.RuleID = ruleID
	f.Title = rule.Title
	f.Severity = severity
	f.Key = key
	f.Message = message
	if f.Recommendation == "" {
		f.Recommendation = rule.Recommendation
	}
	if len(f.Tags) == 0 {
		f.Tags = rule.Tags
	}
	a.findings = append(a.findings, f)
}

func (a *analyzer) repoLabel() string { return "repo:" + a.m.Repository.FullName() }

func (a *analyzer) statementLabel(st model.Statement, idx int) string {
	label := fmt.Sprintf("trust statement #%d", idx+1)
	if st.Sid != "" {
		label += " (Sid " + st.Sid + ")"
	}
	return label
}

// TG-001: wildcard or unconstrained subject.
func (a *analyzer) checkWildcardSubject() {
	for i, role := range a.m.Roles {
		arn := a.roleARN(i)
		for si, st := range role.Trust.Statement {
			if !oidc.TargetsGitHubWebIdentity(st) {
				continue
			}
			wc := oidc.SubjectConstraint(st)
			if !wc.Any() && !st.Principal.Wildcard {
				continue
			}
			key := arn + "|stmt:" + fmt.Sprint(si)
			var msg string
			var evidence []string
			switch {
			case wc.Unconstrained && st.Principal.Wildcard:
				msg = fmt.Sprintf("role %s trust %s has Principal \"*\" and no sub condition; any GitHub OIDC subject can assume it", arn, a.statementLabel(st, si))
				evidence = append(evidence, "Principal: \"*\"", "no positive sub condition")
			case wc.Unconstrained:
				msg = fmt.Sprintf("role %s trust %s has no sub condition; any GitHub OIDC subject can assume it", arn, a.statementLabel(st, si))
				evidence = append(evidence, "no positive sub condition")
			case st.Principal.Wildcard:
				msg = fmt.Sprintf("role %s trust %s uses Principal \"*\" with a wildcard or unconstrained subject setup", arn, a.statementLabel(st, si))
				evidence = append(evidence, "Principal: \"*\"")
			default:
				msg = fmt.Sprintf("role %s trust %s allows wildcard sub value(s): %s", arn, a.statementLabel(st, si), strings.Join(wc.Values, ", "))
			}
			for _, c := range oidc.PositiveClaimConditions(st, "sub") {
				evidence = append(evidence, fmt.Sprintf("%s %s = %s", c.RawOperator, c.Key, c.Value))
			}
			if len(oidc.PositiveClaimConditions(st, "sub")) == 0 {
				evidence = append(evidence, "no sub condition")
			}
			evidence = appendUnique(evidence, "role source: "+role.Source)
			a.add("TG-001", "high", key, msg, Finding{
				Role: role.Name, RoleARN: arn, Evidence: evidence,
				Path: []string{a.repoLabel(), "role:" + arn, a.statementLabel(st, si)},
			})
		}
	}
}

// TG-002: missing or misconfigured audience.
func (a *analyzer) checkAudience() {
	for i, role := range a.m.Roles {
		arn := a.roleARN(i)
		for si, st := range role.Trust.Statement {
			if !oidc.TargetsGitHubWebIdentity(st) {
				continue
			}
			allowed, hasCondition, wildcard := oidc.AudienceAllowed(st, oidc.DefaultAudience)
			key := arn + "|stmt:" + fmt.Sprint(si)
			positive := oidc.PositiveClaimConditions(st, "aud")
			var conds []string
			for _, c := range positive {
				conds = append(conds, fmt.Sprintf("%s %s = %s", c.RawOperator, c.Key, c.Value))
			}
			switch {
			case !hasCondition:
				a.add("TG-002", "medium", key,
					fmt.Sprintf("role %s trust %s does not constrain the aud claim", arn, a.statementLabel(st, si)), Finding{
						Role: role.Name, RoleARN: arn,
						Evidence: append([]string{"no positive aud condition"}, "role source: "+role.Source),
						Path:     []string{a.repoLabel(), "role:" + arn, a.statementLabel(st, si)},
					})
			case wildcard:
				a.add("TG-002", "medium", key,
					fmt.Sprintf("role %s trust %s uses a wildcard audience: %s", arn, a.statementLabel(st, si), strings.Join(conds, "; ")), Finding{
						Role: role.Name, RoleARN: arn, Evidence: append(conds, "role source: "+role.Source),
						Path: []string{a.repoLabel(), "role:" + arn, a.statementLabel(st, si)},
					})
			case !allowed:
				// A custom audience is acceptable when a reachable job for this statement uses it.
				customOK := false
				for _, r := range a.res.Reach {
					if r.RoleIndex == i && r.StatementIndex == si && r.Audience != oidc.DefaultAudience {
						if ok, _, _ := oidc.AudienceAllowed(st, r.Audience); ok {
							customOK = true
							break
						}
					}
				}
				if customOK {
					continue
				}
				a.add("TG-002", "medium", key,
					fmt.Sprintf("role %s trust %s audience condition (%s) does not allow sts.amazonaws.com", arn, a.statementLabel(st, si), strings.Join(conds, "; ")), Finding{
						Role: role.Name, RoleARN: arn,
						Evidence: append(append(conds, "configure-aws-credentials requests audience sts.amazonaws.com by default"), "role source: "+role.Source),
						Path:     []string{a.repoLabel(), "role:" + arn, a.statementLabel(st, si)},
					})
			}
		}
	}
}

// TG-003: fork pull request exposure.
func (a *analyzer) checkForkPR() {
	for wi, wf := range a.m.Workflows {
		prEvents := map[string]bool{}
		for _, tr := range wf.Triggers {
			if tr.Event == "pull_request" || tr.Event == "pull_request_target" {
				prEvents[tr.Event] = true
			}
		}
		if len(prEvents) == 0 {
			continue
		}
		for _, job := range wf.Jobs {
			if !job.OIDCWrite || len(job.OIDCUsage) == 0 {
				continue
			}
			_ = wi
			for _, r := range a.res.Reach {
				if r.Workflow != wf.Path || r.Job != job.ID {
					continue
				}
				var prSubjects []graph.MatchedSubject
				hasTarget := false
				hasPR := false
				for _, sub := range r.Subjects {
					if sub.Event == "pull_request_target" {
						prSubjects = append(prSubjects, sub)
						hasTarget = true
					} else if sub.Event == "pull_request" {
						prSubjects = append(prSubjects, sub)
						hasPR = true
					}
				}
				if len(prSubjects) == 0 {
					continue
				}
				severity := "high"
				if hasTarget {
					severity = "critical"
				}
				eventLabel := "pull_request"
				if hasTarget {
					eventLabel = "pull_request_target"
				} else if hasPR {
					eventLabel = "pull_request"
				}
				key := wf.Path + "|" + job.ID + "|" + r.RoleARN + "|stmt:" + fmt.Sprint(r.StatementIndex)
				msg := fmt.Sprintf("%s job %s in %s can obtain a subject that role %s trusts (%s)", eventLabel, job.ID, wf.Path, r.RoleARN, r.Subjects[0].Pattern)
				var evidence []string
				evidence = append(evidence, "trigger: "+eventLabel)
				for _, s := range prSubjects {
					evidence = append(evidence, "matched subject: "+s.Pattern+" ("+s.Event+")")
				}
				evidence = append(evidence, "audience: "+r.Audience, "role: "+r.RoleARN, fmt.Sprintf("trust statement #%d", r.StatementIndex+1))
				path := []string{
					a.repoLabel(),
					"workflow:" + wf.Path,
					"job:" + job.ID,
					"subject:" + prSubjects[0].Pattern + " (" + eventLabel + ")",
					"role:" + fmt.Sprintf("%s (trust statement #%d)", r.RoleARN, r.StatementIndex+1),
				}
				a.add("TG-003", severity, key, msg, Finding{
					Role: r.RoleName, RoleARN: r.RoleARN, Workflow: wf.Path, Job: job.ID,
					Evidence: evidence, Path: path,
					Recommendation: "Do not combine pull_request_target with OIDC role assumption. Remove pull_request subjects from the trust policy and use protected branches/environments for deployment roles.",
				})
			}
		}
	}
}

// TG-004: id-token: write without OIDC usage.
func (a *analyzer) checkUnusedIDToken() {
	for _, wf := range a.m.Workflows {
		for _, job := range wf.Jobs {
			if !job.OIDCWrite || len(job.OIDCUsage) > 0 || len(job.CloudLogins) > 0 || job.Uses != "" || job.UsesIDTokenOutsideCloud() {
				continue
			}
			key := wf.Path + "|" + job.ID
			msg := fmt.Sprintf("job %s in %s grants id-token: write but has no OIDC role-assumption step", job.ID, wf.Path)
			evidence := []string{"permissions.id-token: write", fmt.Sprintf("steps: %d", len(job.Steps))}
			a.add("TG-004", "low", key, msg, Finding{
				Workflow: wf.Path, Job: job.ID, Evidence: evidence,
				Path:           []string{a.repoLabel(), "workflow:" + wf.Path, "job:" + job.ID, "permissions: id-token=write"},
				Recommendation: "Remove id-token: write or move it to the job that uses it; grant only the permissions the job needs (for example contents: read).",
			})
		}
	}
}

var knownBroadManaged = map[string]string{
	"PowerUserAccess": "allows all actions except IAM and Organizations management",
	"IAMFullAccess":   "allows all IAM actions on all resources",
}

func exactWildcard(list model.StringList) bool {
	for _, v := range list {
		if strings.TrimSpace(v) == "*" {
			return true
		}
	}
	return false
}

func wildcardValues(list model.StringList) []string {
	var out []string
	for _, v := range list {
		if strings.ContainsAny(v, "*?") {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// TG-005: over-broad role policies.
func (a *analyzer) checkOverbroadPolicies() {
	for i, role := range a.m.Roles {
		arn := a.roleARN(i)
		for pi, att := range role.Policies {
			name := att.Name
			if name == "" {
				name = att.ARN
			}
			if att.Kind == "managed" {
				if att.Name == "AdministratorAccess" {
					continue // TG-010
				}
				if desc, ok := knownBroadManaged[att.Name]; ok {
					key := fmt.Sprintf("%s|policy:%d|managed:%s", arn, pi, att.Name)
					a.add("TG-005", "medium", key,
						fmt.Sprintf("role %s attaches broad managed policy %s (%s)", arn, att.Name, desc), Finding{
							Role: role.Name, RoleARN: arn,
							Evidence: []string{"managed policy: " + att.ARN, "source: " + att.Source},
							Path:     []string{a.repoLabel(), "role:" + arn, "policy:" + att.Name},
						})
				}
				continue
			}
			if att.Document == nil {
				continue
			}
			for si, st := range att.Document.Statement {
				if !st.IsAllow() || len(st.Action) == 0 {
					continue
				}
				actionWc := wildcardValues(st.Action)
				resourceWc := wildcardValues(st.Resource)
				if len(actionWc) == 0 && len(resourceWc) == 0 {
					continue
				}
				// Full admin statements are reported once under TG-010.
				if exactWildcard(st.Action) && exactWildcard(st.Resource) {
					continue
				}
				severity := "medium"
				if exactWildcard(st.Action) && len(resourceWc) > 0 {
					severity = "high"
				}
				key := fmt.Sprintf("%s|policy:%d|stmt:%d", arn, pi, si)
				msg := fmt.Sprintf("role %s policy %q allows wildcard actions %s on resources %s", arn, name, strings.Join(actionWc, ", "), strings.Join(resourceWc, ", "))
				if len(actionWc) == 0 {
					msg = fmt.Sprintf("role %s policy %q allows actions %s on resource wildcard(s) %s", arn, name, strings.Join(st.Action, ", "), strings.Join(resourceWc, ", "))
				} else if len(resourceWc) == 0 {
					msg = fmt.Sprintf("role %s policy %q allows wildcard actions %s on resources %s", arn, name, strings.Join(actionWc, ", "), strings.Join(st.Resource, ", "))
				}
				evidence := []string{"policy: " + name, "actions: " + strings.Join(st.Action, ", "), "resources: " + strings.Join(st.Resource, ", ")}
				if st.Sid != "" {
					evidence = append(evidence, "Sid: "+st.Sid)
				}
				a.add("TG-005", severity, key, msg, Finding{
					Role: role.Name, RoleARN: arn, Evidence: evidence,
					Path: []string{a.repoLabel(), "role:" + arn, "policy:" + name, fmt.Sprintf("statement #%d", si+1)},
				})
			}
		}
	}
}

func roleIsAdmin(role model.Role) bool {
	for _, att := range role.Policies {
		if att.Kind == "managed" && (att.Name == "AdministratorAccess" || strings.HasSuffix(att.ARN, "/AdministratorAccess")) {
			return true
		}
		if att.Document != nil {
			for _, st := range att.Document.Statement {
				if st.IsAllow() && exactWildcard(st.Action) && exactWildcard(st.Resource) {
					return true
				}
			}
		}
	}
	return false
}

// TG-006: role chaining from CI-reachable roles.
func (a *analyzer) checkRoleChaining() {
	adj := map[int][]graph.AssumeEdge{}
	for _, e := range a.res.Assume {
		adj[e.FromIndex] = append(adj[e.FromIndex], e)
	}
	for k := range adj {
		sort.Slice(adj[k], func(i, j int) bool {
			if adj[k][i].ToARN != adj[k][j].ToARN {
				return adj[k][i].ToARN < adj[k][j].ToARN
			}
			return adj[k][i].StatementIndex < adj[k][j].StatementIndex
		})
	}
	type chain struct {
		key   string
		edges []graph.AssumeEdge
	}
	chains := map[string]chain{}
	var starts []int
	for idx := range a.reachIdx {
		starts = append(starts, idx)
	}
	sort.Ints(starts)
	var dfs func(start, cur int, visited map[int]bool, path []graph.AssumeEdge)
	dfs = func(start, cur int, visited map[int]bool, path []graph.AssumeEdge) {
		if len(chains) >= 100 {
			return
		}
		for _, e := range adj[cur] {
			if visited[e.ToIndex] {
				continue
			}
			newPath := append(append([]graph.AssumeEdge(nil), path...), e)
			var arns []string
			for _, pe := range newPath {
				arns = append(arns, pe.FromARN)
			}
			arns = append(arns, newPath[len(newPath)-1].ToARN)
			key := strings.Join(arns, " -> ")
			if _, exists := chains[key]; !exists {
				chains[key] = chain{key: key, edges: newPath}
			}
			visited[e.ToIndex] = true
			dfs(start, e.ToIndex, visited, newPath)
			delete(visited, e.ToIndex)
		}
	}
	_ = starts
	for _, start := range starts {
		visited := map[int]bool{start: true}
		dfs(start, start, visited, nil)
	}
	var keys []string
	for k := range chains {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := chains[k]
		startIdx := a.indexByARN(c.edges[0].FromARN)
		last := c.edges[len(c.edges)-1]
		endIdx := a.indexByARN(last.ToARN)
		severity := "high"
		adminNote := ""
		if endIdx >= 0 && roleIsAdmin(a.m.Roles[endIdx]) {
			severity = "critical"
			adminNote = " (reaches an administrator role)"
		}
		msg := fmt.Sprintf("CI-reachable role %s can assume %s through %d role chain step(s)%s", c.edges[0].FromARN, last.ToARN, len(c.edges), adminNote)
		var evidence []string
		for _, e := range c.edges {
			evidence = append(evidence, fmt.Sprintf("trust statement #%d of %s permits %s; %s", e.StatementIndex+1, e.ToARN, e.FromARN, e.Evidence))
		}
		var path []string
		path = append(path, a.repoLabel())
		if startIdx >= 0 {
			for _, r := range a.res.Reach {
				if r.RoleIndex == startIdx {
					path = append(path, "workflow:"+r.Workflow, "job:"+r.Job, "subject:"+r.Subjects[0].Pattern, "role:"+r.RoleARN)
					break
				}
			}
		}
		for _, e := range c.edges {
			path = append(path, "assume:"+e.FromARN+" -> "+e.ToARN+" (trust statement #"+fmt.Sprint(e.StatementIndex+1)+")")
		}
		a.add("TG-006", severity, k, msg, Finding{
			Role: last.ToName, RoleARN: last.ToARN, Evidence: evidence, Path: path,
		})
	}
}

func (a *analyzer) indexByARN(arn string) int {
	for i := range a.res.RoleARNs {
		if a.res.RoleARNs[i] == arn {
			return i
		}
	}
	return -1
}

// TG-007: cross-account trust.
func (a *analyzer) checkCrossAccount() {
	for i, role := range a.m.Roles {
		arn := a.roleARN(i)
		roleAccount := a.roleAccount(i)
		if roleAccount == "" {
			continue
		}
		for si, st := range role.Trust.Statement {
			if !st.IsAllow() {
				continue
			}
			accts := oidc.PrincipalAccounts(st.Principal)
			var external []string
			for _, acct := range accts {
				if acct != roleAccount {
					external = append(external, acct)
				}
			}
			if len(external) == 0 {
				continue
			}
			var evidence []string
			for _, p := range append(append([]string{}, st.Principal.AWS...), st.Principal.Federated...) {
				if acct := oidc.AccountFromARN(p); acct != "" && acct != roleAccount {
					evidence = append(evidence, "principal: "+p)
				}
			}
			evidence = append(evidence, "role account: "+roleAccount, "role source: "+role.Source)
			key := arn + "|stmt:" + fmt.Sprint(si)
			msg := fmt.Sprintf("role %s (%s) trust %s allows principal(s) in external account(s) %s", arn, roleAccount, a.statementLabel(st, si), strings.Join(external, ", "))
			a.add("TG-007", "medium", key, msg, Finding{
				Role: role.Name, RoleARN: arn, Evidence: evidence,
				Path: []string{a.repoLabel(), "role:" + arn, a.statementLabel(st, si)},
			})
		}
	}
}

// TG-008: unprotected environment.
func (a *analyzer) checkUnprotectedEnvironment() {
	if a.ctx == nil || !a.ctx.EnvironmentsCollected {
		return
	}
	for _, r := range a.res.Reach {
		envName := r.Environment
		if envName == "" {
			for _, sub := range r.Subjects {
				if kind, val, ok := oidc.SplitSubject(a.m.Repository, sub.Pattern); ok && kind == "environment" {
					envName = val
					break
				}
			}
		}
		if envName == "" {
			continue
		}
		info, ok := a.ctx.Environments[envName]
		if !ok || info.Protected {
			continue
		}
		key := r.RoleARN + "|env:" + envName + "|" + r.Workflow + "|" + r.Job
		msg := fmt.Sprintf("role %s can be assumed by job %s in %s through environment %q, which context reports as unprotected", r.RoleARN, r.Job, r.Workflow, envName)
		evidence := []string{
			"environment: " + envName,
			"context: no protection rules or deployment branch policy",
			"role: " + r.RoleARN,
			fmt.Sprintf("trust statement #%d", r.StatementIndex+1),
		}
		path := []string{
			a.repoLabel(), "workflow:" + r.Workflow, "job:" + r.Job,
			"environment:" + envName, "role:" + r.RoleARN,
		}
		a.add("TG-008", "high", key, msg, Finding{
			Role: r.RoleName, RoleARN: r.RoleARN, Workflow: r.Workflow, Job: r.Job,
			Evidence: evidence, Path: path,
			Recommendation: "Add required reviewers and a deployment branch policy to the environment, or stop trusting environment subjects from an unprotected environment.",
		})
	}
}

// TG-009: stale branch trust.
func (a *analyzer) checkStaleBranch() {
	if a.ctx == nil || !a.ctx.BranchesCollected {
		return
	}
	branches := append([]string(nil), a.ctx.Branches...)
	known := map[string]bool{}
	for _, b := range branches {
		known[b] = true
	}
	prefix := "repo:" + a.m.Repository.FullName() + ":ref:refs/heads/"
	for i, role := range a.m.Roles {
		arn := a.roleARN(i)
		for si, st := range role.Trust.Statement {
			if !st.IsAllow() {
				continue
			}
			for _, c := range oidc.PositiveClaimConditions(st, "sub") {
				if !strings.HasPrefix(c.Value, prefix) {
					continue
				}
				branch := strings.TrimPrefix(c.Value, prefix)
				exists := false
				if strings.ContainsAny(branch, "*?") {
					for _, b := range branches {
						if oidc.GlobMatch(branch, b, c.IgnoreCase) {
							exists = true
							break
						}
					}
				} else if c.IgnoreCase {
					for _, b := range branches {
						if strings.EqualFold(b, branch) {
							exists = true
							break
						}
					}
				} else {
					exists = known[branch]
				}
				if exists {
					continue
				}
				key := arn + "|stmt:" + fmt.Sprint(si) + "|branch:" + branch
				msg := fmt.Sprintf("role %s trust %s allows branch %q, which is not among the %d known branch(es) for %s", arn, a.statementLabel(st, si), branch, len(branches), a.m.Repository.FullName())
				evidence := []string{"sub: " + c.Value, "known branches: " + strings.Join(limitList(branches, 12), ", ")}
				if len(branches) > 12 {
					evidence = append(evidence, fmt.Sprintf("(%d more branches)", len(branches)-12))
				}
				a.add("TG-009", "low", key, msg, Finding{
					Role: role.Name, RoleARN: arn, Evidence: evidence,
					Path:           []string{a.repoLabel(), "role:" + arn, a.statementLabel(st, si), "branch:" + branch + " (not found)"},
					Recommendation: "Remove or update the stale branch subject in the trust policy.",
				})
			}
		}
	}
}

// TG-010: administrator policy attachment.
func (a *analyzer) checkAdminPolicy() {
	for i, role := range a.m.Roles {
		arn := a.roleARN(i)
		reachable := a.reachIdx[i]
		severity := "high"
		if reachable {
			severity = "critical"
		}
		var basePath []string
		if reachable {
			for _, r := range a.res.Reach {
				if r.RoleIndex == i {
					basePath = []string{a.repoLabel(), "workflow:" + r.Workflow, "job:" + r.Job, "subject:" + r.Subjects[0].Pattern, "role:" + arn}
					break
				}
			}
		}
		if len(basePath) == 0 {
			basePath = []string{a.repoLabel(), "role:" + arn}
		}
		reachNote := ""
		if reachable {
			reachNote = " (OIDC-reachable from a workflow)"
		}
		for pi, att := range role.Policies {
			name := att.Name
			if name == "" {
				name = att.ARN
			}
			key := arn + "|policy:" + fmt.Sprint(pi)
			if att.Kind == "managed" && (att.Name == "AdministratorAccess" || strings.HasSuffix(att.ARN, "/AdministratorAccess")) {
				msg := fmt.Sprintf("role %s has AdministratorAccess attached%s", arn, reachNote)
				a.add("TG-010", severity, key, msg, Finding{
					Role: role.Name, RoleARN: arn,
					Evidence: []string{"managed policy: " + att.ARN, "source: " + att.Source},
					Path:     append(append([]string{}, basePath...), "policy:"+att.Name),
				})
				continue
			}
			if att.Document == nil {
				continue
			}
			for si, st := range att.Document.Statement {
				if !st.IsAllow() || !exactWildcard(st.Action) || !exactWildcard(st.Resource) {
					continue
				}
				stmtKey := fmt.Sprintf("%s|stmt:%d", key, si)
				msg := fmt.Sprintf("role %s policy %q allows all actions on all resources%s", arn, name, reachNote)
				evidence := []string{"policy: " + name, "Action: *", "Resource: *", "source: " + att.Source}
				a.add("TG-010", severity, stmtKey, msg, Finding{
					Role: role.Name, RoleARN: arn, Evidence: evidence,
					Path: append(append([]string{}, basePath...), "policy:"+name, fmt.Sprintf("statement #%d", si+1)),
				})
			}
		}
	}
}

func sortFindings(fs []Finding) {
	sort.Slice(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.RoleARN != b.RoleARN {
			return a.RoleARN < b.RoleARN
		}
		if a.Workflow != b.Workflow {
			return a.Workflow < b.Workflow
		}
		if a.Job != b.Job {
			return a.Job < b.Job
		}
		return a.ID < b.ID
	})
}

func appendUnique(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

func limitList(list []string, n int) []string {
	if len(list) <= n {
		return append([]string(nil), list...)
	}
	return append([]string(nil), list[:n]...)
}
