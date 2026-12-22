// Package graph joins workflows, OIDC subject claims, role trust policies and
// permission policies into a reachability graph. It performs no network or file I/O.
package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/oidc"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

// Node is one graph vertex.
type Node struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// Edge is one directed graph edge.
type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
}

// Graph is a serializable directed graph.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// ResolvedRole is a role with its resolved account and ARN.
type ResolvedRole struct {
	Name          string `json:"name"`
	Account       string `json:"account,omitempty"`
	ARN           string `json:"arn"`
	Source        string `json:"source"`
	OIDCReachable bool   `json:"oidc_reachable"`
	AssumableByCI bool   `json:"assumable_by_ci"`
}

// MatchedSubject identifies a job subject pattern and event that matched a trust statement.
type MatchedSubject struct {
	Pattern string `json:"pattern"`
	Event   string `json:"event"`
}

// ReachEdge is a proven path from a workflow job to a role through a trust statement.
type ReachEdge struct {
	Workflow       string           `json:"workflow"`
	Job            string           `json:"job"`
	Step           string           `json:"step,omitempty"`
	RoleIndex      int              `json:"-"`
	RoleName       string           `json:"role_name"`
	RoleARN        string           `json:"role_arn"`
	RoleAccount    string           `json:"role_account,omitempty"`
	StatementIndex int              `json:"statement_index"`
	Subjects       []MatchedSubject `json:"subjects"`
	Audience       string           `json:"audience"`
	Environment    string           `json:"environment,omitempty"`
}

// AssumeEdge is a role -> role sts:AssumeRole path allowed by the target trust
// policy and the source role's identity policy.
type AssumeEdge struct {
	FromIndex      int    `json:"-"`
	ToIndex        int    `json:"-"`
	FromARN        string `json:"from_arn"`
	ToARN          string `json:"to_arn"`
	FromName       string `json:"from_name"`
	ToName         string `json:"to_name"`
	StatementIndex int    `json:"statement_index"`
	Evidence       string `json:"evidence"`
	CrossAccount   bool   `json:"cross_account"`
}

// UnresolvedRole is a workflow role-to-assume ARN not matched by any parsed IAM role.
type UnresolvedRole struct {
	Workflow string `json:"workflow"`
	Job      string `json:"job"`
	Step     string `json:"step,omitempty"`
	RoleARN  string `json:"role_arn"`
}

// Result is the complete graph analysis output.
type Result struct {
	Graph        Graph            `json:"graph"`
	Roles        []ResolvedRole   `json:"roles"`
	Reach        []ReachEdge      `json:"reachability"`
	Assume       []AssumeEdge     `json:"assume_edges,omitempty"`
	Unresolved   []UnresolvedRole `json:"unresolved_roles,omitempty"`
	Warnings     []string         `json:"warnings,omitempty"`
	RoleARNs     []string         `json:"-"` // parallel to model.Roles
	RoleAccounts []string         `json:"-"` // parallel to model.Roles
}

type edgeKey struct{ from, to, label string }

// Build computes reachability, role chains and the serializable graph.
func Build(m model.Model, ctx *scancontext.Context) Result {
	roles := make([]model.Role, len(m.Roles))
	copy(roles, m.Roles)
	accounts := make([]string, len(roles))

	// 1. Context-provided accounts, then OIDC provider accounts from trust policies.
	for i := range roles {
		if ctx != nil {
			if a := ctx.RoleAccount(roles[i].Name); a != "" {
				accounts[i] = a
			}
		}
		if accounts[i] != "" {
			continue
		}
		var found []string
		for _, st := range roles[i].Trust.Statement {
			if a := oidc.ProviderAccountForStatement(st); a != "" {
				if !containsString(found, a) {
					found = append(found, a)
				}
			}
		}
		sort.Strings(found)
		if len(found) > 0 {
			accounts[i] = found[0]
		}
	}
	for i := range roles {
		roles[i].Account = accounts[i]
	}

	defaultBranch := m.Repository.DefaultBranch
	if ctx != nil && ctx.DefaultBranch != "" {
		defaultBranch = ctx.DefaultBranch
	}
	if defaultBranch == "" {
		defaultBranch = "main"
	}

	repo := m.Repository
	result := Result{}
	warnings := append([]string(nil), m.Warnings...)

	// Role lookup by name.
	roleIndexesByName := map[string][]int{}
	for i := range roles {
		roleIndexesByName[roles[i].Name] = append(roleIndexesByName[roles[i].Name], i)
	}

	// 2. Workflow job subject reachability.
	reachSeen := map[string]bool{}
	for wi := range m.Workflows {
		wf := m.Workflows[wi]
		warnings = append(warnings, wf.Warnings...)
		for ji := range wf.Jobs {
			job := wf.Jobs[ji]
			for _, assumption := range job.OIDCUsage {
				acct, roleName, ok := oidc.ParseRoleARN(assumption.RoleARN)
				if !ok {
					warnings = append(warnings, fmt.Sprintf("job %s in %s: role ARN %q could not be parsed", job.ID, wf.Path, assumption.RoleARN))
					continue
				}
				if !job.OIDCWrite {
					// Without id-token: write the job cannot obtain a token; recorded as a warning in the parser.
					continue
				}
				// A role assumption from a called reusable workflow carries the
				// callee job's environment (if any); otherwise inherit the caller job's.
				effEnv := assumption.Environment
				if effEnv == "" {
					effEnv = job.Environment
				}
				jobForSubjects := job
				jobForSubjects.Environment = effEnv
				subjects := oidc.JobSubjects(repo, wf.Triggers, jobForSubjects, defaultBranch)
				if len(subjects) == 0 {
					warnings = append(warnings, fmt.Sprintf("job %s in %s assumes a role but no OIDC subject could be derived from its triggers", job.ID, wf.Path))
					continue
				}
				idx := matchRole(roles, accounts, roleIndexesByName[roleName], acct)
				if idx < 0 {
					result.Unresolved = append(result.Unresolved, UnresolvedRole{
						Workflow: wf.Path, Job: job.ID, Step: assumption.Step, RoleARN: assumption.RoleARN,
					})
					continue
				}
				if accounts[idx] == "" {
					accounts[idx] = acct
					roles[idx].Account = acct
				}
				audience := assumption.Audience
				if audience == "" {
					audience = oidc.DefaultAudience
				}
				for stmtIdx, st := range roles[idx].Trust.Statement {
					var matched []MatchedSubject
					seenSub := map[string]bool{}
					for _, sub := range subjects {
						if !oidc.StatementMatchesJob(st, sub.Pattern, audience) {
							continue
						}
						key := sub.Event + "|" + sub.Pattern
						if seenSub[key] {
							continue
						}
						seenSub[key] = true
						matched = append(matched, MatchedSubject{Pattern: sub.Pattern, Event: sub.Event})
					}
					if len(matched) == 0 {
						continue
					}
					sort.Slice(matched, func(a, b int) bool {
						if matched[a].Event != matched[b].Event {
							return matched[a].Event < matched[b].Event
						}
						return matched[a].Pattern < matched[b].Pattern
					})
					key := fmt.Sprintf("%s|%s|%d|%d|%s|%s|%s|%s|%s", wf.Path, job.ID, idx, stmtIdx, assumption.Step, audience, effEnv, assumption.SourceWorkflow, assumption.SourceJob)
					if reachSeen[key] {
						continue
					}
					reachSeen[key] = true
					result.Reach = append(result.Reach, ReachEdge{
						Workflow: wf.Path, Job: job.ID, Step: assumption.Step,
						RoleIndex: idx, RoleName: roles[idx].Name, RoleARN: roleARN(roles[idx], accounts[idx]), RoleAccount: accounts[idx],
						StatementIndex: stmtIdx, Subjects: matched, Audience: audience, Environment: effEnv,
					})
				}
			}
		}
	}
	sort.Slice(result.Reach, func(i, j int) bool {
		a, b := result.Reach[i], result.Reach[j]
		if a.Workflow != b.Workflow {
			return a.Workflow < b.Workflow
		}
		if a.Job != b.Job {
			return a.Job < b.Job
		}
		if a.RoleARN != b.RoleARN {
			return a.RoleARN < b.RoleARN
		}
		if a.StatementIndex != b.StatementIndex {
			return a.StatementIndex < b.StatementIndex
		}
		return a.Step < b.Step
	})
	sort.Slice(result.Unresolved, func(i, j int) bool {
		a, b := result.Unresolved[i], result.Unresolved[j]
		if a.Workflow != b.Workflow {
			return a.Workflow < b.Workflow
		}
		if a.Job != b.Job {
			return a.Job < b.Job
		}
		return a.RoleARN < b.RoleARN
	})
	// Deduplicate unresolved roles.
	result.Unresolved = dedupeUnresolved(result.Unresolved)

	// 3. Role chaining edges.
	for to := range roles {
		toARN := roleARN(roles[to], accounts[to])
		for stmtIdx, st := range roles[to].Trust.Statement {
			if !st.IsAllow() || !oidc.StatementAllowsAction(st, "sts:AssumeRole") {
				continue
			}
			for from := range roles {
				if from == to {
					continue
				}
				fromARN := roleARN(roles[from], accounts[from])
				if !trustAllowsPrincipal(st, fromARN, accounts[from], roles[from].Name) {
					continue
				}
				allowed, evidence := policyAllowsAssume(&roles[from], toARN, accounts[to])
				if !allowed {
					continue
				}
				cross := accounts[from] != "" && accounts[to] != "" && accounts[from] != accounts[to]
				result.Assume = append(result.Assume, AssumeEdge{
					FromIndex: from, ToIndex: to, FromARN: fromARN, ToARN: toARN,
					FromName: roles[from].Name, ToName: roles[to].Name,
					StatementIndex: stmtIdx, Evidence: evidence, CrossAccount: cross,
				})
			}
		}
	}
	sort.Slice(result.Assume, func(i, j int) bool {
		a, b := result.Assume[i], result.Assume[j]
		if a.FromARN != b.FromARN {
			return a.FromARN < b.FromARN
		}
		if a.ToARN != b.ToARN {
			return a.ToARN < b.ToARN
		}
		return a.StatementIndex < b.StatementIndex
	})

	// 4. Resolved roles.
	reachable := map[int]bool{}
	for _, r := range result.Reach {
		reachable[r.RoleIndex] = true
	}
	for i := range roles {
		result.RoleARNs = append(result.RoleARNs, roleARN(roles[i], accounts[i]))
		result.RoleAccounts = append(result.RoleAccounts, accounts[i])
		result.Roles = append(result.Roles, ResolvedRole{
			Name: roles[i].Name, Account: accounts[i], ARN: roleARN(roles[i], accounts[i]),
			Source: roles[i].Source, OIDCReachable: reachable[i], AssumableByCI: reachable[i],
		})
	}
	sort.Slice(result.Roles, func(i, j int) bool {
		if result.Roles[i].ARN != result.Roles[j].ARN {
			return result.Roles[i].ARN < result.Roles[j].ARN
		}
		return result.Roles[i].Source < result.Roles[j].Source
	})

	// 5. Serialize graph.
	result.Graph = buildSerializableGraph(m, roles, accounts, result, defaultBranch)
	result.Warnings = dedupeStrings(warnings)
	return result
}

func roleARN(r model.Role, account string) string {
	if account == "" {
		return "arn:aws:iam::<unknown-account>:role/" + r.Name
	}
	return "arn:aws:iam::" + account + ":role/" + r.Name
}

func matchRole(roles []model.Role, accounts []string, candidates []int, workflowAccount string) int {
	if len(candidates) == 0 {
		return -1
	}
	// Prefer exact account match.
	for _, idx := range candidates {
		if accounts[idx] != "" && accounts[idx] == workflowAccount {
			return idx
		}
	}
	// A single role with an unknown account adopts the workflow ARN's account.
	if len(candidates) == 1 {
		idx := candidates[0]
		if accounts[idx] == "" || accounts[idx] == workflowAccount {
			return idx
		}
	}
	return -1
}

func trustAllowsPrincipal(st model.Statement, srcARN, srcAccount, srcName string) bool {
	if st.Principal.Wildcard {
		return true
	}
	for _, p := range st.Principal.AWS {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "*" || p == srcARN {
			return true
		}
		if srcAccount != "" && (p == "arn:aws:iam::"+srcAccount+":root" || p == srcAccount) {
			return true
		}
		if srcAccount == "" {
			if acct, name, ok := oidc.ParseRoleARN(p); ok && name == srcName && acct != "" {
				return true
			}
		}
		if strings.ContainsAny(p, "*?") && oidc.GlobMatch(p, srcARN, false) {
			return true
		}
	}
	return false
}

func policyAllowsAssume(role *model.Role, targetARN, targetAccount string) (bool, string) {
	for _, att := range role.Policies {
		name := att.Name
		if name == "" {
			name = att.ARN
		}
		if att.Kind == "managed" && (strings.HasSuffix(att.ARN, "/AdministratorAccess") || name == "AdministratorAccess") {
			return true, fmt.Sprintf("managed policy %s allows all actions on all resources, including sts:AssumeRole on %s", name, targetARN)
		}
		if att.Document == nil {
			continue
		}
		for _, st := range att.Document.Statement {
			if !st.IsAllow() || !statementAllowsAssumeAction(st) {
				continue
			}
			for _, res := range st.Resource {
				if resourceMatchesRole(res, targetARN, targetAccount) {
					return true, fmt.Sprintf("policy %q (%s) allows sts:AssumeRole on %s", name, att.Source, res)
				}
			}
		}
	}
	return false, ""
}

func statementAllowsAssumeAction(st model.Statement) bool {
	for _, a := range st.Action {
		if oidc.ActionMatches(a, "sts:AssumeRole") {
			return true
		}
	}
	return false
}

func resourceMatchesRole(pattern, targetARN, targetAccount string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if oidc.GlobMatch(pattern, targetARN, false) {
		return true
	}
	if targetAccount == "" {
		// Unknown account placeholder: only "*" style patterns can be confirmed.
		if pattern == "*" || pattern == "arn:aws:iam::*:role/*" {
			return true
		}
	}
	return false
}

func buildSerializableGraph(m model.Model, roles []model.Role, accounts []string, res Result, defaultBranch string) Graph {
	nodes := map[string]Node{}
	edges := map[edgeKey]bool{}
	addNode := func(n Node) { nodes[n.ID] = n }
	addEdge := func(from, to, label string) {
		edges[edgeKey{from, to, label}] = true
	}

	repoID := "repo:" + m.Repository.FullName()
	addNode(Node{ID: repoID, Type: "repository", Label: m.Repository.FullName()})

	// Workflows and jobs.
	for _, wf := range m.Workflows {
		wfID := "workflow:" + wf.Path
		label := wf.Path
		if wf.Name != "" {
			label = wf.Name + " (" + wf.Path + ")"
		}
		addNode(Node{ID: wfID, Type: "workflow", Label: label})
		addEdge(repoID, wfID, "contains")
		for _, job := range wf.Jobs {
			jobID := "job:" + wf.Path + "#" + job.ID
			addNode(Node{ID: jobID, Type: "job", Label: wf.Path + "#" + job.ID})
			addEdge(wfID, jobID, "job")
			if job.OIDCWrite || len(job.OIDCUsage) > 0 {
				for _, sub := range jobSubjectPatterns(m.Repository, wf.Triggers, job, defaultBranch) {
					subjID := "subject:" + sub.Pattern
					addNode(Node{ID: subjID, Type: "subject", Label: sub.Pattern})
					addEdge(jobID, subjID, "can obtain ("+sub.Event+")")
				}
			}
		}
	}

	// Roles and policies.
	for i := range roles {
		arn := roleARN(roles[i], accounts[i])
		roleID := "role:" + arn
		addNode(Node{ID: roleID, Type: "role", Label: arn})
		for pi, att := range roles[i].Policies {
			polID := fmt.Sprintf("policy:%d:%d", i, pi)
			name := att.Name
			if name == "" {
				name = att.ARN
			}
			if name == "" {
				name = fmt.Sprintf("policy-%d", pi+1)
			}
			addNode(Node{ID: polID, Type: "policy", Label: name})
			addEdge(roleID, polID, "attached")
		}
	}

	// Trust reachability edges.
	for _, r := range res.Reach {
		roleID := "role:" + r.RoleARN
		for _, sub := range r.Subjects {
			subjID := "subject:" + sub.Pattern
			addNode(Node{ID: subjID, Type: "subject", Label: sub.Pattern})
			addEdge(subjID, roleID, fmt.Sprintf("trust statement #%d (%s)", r.StatementIndex+1, sub.Event))
		}
	}

	// Assume-role edges.
	for _, a := range res.Assume {
		addEdge("role:"+a.FromARN, "role:"+a.ToARN, "sts:AssumeRole")
	}

	g := Graph{}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool {
		if g.Nodes[i].Type != g.Nodes[j].Type {
			return g.Nodes[i].Type < g.Nodes[j].Type
		}
		return g.Nodes[i].ID < g.Nodes[j].ID
	})
	for k := range edges {
		g.Edges = append(g.Edges, Edge{From: k.from, To: k.to, Label: k.label})
	}
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].To != g.Edges[j].To {
			return g.Edges[i].To < g.Edges[j].To
		}
		return g.Edges[i].Label < g.Edges[j].Label
	})
	return g
}

// jobSubjectPatterns returns the union of subject patterns a job may obtain,
// accounting for per-assumption environments from called reusable workflows.
func jobSubjectPatterns(repo model.Repository, triggers []model.Trigger, job model.Job, defaultBranch string) []oidc.SubjectPattern {
	if len(job.OIDCUsage) == 0 {
		return oidc.JobSubjects(repo, triggers, job, defaultBranch)
	}
	seen := map[string]bool{}
	var out []oidc.SubjectPattern
	for _, a := range job.OIDCUsage {
		env := a.Environment
		if env == "" {
			env = job.Environment
		}
		j := job
		j.Environment = env
		for _, sub := range oidc.JobSubjects(repo, triggers, j, defaultBranch) {
			key := sub.Event + "|" + sub.Pattern
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, sub)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Event != out[j].Event {
			return out[i].Event < out[j].Event
		}
		return out[i].Pattern < out[j].Pattern
	})
	return out
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func dedupeUnresolved(in []UnresolvedRole) []UnresolvedRole {
	seen := map[string]bool{}
	var out []UnresolvedRole
	for _, u := range in {
		key := u.Workflow + "|" + u.Job + "|" + u.RoleARN
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, u)
	}
	return out
}
