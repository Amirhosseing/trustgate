// Package github parses GitHub Actions workflow files into normalized model facts.
package github

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/oidc"
	"gopkg.in/yaml.v3"
)

const (
	actionConfigureAWSCredentials = "aws-actions/configure-aws-credentials"
	defaultAudience               = "sts.amazonaws.com"
)

var roleARNInTextRe = regexp.MustCompile(`arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@/_-]+`)

// ParseDir parses every workflow directly under <root>/.github/workflows.
// It returns workflows sorted by path plus non-fatal warnings.
func ParseDir(root string) ([]model.Workflow, []string, error) {
	dir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var workflows []model.Workflow
	var warnings []string
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		full := filepath.Join(dir, name)
		if info, err := os.Stat(full); err == nil && info.Size() > 1<<20 {
			warnings = append(warnings, fmt.Sprintf("workflow .github/workflows/%s exceeds 1 MiB and was skipped", name))
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return nil, nil, err
		}
		rel := filepath.ToSlash(filepath.Join(".github", "workflows", name))
		wf, err := ParseFile(rel, data)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("workflow %s: %v", rel, err))
			continue
		}
		workflows = append(workflows, wf)
	}
	resolveReusableWorkflows(workflows)
	return workflows, warnings, nil
}

// ParseFile parses one workflow file. path is used for reporting only.
func ParseFile(path string, data []byte) (model.Workflow, error) {
	root, err := decodeYAML(data)
	if err != nil {
		return model.Workflow{}, err
	}
	m, ok := root.(map[string]any)
	if !ok {
		return model.Workflow{}, fmt.Errorf("workflow root is not a mapping")
	}
	wf := model.Workflow{Path: path}
	if name, ok := m["name"].(string); ok {
		wf.Name = name
	}
	wf.Triggers = parseTriggers(m["on"])
	wf.Permissions = parsePermissions(m["permissions"])

	jobsMap, _ := m["jobs"].(map[string]any)
	jobIDs := make([]string, 0, len(jobsMap))
	for id := range jobsMap {
		jobIDs = append(jobIDs, id)
	}
	sort.Strings(jobIDs)
	for _, id := range jobIDs {
		jm, ok := jobsMap[id].(map[string]any)
		if !ok {
			wf.Warnings = append(wf.Warnings, fmt.Sprintf("job %s: definition is not a mapping", id))
			continue
		}
		job := model.Job{ID: id, Workflow: path}
		if v, ok := jm["name"].(string); ok {
			job.Name = v
		}
		if v, ok := jm["if"].(string); ok {
			job.If = v
		}
		if v, ok := jm["uses"].(string); ok {
			job.Uses = v
		}
		job.Environment = parseEnvironment(jm["environment"])
		job.Permissions = parsePermissions(jm["permissions"])
		if !job.Permissions.Explicit {
			job.Permissions = wf.Permissions
		}
		job.Steps = parseSteps(jm["steps"])
		job.OIDCWrite = job.Permissions.IDTokenWrite()
		if job.Uses != "" {
			wf.Warnings = append(wf.Warnings, unresolvedReusableWarning(id, job.Uses))
		} else {
			assumptions, warnings := detectOIDCAssumptions(job.Steps)
			job.OIDCUsage = assumptions
			job.CloudLogins = detectCloudLogins(job.Steps)
			for _, w := range warnings {
				wf.Warnings = append(wf.Warnings, fmt.Sprintf("job %s: %s", id, w))
			}
			if len(assumptions) > 0 && !job.OIDCWrite {
				wf.Warnings = append(wf.Warnings, fmt.Sprintf("job %s assumes a role but does not grant id-token: write", id))
			}
		}
		wf.Jobs = append(wf.Jobs, job)
	}
	if len(wf.Triggers) == 0 {
		wf.Warnings = append(wf.Warnings, "no recognized 'on' triggers")
	}
	return wf, nil
}

func decodeYAML(data []byte) (any, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, fmt.Errorf("empty YAML document")
	}
	budget := 200000
	return nodeToAny(doc.Content[0], &budget, 0), nil
}

const maxYAMLDepth = 64

// nodeToAny converts a yaml.Node without coercing keys such as "on" to booleans.
// aliasBudget bounds alias expansion and depth guards recursive/self-referential
// aliases, so a crafted workflow cannot exhaust memory or stack during conversion.
func nodeToAny(n *yaml.Node, budget *int, depth int) any {
	if n == nil || depth > maxYAMLDepth || *budget <= 0 {
		return nil
	}
	*budget--
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil
		}
		return nodeToAny(n.Content[0], budget, depth+1)
	case yaml.AliasNode:
		return nodeToAny(n.Alias, budget, depth+1)
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := scalarValue(n.Content[i])
			if key == "<<" {
				// YAML merge key: merge mapping(s) first.
				merged := nodeToAny(n.Content[i+1], budget, depth+1)
				switch m := merged.(type) {
				case map[string]any:
					for k, v := range m {
						if _, exists := out[k]; !exists {
							out[k] = v
						}
					}
				case []any:
					for _, item := range m {
						if mm, ok := item.(map[string]any); ok {
							for k, v := range mm {
								if _, exists := out[k]; !exists {
									out[k] = v
								}
							}
						}
					}
				}
				continue
			}
			out[key] = nodeToAny(n.Content[i+1], budget, depth+1)
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			out = append(out, nodeToAny(c, budget, depth+1))
		}
		return out
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return nil
		}
		return n.Value
	default:
		return nil
	}
}

func scalarValue(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return scalarValue(n.Alias)
	}
	return n.Value
}

func parseTriggers(v any) []model.Trigger {
	var triggers []model.Trigger
	add := func(tr model.Trigger) {
		if tr.Event == "" {
			return
		}
		for _, existing := range triggers {
			if existing.Event == tr.Event {
				return
			}
		}
		triggers = append(triggers, tr)
	}
	switch t := v.(type) {
	case string:
		add(model.Trigger{Event: t})
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok {
				add(model.Trigger{Event: s})
			}
		}
	case map[string]any:
		events := make([]string, 0, len(t))
		for ev := range t {
			events = append(events, ev)
		}
		sort.Strings(events)
		for _, ev := range events {
			tr := model.Trigger{Event: ev}
			if cfg, ok := t[ev].(map[string]any); ok {
				tr.Branches = stringSlice(cfg["branches"])
				tr.Tags = stringSlice(cfg["tags"])
				tr.Types = stringSlice(cfg["types"])
			}
			add(tr)
		}
	}
	return triggers
}

func parseEnvironment(v any) string {
	switch e := v.(type) {
	case string:
		return e
	case map[string]any:
		if name, ok := e["name"].(string); ok {
			return name
		}
	}
	return ""
}

func parsePermissions(v any) model.Permissions {
	switch p := v.(type) {
	case string:
		return model.Permissions{All: strings.ToLower(p), Explicit: true}
	case map[string]any:
		scopes := map[string]string{}
		for k, val := range p {
			if s, ok := val.(string); ok {
				scopes[strings.ToLower(k)] = strings.ToLower(s)
			}
		}
		return model.Permissions{Scopes: scopes, Explicit: true}
	default:
		return model.Permissions{}
	}
}

func parseSteps(v any) []model.Step {
	items, _ := v.([]any)
	var steps []model.Step
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		st := model.Step{
			With: stringMap(m["with"]),
			Env:  stringMap(m["env"]),
		}
		st.Name, _ = m["name"].(string)
		st.Uses, _ = m["uses"].(string)
		st.Run, _ = m["run"].(string)
		steps = append(steps, st)
	}
	return steps
}

func stringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok {
			out[k] = s
		}
	}
	return out
}

func stringSlice(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func detectOIDCAssumptions(steps []model.Step) ([]model.OIDCAssumption, []string) {
	var out []model.OIDCAssumption
	var warnings []string
	seen := map[string]bool{}
	add := func(a model.OIDCAssumption) {
		key := a.Step + "|" + a.RoleARN + "|" + a.Audience
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, a)
	}
	for i, st := range steps {
		stepLabel := st.Name
		if stepLabel == "" {
			stepLabel = fmt.Sprintf("step-%d", i+1)
		}
		action := actionName(st.Uses)
		roleARN := ""
		audience := defaultAudience
		if action == actionConfigureAWSCredentials || st.With["role-to-assume"] != "" {
			roleARN = strings.TrimSpace(st.With["role-to-assume"])
			if roleARN == "" {
				roleARN = strings.TrimSpace(st.Env["AWS_ROLE_ARN"])
			}
			if a := strings.TrimSpace(st.With["audience"]); a != "" {
				audience = a
			}
		} else if strings.Contains(strings.ToLower(st.Run), "assume-role-with-web-identity") {
			roleARN = findRoleARN(st)
			if aud := audienceFromRun(st.Run); aud != "" {
				audience = aud
			}
		}
		if roleARN == "" && action != actionConfigureAWSCredentials {
			continue
		}
		if roleARN == "" {
			warnings = append(warnings, fmt.Sprintf("step %q runs %s without a role-to-assume input", stepLabel, action))
			continue
		}
		if strings.Contains(roleARN, "${{") || strings.Contains(roleARN, "$(") {
			warnings = append(warnings, fmt.Sprintf("step %q role-to-assume %q is not a literal ARN and cannot be evaluated offline", stepLabel, roleARN))
			continue
		}
		if _, _, ok := oidc.ParseRoleARN(roleARN); !ok {
			warnings = append(warnings, fmt.Sprintf("step %q role-to-assume %q is not an AWS role ARN", stepLabel, roleARN))
			continue
		}
		if strings.Contains(audience, "${{") {
			audience = defaultAudience
		}
		add(model.OIDCAssumption{
			Step:     stepLabel,
			Uses:     st.Uses,
			RoleARN:  roleARN,
			Audience: audience,
			Provider: "github",
		})
	}
	return out, warnings
}

// detectCloudLogins finds steps that exchange a GitHub OIDC token with GCP
// Workload Identity Federation or Azure federated credentials. Only the
// provider kind and target hint are recorded; no network or credentials are
// involved.
func detectCloudLogins(steps []model.Step) []model.CloudLogin {
	var out []model.CloudLogin
	seen := map[string]bool{}
	add := func(c model.CloudLogin) {
		key := c.Provider + "|" + c.Step + "|" + c.Target
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, c)
	}
	for i, st := range steps {
		stepLabel := st.Name
		if stepLabel == "" {
			stepLabel = fmt.Sprintf("step-%d", i+1)
		}
		action := actionName(st.Uses)
		switch {
		case action == "google-github-actions/auth":
			target := strings.TrimSpace(st.With["workload_identity_provider"])
			if target == "" {
				target = strings.TrimSpace(st.With["service_account"])
			}
			add(model.CloudLogin{Provider: "gcp", Step: stepLabel, Uses: st.Uses, Target: target})
		case action == "azure/login":
			add(model.CloudLogin{Provider: "azure", Step: stepLabel, Uses: st.Uses, Target: strings.TrimSpace(st.With["client-id"])})
		}
	}
	return out
}

func actionName(uses string) string {
	uses = strings.TrimSpace(uses)
	if uses == "" {
		return ""
	}
	if i := strings.Index(uses, "@"); i >= 0 {
		uses = uses[:i]
	}
	return strings.ToLower(uses)
}

func findRoleARN(st model.Step) string {
	for _, key := range []string{"AWS_ROLE_ARN", "ROLE_ARN", "ROLE", "ROLE_TO_ASSUME", "AWS_ROLE_TO_ASSUME"} {
		if v := strings.TrimSpace(st.Env[key]); v != "" && !strings.Contains(v, "$") {
			if _, _, ok := oidc.ParseRoleARN(v); ok {
				return v
			}
		}
	}
	if m := roleARNInTextRe.FindString(st.Run); m != "" {
		return m
	}
	return ""
}

var audienceFlagRe = regexp.MustCompile(`--audience(?:=|\s+)([A-Za-z0-9._:/-]+)`)

func audienceFromRun(run string) string {
	if m := audienceFlagRe.FindStringSubmatch(run); m != nil {
		return m[1]
	}
	return ""
}

func unresolvedReusableWarning(jobID, uses string) string {
	return fmt.Sprintf("job %s calls reusable workflow %q; OIDC usage inside the callee is not resolved", jobID, uses)
}

const maxReusableWorkflowDepth = 10

type reusableResolver struct {
	workflows []model.Workflow // snapshot before any caller jobs are mutated
	byPath    map[string]int
}

// resolveReusableWorkflows expands same-repository reusable workflow calls
// (./.github/workflows/x.yml and $/.github/workflows/x.yml) so OIDC role
// assumptions inside callee jobs are reachable from the calling job's triggers.
// Cross-repository callees are left unresolved with a warning.
func resolveReusableWorkflows(workflows []model.Workflow) {
	if len(workflows) == 0 {
		return
	}
	snapshot := make([]model.Workflow, len(workflows))
	for i := range workflows {
		snapshot[i] = workflows[i]
		snapshot[i].Warnings = append([]string(nil), workflows[i].Warnings...)
		snapshot[i].Jobs = append([]model.Job(nil), workflows[i].Jobs...)
		for j := range snapshot[i].Jobs {
			snapshot[i].Jobs[j].OIDCUsage = append([]model.OIDCAssumption(nil), workflows[i].Jobs[j].OIDCUsage...)
			snapshot[i].Jobs[j].CloudLogins = append([]model.CloudLogin(nil), workflows[i].Jobs[j].CloudLogins...)
		}
	}
	r := &reusableResolver{workflows: snapshot, byPath: map[string]int{}}
	for i, wf := range snapshot {
		r.byPath[wf.Path] = i
	}

	for wi := range workflows {
		wf := &workflows[wi]
		// Remove the parser's generic unresolved-callee warning; resolution
		// below either resolves the call or records a precise warning.
		var keptWarnings []string
		usesJobs := map[string]string{}
		for _, job := range wf.Jobs {
			if job.Uses != "" {
				usesJobs[job.ID] = job.Uses
			}
		}
		for _, w := range wf.Warnings {
			skip := false
			for id, uses := range usesJobs {
				if w == unresolvedReusableWarning(id, uses) {
					skip = true
					break
				}
			}
			if !skip {
				keptWarnings = append(keptWarnings, w)
			}
		}
		wf.Warnings = keptWarnings

		for ji := range wf.Jobs {
			job := &wf.Jobs[ji]
			if job.Uses == "" {
				continue
			}
			targetPath, ok := localReusablePath(job.Uses)
			if !ok {
				wf.Warnings = append(wf.Warnings, fmt.Sprintf("job %s calls reusable workflow %q from another repository or with an unsupported reference; cross-repository callees are not resolved", job.ID, job.Uses))
				continue
			}
			targetIdx, exists := r.byPath[targetPath]
			if !exists {
				wf.Warnings = append(wf.Warnings, fmt.Sprintf("job %s calls reusable workflow %q, but it was not found among parsed workflows", job.ID, job.Uses))
				continue
			}
			if targetIdx == wi {
				wf.Warnings = append(wf.Warnings, fmt.Sprintf("job %s calls reusable workflow %q recursively; call skipped", job.ID, job.Uses))
				continue
			}
			stack := map[int]bool{wi: true}
			usage, logins, warns := r.collectCallee(targetIdx, job.OIDCWrite, job.Environment, stack, 1)
			wf.Warnings = append(wf.Warnings, warns...)
			for _, a := range usage {
				job.OIDCUsage = appendUniqueAssumption(job.OIDCUsage, a)
			}
			for _, l := range logins {
				job.CloudLogins = appendUniqueLogin(job.CloudLogins, l)
			}
		}
	}
}

// collectCallee walks jobs of a called workflow. incomingGrant is whether the
// caller chain granted id-token: write; a callee can only maintain or downgrade
// passed permissions (no explicit permissions block inherits the caller grant).
func (r *reusableResolver) collectCallee(wfIdx int, incomingGrant bool, outerEnv string, stack map[int]bool, depth int) ([]model.OIDCAssumption, []model.CloudLogin, []string) {
	if depth > maxReusableWorkflowDepth {
		return nil, nil, []string{fmt.Sprintf("workflow %s: reusable workflow nesting exceeds %d levels; nested call skipped", r.workflows[wfIdx].Path, maxReusableWorkflowDepth)}
	}
	wf := r.workflows[wfIdx]
	var usage []model.OIDCAssumption
	var logins []model.CloudLogin
	var warnings []string
	for _, job := range wf.Jobs {
		jobGrant := incomingGrant
		if job.Permissions.Explicit {
			jobGrant = incomingGrant && job.OIDCWrite
		}
		env := job.Environment
		if env == "" {
			env = outerEnv
		}
		if job.Uses == "" {
			if !jobGrant {
				continue
			}
			for _, a := range job.OIDCUsage {
				a.Environment = env
				if a.SourceWorkflow == "" {
					a.SourceWorkflow = wf.Path
				}
				if a.SourceJob == "" {
					a.SourceJob = job.ID
				}
				usage = appendUniqueAssumption(usage, a)
			}
			for _, l := range job.CloudLogins {
				logins = appendUniqueLogin(logins, l)
			}
			continue
		}
		targetPath, ok := localReusablePath(job.Uses)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("workflow %s job %s calls reusable workflow %q from another repository or with an unsupported reference; cross-repository callees are not resolved", wf.Path, job.ID, job.Uses))
			continue
		}
		targetIdx, exists := r.byPath[targetPath]
		if !exists {
			warnings = append(warnings, fmt.Sprintf("workflow %s job %s calls reusable workflow %q, but it was not found among parsed workflows", wf.Path, job.ID, job.Uses))
			continue
		}
		if stack[targetIdx] {
			warnings = append(warnings, fmt.Sprintf("workflow %s job %s calls reusable workflow %q recursively; call skipped", wf.Path, job.ID, job.Uses))
			continue
		}
		if !jobGrant {
			continue
		}
		nextStack := make(map[int]bool, len(stack)+1)
		for k, v := range stack {
			nextStack[k] = v
		}
		nextStack[targetIdx] = true
		u, l, w := r.collectCallee(targetIdx, jobGrant, env, nextStack, depth+1)
		warnings = append(warnings, w...)
		for _, a := range u {
			usage = appendUniqueAssumption(usage, a)
		}
		for _, item := range l {
			logins = appendUniqueLogin(logins, item)
		}
	}
	return usage, logins, warnings
}

func appendUniqueLogin(list []model.CloudLogin, l model.CloudLogin) []model.CloudLogin {
	for _, existing := range list {
		if existing == l {
			return list
		}
	}
	return append(list, l)
}

// localReusablePath parses same-repository reusable workflow references.
func localReusablePath(uses string) (string, bool) {
	uses = strings.TrimSpace(uses)
	var rel string
	switch {
	case strings.HasPrefix(uses, "./"):
		rel = strings.TrimPrefix(uses, "./")
	case strings.HasPrefix(uses, "$/"):
		rel = strings.TrimPrefix(uses, "$/")
	default:
		return "", false
	}
	if rel == "" || strings.Contains(rel, "@") {
		return "", false
	}
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	const prefix = ".github/workflows/"
	if !strings.HasPrefix(clean, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(clean, prefix)
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return clean, true
}

func appendUniqueAssumption(list []model.OIDCAssumption, a model.OIDCAssumption) []model.OIDCAssumption {
	for _, existing := range list {
		if existing.Step == a.Step && existing.RoleARN == a.RoleARN && existing.Audience == a.Audience &&
			existing.Environment == a.Environment && existing.SourceWorkflow == a.SourceWorkflow && existing.SourceJob == a.SourceJob {
			return list
		}
	}
	return append(list, a)
}
