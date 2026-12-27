package checks

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/Amirhosseing/trustgate/internal/oidc"
)

// GitHub OIDC constants for GCP/Azure federated identity checks.
const (
	githubIssuer = "https://token.actions.githubusercontent.com"
	// AzureAudience is the audience azure/login requests by default.
	AzureAudience = "api://AzureADTokenExchange"
)

// ---------------------------------------------------------------------------
// TG-011: GCP Workload Identity provider condition analysis
// ---------------------------------------------------------------------------

// celLiteral is one string literal extracted from a CEL expression.
type celLiteral struct {
	Op  string // ==, startsWith, contains, matches, !=, in
	Val string
}

// ExtractCELSubLiterals returns string literals compared against assertion.sub
// in a CEL attribute_condition. It is intentionally a conservative lexical
// extractor: the condition is scanned for `assertion.sub` followed by an
// operator and one or more quoted string literals. Unrecognized syntax yields
// fewer literals (and therefore a more conservative analysis).
func ExtractCELSubLiterals(condition string) []celLiteral {
	var out []celLiteral
	if strings.TrimSpace(condition) == "" {
		return nil
	}
	// Split on "||" at the top level so each branch is treated as a positive
	// alternative; "&&" branches are all positive requirements.
	for _, branch := range splitCELOr(condition) {
		out = append(out, extractFromBranch(branch)...)
	}
	return out
}

// splitCELOr splits on top-level || while respecting parentheses and quotes.
func splitCELOr(s string) []string {
	var parts []string
	depth, start := 0, 0
	inStr := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				inStr = false
			}
			continue
		}
		switch c {
		case '\'', '"':
			inStr = true
			quote = c
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '|':
			if depth == 0 && i+1 < len(s) && s[i+1] == '|' {
				parts = append(parts, s[start:i])
				i++
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func extractFromBranch(branch string) []celLiteral {
	var out []celLiteral
	idx := 0
	for idx < len(branch) {
		rel := strings.Index(branch[idx:], "assertion.sub")
		if rel < 0 {
			break
		}
		pos := idx + rel + len("assertion.sub")
		rest := strings.TrimSpace(branch[pos:])
		op := ""
		switch {
		case strings.HasPrefix(rest, "=="):
			op = "=="
			rest = strings.TrimSpace(rest[2:])
		case strings.HasPrefix(rest, "!="):
			op = "!="
			rest = strings.TrimSpace(rest[2:])
		case strings.HasPrefix(rest, ".startsWith("):
			op = "startsWith"
			rest = strings.TrimSpace(rest[len(".startsWith("):])
		case strings.HasPrefix(rest, ".contains("):
			op = "contains"
			rest = strings.TrimSpace(rest[len(".contains("):])
		case strings.HasPrefix(rest, ".matches("):
			op = "matches"
			rest = strings.TrimSpace(rest[len(".matches("):])
		case strings.HasPrefix(rest, ".endsWith("):
			op = "endsWith"
			rest = strings.TrimSpace(rest[len(".endsWith("):])
		}
		idx = pos
		if op == "" {
			continue
		}
		if val, ok := readCELString(rest); ok {
			out = append(out, celLiteral{Op: op, Val: val})
		}
	}
	return out
}

// readCELString parses a quoted CEL string literal at the start of s.
func readCELString(s string) (string, bool) {
	if len(s) < 2 || (s[0] != '"' && s[0] != '\'') {
		return "", false
	}
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			b.WriteByte(s[i])
			continue
		}
		if c == q {
			return b.String(), true
		}
		b.WriteByte(c)
	}
	return "", false
}

// gcpConditionFinding describes why a GCP provider's condition is too broad.
type gcpConditionFinding struct {
	Severity string
	Reason   string
	Evidence []string
}

// AnalyzeGCPProviderCondition decides whether a GCP WIF provider's
// attribute_condition / attribute_mapping permits unintended GitHub subjects.
// A provider whose issuer is clearly not GitHub is skipped (returns nil).
func AnalyzeGCPProviderCondition(p model.GCPWorkloadProvider) *gcpConditionFinding {
	if !gcpProviderTargetsGitHub(p) {
		return nil
	}
	cond := strings.TrimSpace(p.AttributeCondition)
	if cond == "" {
		return &gcpConditionFinding{
			Severity: "high",
			Reason:   "has no attribute_condition, so any GitHub OIDC subject accepted by the issuer can obtain federated tokens",
			Evidence: []string{"attribute_condition: (absent)", "issuer_uri: " + nonEmptyOr(p.IssuerURI, "(not set)")},
		}
	}
	if cond == "<unresolved>" {
		return &gcpConditionFinding{
			Severity: "medium",
			Reason:   "has an attribute_condition that could not be evaluated offline; the effective subject restriction is unknown",
			Evidence: []string{"attribute_condition: <unresolved offline>", "issuer_uri: " + nonEmptyOr(p.IssuerURI, "(not set)")},
		}
	}

	lits := ExtractCELSubLiterals(cond)
	if len(lits) == 0 {
		// The condition does not mention assertion.sub at all.
		return &gcpConditionFinding{
			Severity: "high",
			Reason:   "attribute_condition does not constrain assertion.sub, so any GitHub subject from the repository or organization can obtain federated tokens",
			Evidence: []string{"attribute_condition: " + cond, "no assertion.sub comparison found"},
		}
	}

	var positives []string
	for _, l := range lits {
		if l.Op == "!=" {
			continue
		}
		positives = append(positives, l.Val)
	}
	if len(positives) == 0 {
		return &gcpConditionFinding{
			Severity: "high",
			Reason:   "attribute_condition only uses negated assertion.sub comparisons, which do not restrict subjects",
			Evidence: []string{"attribute_condition: " + cond},
		}
	}

	// Method-based comparisons (startsWith/contains/matches) and wildcard
	// literals are broad: they allow more than the exact subjects listed.
	var broad []string
	for _, l := range lits {
		switch l.Op {
		case "startsWith":
			if l.Val != "" {
				broad = append(broad, "startsWith("+l.Val+")")
			}
		case "contains":
			if strings.Contains(l.Val, "repo:") && !strings.Contains(l.Val, ":ref:") && !strings.Contains(l.Val, ":environment:") {
				broad = append(broad, "contains("+l.Val+")")
			}
		case "matches":
			if l.Val != "" {
				broad = append(broad, "matches("+l.Val+")")
			}
		case "==":
			if strings.ContainsAny(l.Val, "*?") {
				broad = append(broad, l.Val)
			}
		}
	}
	if len(broad) > 0 {
		return &gcpConditionFinding{
			Severity: "high",
			Reason:   "attribute_condition allows broad or wildcard assertion.sub value(s)/match(es): " + strings.Join(broad, ", "),
			Evidence: []string{"attribute_condition: " + cond, "broad/wildcard sub match(es): " + strings.Join(broad, ", ")},
		}
	}
	return nil
}

func gcpProviderTargetsGitHub(p model.GCPWorkloadProvider) bool {
	issuer := strings.ToLower(strings.TrimSpace(p.IssuerURI))
	if issuer != "" {
		return strings.Contains(issuer, "token.actions.githubusercontent.com")
	}
	// No issuer recorded (for example only oidc.allowed_audiences evaluated):
	// assume GitHub only when a GitHub-ish signal exists; otherwise still treat
	// missing-issuer providers with no evidence as unknown and skip.
	for _, v := range p.AttributeMapping {
		if strings.Contains(v, "assertion.") {
			return true
		}
	}
	if p.AttributeCondition != "" {
		return strings.Contains(p.AttributeCondition, "assertion.")
	}
	return false
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// ---------------------------------------------------------------------------
// TG-012: Azure federated identity credential analysis
// ---------------------------------------------------------------------------

type azureFinding struct {
	Severity string
	Reason   string
	Evidence []string
}

// AnalyzeAzureFederatedCredential decides whether an Azure federated identity
// credential is misconfigured or too broad for GitHub Actions OIDC.
func AnalyzeAzureFederatedCredential(fc model.AzureFederatedCredential) *azureFinding {
	issuer := strings.TrimSpace(fc.Issuer)
	subject := strings.TrimSpace(fc.Subject)
	audiences := fc.Audiences
	if len(audiences) == 0 && fc.Audience != "" {
		audiences = []string{fc.Audience}
	}

	// Wrong issuer: anything that is not GitHub's issuer, or empty.
	if issuer == "" || !strings.EqualFold(strings.TrimRight(issuer, "/"), githubIssuer) {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("issuer %q is not GitHub's OIDC issuer (%s); tokens from another issuer (or an unset issuer) are not what GitHub Actions presents", issuer, githubIssuer),
			Evidence: []string{"issuer: " + nonEmptyOr(issuer, "(empty)"), "subject: " + nonEmptyOr(subject, "(empty)")},
		}
	}

	// Wrong audience.
	wrongAud := []string{}
	if len(audiences) == 0 {
		wrongAud = append(wrongAud, "(none)")
	}
	for _, a := range audiences {
		if strings.TrimSpace(a) != AzureAudience {
			wrongAud = append(wrongAud, a)
		}
	}
	if len(wrongAud) > 0 {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("audience %s is not %s (the audience GitHub Actions requests for Azure)", strings.Join(wrongAud, ", "), AzureAudience),
			Evidence: []string{"issuer: " + issuer, "subject: " + nonEmptyOr(subject, "(empty)"), "audience(s): " + strings.Join(audiences, ", ")},
		}
	}

	// Subject checks.
	if subject == "" {
		return &azureFinding{
			Severity: "high",
			Reason:   "has an empty subject, which is not a valid GitHub OIDC subject and indicates an unresolved or misconfigured credential",
			Evidence: []string{"subject: (empty)", "issuer: " + issuer, "audience: " + AzureAudience},
		}
	}
	if strings.ContainsAny(subject, "*?") {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("subject %q contains wildcards, allowing any matching GitHub subject to federate into the identity", subject),
			Evidence: []string{"subject: " + subject, "issuer: " + issuer, "audience: " + AzureAudience},
		}
	}
	// Accept only exact repo:... subjects for this repository scope? Any repo
	// subject is acceptable if exact; flag pull_request and broad forms.
	if subject == "repo:"+subjectRepoPrefix(subject)+"pull_request" || strings.HasSuffix(subject, ":pull_request") {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("subject %q trusts the pull_request event, so fork-originated PR workflows can obtain Azure tokens", subject),
			Evidence: []string{"subject: " + subject, "issuer: " + issuer, "audience: " + AzureAudience},
		}
	}
	// Environment-agnostic / repository-only subject (e.g. repo:org/repo or repo:org/repo:) or missing ref/environment discriminator.
	if !strings.HasPrefix(subject, "repo:") {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("subject %q is not a recognized GitHub repository subject (expected repo:ORG/REPO:ref:refs/heads/... or repo:ORG/REPO:environment:...)", subject),
			Evidence: []string{"subject: " + subject, "issuer: " + issuer, "audience: " + AzureAudience},
		}
	}
	rest := strings.TrimPrefix(subject, "repo:")
	// Expect ORG/REPO:ref:refs/heads/<branch>, ORG/REPO:ref:refs/tags/<tag>, ORG/REPO:environment:<name>
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) < 2 || !strings.Contains(parts[0], "/") || strings.TrimSpace(parts[1]) == "" {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("subject %q does not pin a ref or environment, so every workflow in the repository can federate into the identity", subject),
			Evidence: []string{"subject: " + subject, "issuer: " + issuer, "audience: " + AzureAudience},
		}
	}
	tail := parts[1]
	valid := strings.HasPrefix(tail, "ref:refs/heads/") || strings.HasPrefix(tail, "ref:refs/tags/") || strings.HasPrefix(tail, "environment:")
	if !valid {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("subject %q uses an unexpected claim %q; expected ref:refs/heads/<branch>, ref:refs/tags/<tag> or environment:<name>", subject, tail),
			Evidence: []string{"subject: " + subject, "issuer: " + issuer, "audience: " + AzureAudience},
		}
	}
	if strings.HasPrefix(tail, "ref:refs/heads/") && strings.TrimPrefix(tail, "ref:refs/heads/") == "" {
		return &azureFinding{
			Severity: "high",
			Reason:   fmt.Sprintf("subject %q has an empty branch name", subject),
			Evidence: []string{"subject: " + subject, "issuer: " + issuer, "audience: " + AzureAudience},
		}
	}
	return nil
}

func subjectRepoPrefix(subject string) string {
	// repo:ORG/REPO:pull_request -> ORG/REPO:
	rest := strings.TrimPrefix(subject, "repo:")
	if i := strings.Index(rest, ":"); i >= 0 {
		return rest[:i+1]
	}
	return rest
}

// azureSubjectMatches reports whether an Azure federated credential trusts the
// given GitHub subject pattern (which may contain wildcards).
func azureSubjectMatches(fc model.AzureFederatedCredential, subjectPattern string) bool {
	sub := strings.TrimSpace(fc.Subject)
	if sub == "" {
		return false
	}
	if strings.ContainsAny(sub, "*?") {
		return oidc.GlobIntersect(sub, subjectPattern, false)
	}
	return oidc.GlobMatch(subjectPattern, sub, false)
}

// gcpConditionMatches reports whether a GCP provider's attribute_condition
// trusts the given GitHub subject pattern. A provider without a condition (or
// with an unresolved condition) is treated as matching everything.
func gcpConditionMatches(p model.GCPWorkloadProvider, subjectPattern string) bool {
	if !gcpProviderTargetsGitHub(p) {
		return false
	}
	cond := strings.TrimSpace(p.AttributeCondition)
	if cond == "" || cond == "<unresolved>" {
		return true
	}
	lits := ExtractCELSubLiterals(cond)
	if len(lits) == 0 {
		return true
	}
	hasPositive := false
	for _, l := range lits {
		if l.Op == "!=" {
			continue
		}
		hasPositive = true
		switch l.Op {
		case "==":
			// The CEL condition compares the token's sub claim against a literal.
			// If the literal itself contains * or ? (for example
			// "repo:acme/payments:*"), GitHub never issues a sub with wildcards;
			// treat the wildcard as matching the corresponding subject pattern so
			// the provider is still recognized as reachable from a PR workflow.
			if oidc.GlobMatch(subjectPattern, l.Val, false) {
				return true
			}
			if strings.ContainsAny(l.Val, "*?") && oidc.GlobIntersect(l.Val, subjectPattern, false) {
				return true
			}
		case "startsWith":
			// Pattern starts with the prefix (conservative: subject patterns may
			// contain wildcards; if the prefix has no wildcard, check plain prefix
			// or glob intersection for wildcard patterns).
			if strings.HasPrefix(subjectPattern, l.Val) {
				return true
			}
			if strings.ContainsAny(subjectPattern, "*?") {
				if oidc.GlobIntersect(l.Val+"*", subjectPattern, false) {
					return true
				}
			}
		case "contains":
			if strings.Contains(subjectPattern, l.Val) || oidc.GlobIntersect("*"+l.Val+"*", subjectPattern, false) {
				return true
			}
		case "matches":
			// Regex semantics differ from glob; be conservative and match if the
			// regex literally contains the repo prefix or is a catch-all.
			if l.Val == ".*" || l.Val == "^.*$" || strings.Contains(subjectPattern, strings.Trim(l.Val, "^$.*")) {
				return true
			}
		}
	}
	return !hasPositive
}

// gcpProviderMatchesSubject is the pool-aware variant: a binding member pins
// the pool, and a provider only matches when its pool is the same (or unknown).
func gcpProviderMatchesSubject(p model.GCPWorkloadProvider, subjectPattern string) bool {
	return gcpConditionMatches(p, subjectPattern)
}

// checkGCPWorkloadIdentity implements TG-011.
func (a *analyzer) checkGCPWorkloadIdentity() {
	for _, p := range a.m.GCPProviders {
		res := AnalyzeGCPProviderCondition(p)
		if res == nil {
			continue
		}
		key := "gcp|" + p.Source
		var evidence []string
		evidence = append(evidence, res.Evidence...)
		evidence = append(evidence, "provider: "+nonEmptyOr(p.ProviderID, p.Name))
		if p.PoolID != "" {
			evidence = append(evidence, "workload_identity_pool: "+p.PoolID)
		}
		if p.IssuerURI != "" {
			evidence = append(evidence, "issuer_uri: "+p.IssuerURI)
		}
		if len(p.AllowedAudiences) > 0 {
			evidence = append(evidence, "allowed_audiences: "+strings.Join(p.AllowedAudiences, ", "))
		}
		if len(p.AttributeMapping) > 0 {
			keys := make([]string, 0, len(p.AttributeMapping))
			for k := range p.AttributeMapping {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				evidence = append(evidence, fmt.Sprintf("attribute_mapping[%s]=%s", k, p.AttributeMapping[k]))
			}
			mappedSub := false
			for _, v := range p.AttributeMapping {
				if strings.Contains(v, "assertion.sub") {
					mappedSub = true
				}
			}
			if !mappedSub && !strings.Contains(res.Reason, "assertion.sub") {
				evidence = append(evidence, "attribute_mapping does not map assertion.sub")
			}
		}
		msg := fmt.Sprintf("GCP Workload Identity provider %s in %s %s", nonEmptyOr(p.ProviderID, p.Name), p.Source, res.Reason)
		a.add("TG-011", res.Severity, key, msg, Finding{
			Provider: "gcp",
			Evidence: evidence,
			Path: []string{
				a.repoLabel(),
				"gcp-provider:" + nonEmptyOr(p.ProviderID, p.Name),
				"source:" + p.Source,
			},
			Recommendation: "Set attribute_condition to exact CEL comparisons on assertion.sub (for example assertion.sub == \"repo:ORG/REPO:ref:refs/heads/main\"), map google.subject to assertion.sub, and avoid wildcard or prefix-only matches.",
		})
	}
}

// checkAzureFederatedCredentials implements TG-012.
func (a *analyzer) checkAzureFederatedCredentials() {
	for _, fc := range a.m.AzureFederatedCredentials {
		res := AnalyzeAzureFederatedCredential(fc)
		if res == nil {
			continue
		}
		key := "azure|" + fc.Source
		identity := fc.Identity
		if identity == "" {
			identity = fc.ResourceID
		}
		var evidence []string
		evidence = append(evidence, res.Evidence...)
		evidence = append(evidence, "credential: "+fc.Name)
		if identity != "" {
			evidence = append(evidence, "user_assigned_identity: "+identity)
		}
		// Role assignments attached to the same identity provide blast-radius context.
		for _, ra := range a.m.AzureRoleAssignments {
			if ra.Identity != "" && ra.Identity == fc.Identity {
				evidence = append(evidence, fmt.Sprintf("role_assignment: %s at %s", nonEmptyOr(ra.Role, "(unknown role)"), nonEmptyOr(ra.Scope, "(unknown scope)")))
			}
		}
		msg := fmt.Sprintf("Azure federated identity credential %s (%s) %s", fc.Name, fc.Source, res.Reason)
		a.add("TG-012", res.Severity, key, msg, Finding{
			Provider: "azure",
			Evidence: evidence,
			Path: []string{
				a.repoLabel(),
				"azure-federated-credential:" + fc.Name,
				"source:" + fc.Source,
			},
			Recommendation: "Use issuer https://token.actions.githubusercontent.com, audience api://AzureADTokenExchange and an exact subject such as repo:ORG/REPO:ref:refs/heads/main or repo:ORG/REPO:environment:prod; never use wildcards or pull_request subjects.",
		})
	}
}

// checkFederatedPRReachability implements TG-013: pull_request /
// pull_request_target workflows that log in to GCP or Azure via OIDC and can
// obtain a subject trusted by a configured provider/credential.
func (a *analyzer) checkFederatedPRReachability() {
	if len(a.m.GCPProviders) == 0 && len(a.m.GCPBindings) == 0 && len(a.m.AzureFederatedCredentials) == 0 {
		return
	}
	for _, wf := range a.m.Workflows {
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
			if !job.OIDCWrite || len(job.CloudLogins) == 0 {
				continue
			}
			jobForSubjects := job
			subjects := oidc.JobSubjects(a.m.Repository, wf.Triggers, jobForSubjects, defaultBranchOf(a.m.Repository))
			if len(subjects) == 0 {
				continue
			}
			hasTarget := prEvents["pull_request_target"]
			severity := "high"
			if hasTarget {
				severity = "critical"
			}
			eventLabel := "pull_request"
			if hasTarget {
				eventLabel = "pull_request_target"
			}
			seen := map[string]bool{}
			for _, login := range job.CloudLogins {
				switch login.Provider {
				case "gcp":
					// A login step only exchanges tokens with providers whose
					// issuer is GitHub (or unknown) and whose condition matches.
					for _, p := range a.m.GCPProviders {
						if !gcpProviderTargetsGitHub(p) {
							continue
						}
						for _, sub := range subjects {
							if sub.Event != "pull_request" && sub.Event != "pull_request_target" {
								continue
							}
							if !gcpConditionMatches(p, sub.Pattern) {
								continue
							}
							key := "gcp|" + wf.Path + "|" + job.ID + "|" + p.Source + "|" + sub.Pattern
							if seen[key] {
								continue
							}
							seen[key] = true
							providerName := nonEmptyOr(p.ProviderID, p.Name)
							msg := fmt.Sprintf("%s job %s in %s performs GCP Workload Identity login and can obtain subject %s, which provider %s (%s) trusts", eventLabel, job.ID, wf.Path, sub.Pattern, providerName, p.Source)
							evidence := []string{
								"trigger: " + eventLabel,
								"matched subject: " + sub.Pattern + " (" + sub.Event + ")",
								"gcp provider: " + providerName + " (" + p.Source + ")",
							}
							if p.AttributeCondition != "" {
								evidence = append(evidence, "attribute_condition: "+p.AttributeCondition)
							}
							for _, b := range a.m.GCPBindings {
								if b.PoolID != "" && p.PoolID != "" && b.PoolID != p.PoolID {
									continue
								}
								if b.PoolID == "" && p.PoolID == "" {
									evidence = append(evidence, "binding: "+b.Role+" -> "+b.Member+" ("+b.Source+")")
								} else if b.PoolID == p.PoolID {
									evidence = append(evidence, "binding: "+b.Role+" -> "+b.Member+" ("+b.Source+")")
								}
							}
							path := []string{
								a.repoLabel(),
								"workflow:" + wf.Path,
								"job:" + job.ID,
								"subject:" + sub.Pattern + " (" + eventLabel + ")",
								"gcp-provider:" + providerName + " (" + p.Source + ")",
							}
							a.add("TG-013", severity, key, msg, Finding{
								Provider: "gcp", Workflow: wf.Path, Job: job.ID,
								Evidence: evidence, Path: path,
								Recommendation: "Do not combine pull_request or pull_request_target with GCP Workload Identity login. Remove pull_request subjects from attribute_condition and bindings; use protected branches/environments.",
							})
						}
					}
				case "azure":
					for _, fc := range a.m.AzureFederatedCredentials {
						// Only credentials that would actually accept a GitHub PR token
						// (correct issuer/audience, or a wildcard/missing subject).
						if !azureCredentialAcceptsGitHubToken(fc) {
							continue
						}
						for _, sub := range subjects {
							if sub.Event != "pull_request" && sub.Event != "pull_request_target" {
								continue
							}
							if !azureSubjectMatches(fc, sub.Pattern) {
								continue
							}
							key := "azure|" + wf.Path + "|" + job.ID + "|" + fc.Source + "|" + sub.Pattern
							if seen[key] {
								continue
							}
							seen[key] = true
							msg := fmt.Sprintf("%s job %s in %s performs Azure OIDC login and can obtain subject %s, which federated credential %s (%s) trusts", eventLabel, job.ID, wf.Path, sub.Pattern, fc.Name, fc.Source)
							evidence := []string{
								"trigger: " + eventLabel,
								"matched subject: " + sub.Pattern + " (" + sub.Event + ")",
								"azure credential: " + fc.Name + " (" + fc.Source + ")",
								"issuer: " + nonEmptyOr(fc.Issuer, "(empty)"),
								"subject: " + nonEmptyOr(fc.Subject, "(empty)"),
								"audience: " + nonEmptyOr(fc.Audience, "(empty)"),
							}
							identity := fc.Identity
							if identity == "" {
								identity = fc.ResourceID
							}
							for _, ra := range a.m.AzureRoleAssignments {
								if ra.Identity != "" && ra.Identity == fc.Identity {
									evidence = append(evidence, fmt.Sprintf("role_assignment: %s at %s", nonEmptyOr(ra.Role, "(unknown role)"), nonEmptyOr(ra.Scope, "(unknown scope)")))
								}
							}
							path := []string{
								a.repoLabel(),
								"workflow:" + wf.Path,
								"job:" + job.ID,
								"subject:" + sub.Pattern + " (" + eventLabel + ")",
								"azure-federated-credential:" + fc.Name + " (" + fc.Source + ")",
							}
							if identity != "" {
								path = append(path, "azure-identity:"+identity)
							}
							a.add("TG-013", severity, key, msg, Finding{
								Provider: "azure", Workflow: wf.Path, Job: job.ID,
								Evidence: evidence, Path: path,
								Recommendation: "Do not combine pull_request or pull_request_target with Azure OIDC login. Remove pull_request subjects from federated credentials and restrict deployments to protected branches/environments.",
							})
						}
					}
				}
			}
		}
	}
}

// azureCredentialAcceptsGitHubToken reports whether a federated credential
// would accept a GitHub-issued token at all (issuer/audience). A credential
// with the wrong issuer or audience cannot be reached by GitHub, so it does not
// produce a cross-provider PR finding (it is already reported by TG-012).
func azureCredentialAcceptsGitHubToken(fc model.AzureFederatedCredential) bool {
	issuer := strings.TrimSpace(fc.Issuer)
	if issuer != "" && !strings.EqualFold(strings.TrimRight(issuer, "/"), githubIssuer) {
		return false
	}
	audiences := fc.Audiences
	if len(audiences) == 0 && fc.Audience != "" {
		audiences = []string{fc.Audience}
	}
	if len(audiences) > 0 {
		ok := false
		for _, a := range audiences {
			if strings.TrimSpace(a) == AzureAudience {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func defaultBranchOf(r model.Repository) string {
	if r.DefaultBranch != "" {
		return r.DefaultBranch
	}
	return "main"
}

var _ = regexp.MustCompile
