// Package oidc models GitHub OIDC subject/audience claims and AWS IAM trust
// policy conditions, and answers reachability questions without any network access.
package oidc

import (
	"regexp"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
)

const (
	// DefaultAudience is the audience configure-aws-credentials requests by default.
	DefaultAudience = "sts.amazonaws.com"
	// GitHubProviderHost is the issuer host in GitHub's OIDC provider ARN.
	GitHubProviderHost = "token.actions.githubusercontent.com"
)

var (
	roleARNRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::(\d{12}|\*):role/(.+)$`)
)

// ParseRoleARN extracts the account and role name from an IAM role ARN.
func ParseRoleARN(s string) (account, name string, ok bool) {
	m := roleARNRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// AccountFromARN returns the 12-digit account from an AWS ARN, if present.
func AccountFromARN(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "arn:") {
		if isAccountID(s) {
			return s
		}
		return ""
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) < 6 {
		return ""
	}
	if isAccountID(parts[4]) {
		return parts[4]
	}
	return ""
}

func isAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ProviderAccount returns the account from an OIDC provider ARN
// (arn:aws:iam::<account>:oidc-provider/<host>).
func ProviderAccount(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, ":oidc-provider/") {
		return ""
	}
	return AccountFromARN(s)
}

// IsGitHubProvider reports whether a provider identifier refers to GitHub's OIDC issuer.
func IsGitHubProvider(s string) bool {
	return strings.Contains(strings.ToLower(s), GitHubProviderHost)
}

// ActionMatches reports whether an IAM action pattern matches a concrete action.
func ActionMatches(pattern, action string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	a := strings.ToLower(strings.TrimSpace(action))
	if p == "*" || p == a {
		return true
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(a, strings.TrimSuffix(p, "*"))
	}
	return false
}

// StatementAllowsAction reports whether an Allow statement permits the action.
func StatementAllowsAction(st model.Statement, action string) bool {
	if !st.IsAllow() {
		return false
	}
	for _, a := range st.Action {
		if ActionMatches(a, action) {
			return true
		}
	}
	return false
}

func hasAny(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

// TargetsGitHubWebIdentity reports whether the statement allows GitHub OIDC web identity.
func TargetsGitHubWebIdentity(st model.Statement) bool {
	if !st.IsAllow() || !StatementAllowsAction(st, "sts:AssumeRoleWithWebIdentity") {
		return false
	}
	if st.Principal.Wildcard {
		return true
	}
	for _, f := range st.Principal.Federated {
		if IsGitHubProvider(f) {
			return true
		}
	}
	for _, a := range st.Principal.AWS {
		if IsGitHubProvider(a) {
			return true
		}
	}
	return false
}

// GitHubProviderIdentifiers returns GitHub OIDC provider identifiers from a statement.
func GitHubProviderIdentifiers(st model.Statement) []string {
	var out []string
	for _, f := range append(append([]string{}, st.Principal.Federated...), st.Principal.AWS...) {
		if IsGitHubProvider(f) {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// ClaimCondition is one condition value applied to an OIDC claim (sub or aud).
type ClaimCondition struct {
	RawOperator string
	Operator    string // base operator, e.g. StringEquals, StringLike
	Key         string
	Value       string
	Positive    bool
	IgnoreCase  bool
	ForAll      bool
	IfExists    bool
	Wildcard    bool
}

// ParseOperator normalizes an IAM condition operator.
func ParseOperator(op string) (base string, positive, ignoreCase, forAll, ifExists bool) {
	raw := strings.TrimSpace(op)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "foranyvalue:") {
		lower = strings.TrimPrefix(lower, "foranyvalue:")
	} else if strings.HasPrefix(lower, "forallvalues:") {
		lower = strings.TrimPrefix(lower, "forallvalues:")
		forAll = true
	}
	if strings.HasSuffix(lower, "ifexists") {
		lower = strings.TrimSuffix(lower, "ifexists")
		ifExists = true
	}
	switch lower {
	case "stringequals":
		return "StringEquals", true, false, forAll, ifExists
	case "stringlike":
		return "StringLike", true, false, forAll, ifExists
	case "stringequalsignorecase":
		return "StringEqualsIgnoreCase", true, true, forAll, ifExists
	case "stringlikeignorecase":
		return "StringLikeIgnoreCase", true, true, forAll, ifExists
	case "stringnotequals":
		return "StringNotEquals", false, false, forAll, ifExists
	case "stringnotlike":
		return "StringNotLike", false, false, forAll, ifExists
	case "stringnotequalsignorecase":
		return "StringNotEqualsIgnoreCase", false, true, forAll, ifExists
	case "stringnotlikeignorecase":
		return "StringNotLikeIgnoreCase", false, true, forAll, ifExists
	default:
		return raw, false, false, forAll, ifExists
	}
}

func claimKeyMatches(key, suffix string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	return k == suffix || strings.HasSuffix(k, ":"+suffix)
}

// ClaimConditions returns all conditions matching a claim suffix ("sub" or "aud").
// Results are deterministic.
func ClaimConditions(st model.Statement, suffix string) []ClaimCondition {
	ops := make([]string, 0, len(st.Condition))
	for op := range st.Condition {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	var out []ClaimCondition
	for _, op := range ops {
		keys := make([]string, 0, len(st.Condition[op]))
		for key := range st.Condition[op] {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		base, positive, ignoreCase, forAll, ifExists := ParseOperator(op)
		for _, key := range keys {
			if !claimKeyMatches(key, suffix) {
				continue
			}
			values := append([]string(nil), st.Condition[op][key]...)
			sort.Strings(values)
			for _, value := range values {
				out = append(out, ClaimCondition{
					RawOperator: op,
					Operator:    base,
					Key:         key,
					Value:       value,
					Positive:    positive,
					IgnoreCase:  ignoreCase,
					ForAll:      forAll,
					IfExists:    ifExists,
					Wildcard:    (base == "StringLike" || base == "StringLikeIgnoreCase") && strings.ContainsAny(value, "*?"),
				})
			}
		}
	}
	return out
}

// PositiveClaimConditions returns only positive (allow-style) conditions for a claim.
func PositiveClaimConditions(st model.Statement, suffix string) []ClaimCondition {
	var out []ClaimCondition
	for _, c := range ClaimConditions(st, suffix) {
		if c.Positive {
			out = append(out, c)
		}
	}
	return out
}

// SubjectAllows reports whether a trust statement's sub conditions can be satisfied
// by a workflow that can produce subjectPattern (which may itself contain * or ?).
func SubjectAllows(st model.Statement, subjectPattern string) bool {
	positive := PositiveClaimConditions(st, "sub")
	if len(positive) == 0 {
		// Unconstrained subject: any subject is allowed.
		return true
	}
	for _, c := range positive {
		switch c.Operator {
		case "StringLike", "StringLikeIgnoreCase":
			if GlobIntersect(c.Value, subjectPattern, c.IgnoreCase) {
				return true
			}
		case "StringEquals", "StringEqualsIgnoreCase":
			if GlobMatch(subjectPattern, c.Value, c.IgnoreCase) {
				return true
			}
		}
	}
	return false
}

// AudienceAllowed reports whether the statement permits the given audience.
// hasCondition is true when at least one positive aud condition exists.
func AudienceAllowed(st model.Statement, audience string) (allowed, hasCondition, wildcard bool) {
	positive := PositiveClaimConditions(st, "aud")
	if len(positive) == 0 {
		return true, false, false
	}
	allowed = false
	for _, c := range positive {
		if c.Wildcard {
			wildcard = true
		}
		if c.Wildcard && c.Value == "*" {
			allowed = true
			continue
		}
		switch c.Operator {
		case "StringLike", "StringLikeIgnoreCase":
			if GlobMatch(c.Value, audience, c.IgnoreCase) {
				allowed = true
			}
		case "StringEquals", "StringEqualsIgnoreCase":
			if strings.EqualFold(c.Value, audience) {
				allowed = true
			}
		}
	}
	return allowed, true, wildcard
}

// StatementMatchesJob reports whether a trust statement allows a job subject + audience.
func StatementMatchesJob(st model.Statement, subjectPattern, audience string) bool {
	if !TargetsGitHubWebIdentity(st) {
		return false
	}
	if !SubjectAllows(st, subjectPattern) {
		return false
	}
	allowed, _, _ := AudienceAllowed(st, audience)
	return allowed
}

// SubjectWildcard describes why a trust statement's subject condition is broad.
type SubjectWildcard struct {
	Unconstrained bool
	Values        []string
}

// Any reports whether the statement has an unconstrained or wildcard subject.
func (w SubjectWildcard) Any() bool { return w.Unconstrained || len(w.Values) > 0 }

// SubjectConstraint inspects the positive sub conditions of a statement.
func SubjectConstraint(st model.Statement) SubjectWildcard {
	if !TargetsGitHubWebIdentity(st) {
		return SubjectWildcard{}
	}
	positive := PositiveClaimConditions(st, "sub")
	if len(positive) == 0 {
		return SubjectWildcard{Unconstrained: true}
	}
	seen := map[string]bool{}
	var out SubjectWildcard
	for _, c := range positive {
		if c.Wildcard && !seen[c.Value] {
			seen[c.Value] = true
			out.Values = append(out.Values, c.Value)
		}
	}
	sort.Strings(out.Values)
	return out
}

// ProviderAccountForStatement extracts the OIDC provider account from GitHub provider ARNs.
func ProviderAccountForStatement(st model.Statement) string {
	for _, id := range GitHubProviderIdentifiers(st) {
		if acct := ProviderAccount(id); acct != "" {
			return acct
		}
	}
	return ""
}

// PrincipalAccounts returns all AWS account IDs referenced by a Principal.
func PrincipalAccounts(p model.Principal) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		acct := AccountFromARN(v)
		if acct != "" && !seen[acct] {
			seen[acct] = true
			out = append(out, acct)
		}
	}
	for _, v := range p.AWS {
		add(v)
	}
	for _, v := range p.Federated {
		add(v)
	}
	sort.Strings(out)
	return out
}

// GlobMatch reports whether s matches pattern where * matches any sequence and ? matches one rune.
func GlobMatch(pattern, s string, fold bool) bool {
	if fold {
		pattern = strings.ToLower(pattern)
		s = strings.ToLower(s)
	}
	return globMatchRunes([]rune(pattern), []rune(s))
}

func globMatchRunes(p, s []rune) bool {
	pi, si := 0, 0
	star, match := -1, 0
	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			star = pi
			match = si
			pi++
		} else if star != -1 {
			pi = star + 1
			match++
			si = match
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// GlobIntersect reports whether two wildcard patterns share at least one string.
// It uses a product automaton over runes, so it is exact for * and ? semantics.
func GlobIntersect(a, b string, fold bool) bool {
	if fold {
		a = strings.ToLower(a)
		b = strings.ToLower(b)
	}
	ra, rb := []rune(a), []rune(b)
	type state struct{ i, j int }
	visited := map[state]bool{}
	var queue []state

	closure := func(start state) {
		// Epsilon closure: skip '*' in either pattern.
		stack := []state{start}
		for len(stack) > 0 {
			s := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if visited[s] {
				continue
			}
			visited[s] = true
			queue = append(queue, s)
			if s.i < len(ra) && ra[s.i] == '*' {
				stack = append(stack, state{s.i + 1, s.j})
			}
			if s.j < len(rb) && rb[s.j] == '*' {
				stack = append(stack, state{s.i, s.j + 1})
			}
		}
	}

	closure(state{0, 0})
	head := 0
	for head < len(queue) {
		s := queue[head]
		head++
		if s.i == len(ra) && s.j == len(rb) {
			return true
		}
		if s.i >= len(ra) || s.j >= len(rb) {
			continue
		}
		ca, cb := ra[s.i], rb[s.j]
		// Choose a concrete rune accepted by both tokens when possible.
		var chosen rune
		ok := true
		switch {
		case ca != '*' && ca != '?':
			if cb == '*' || cb == '?' || cb == ca {
				chosen = ca
			} else {
				ok = false
			}
		case cb != '*' && cb != '?':
			chosen = cb
		default:
			chosen = 'x'
		}
		if !ok {
			continue
		}
		ni, nj := s.i, s.j
		if ca != '*' {
			ni++
		}
		if cb != '*' {
			nj++
		}
		if (ca == '*' && chosen == 0) || (cb == '*' && chosen == 0) {
			continue
		}
		closure(state{ni, nj})
	}
	return false
}

// hasValueFold reports whether list contains value (case-insensitive).
func hasValueFold(list []string, value string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), value) {
			return true
		}
	}
	return false
}
