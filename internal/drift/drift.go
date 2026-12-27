// Package drift compares an AWS IAM import snapshot (from `trustgate collect
// aws` or a fixture) with a baseline trustgate.report/v1 scan report, and
// produces an added/removed/changed diff of roles, trust policies and
// permission policies. It performs no network or file I/O.
package drift

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/awsimport"
	"github.com/Amirhosseing/trustgate/internal/model"
)

// SchemaV1 is the drift report schema identifier.
const SchemaV1 = "trustgate.drift/v1"

// Report is the drift output comparing a live/import snapshot to a baseline.
type Report struct {
	Schema   string   `json:"schema"`
	Baseline string   `json:"baseline"`
	Snapshot string   `json:"snapshot"` // live | import path/source
	Account  string   `json:"account,omitempty"`
	Region   string   `json:"region,omitempty"`
	Summary  Summary  `json:"summary"`
	Added    []Change `json:"added"`
	Removed  []Change `json:"removed"`
	Changed  []Change `json:"changed"`
	Warnings []string `json:"warnings,omitempty"`
}

// Summary counts drift items.
type Summary struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	Changed int `json:"changed"`
}

// Change is one drift item. Kind is "role", "trust_policy" or "policy".
type Change struct {
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	Role       string   `json:"role,omitempty"`
	Policy     string   `json:"policy,omitempty"`
	PolicyKind string   `json:"policy_kind,omitempty"` // inline | managed | customer_managed
	Details    []string `json:"details,omitempty"`
}

// Options configures the comparison.
type Options struct {
	BaselineLabel string
	SnapshotLabel string
	Now           string
}

// Compare compares a baseline scan report (trustgate.report/v1 JSON bytes) with
// a snapshot import. Roles are keyed by ARN (or name when ARN is absent).
func Compare(baselineJSON []byte, snap *awsimport.Import, opts Options) (*Report, error) {
	if snap == nil {
		return nil, fmt.Errorf("drift: nil AWS import snapshot")
	}
	var base struct {
		Schema string `json:"schema"`
		Roles  []struct {
			Name    string `json:"name"`
			Account string `json:"account"`
			ARN     string `json:"arn"`
			Source  string `json:"source"`
		} `json:"roles"`
		// Optional embedded model (present when the baseline was produced with
		// --aws-import or --embed-model). It supplies trust/policy documents
		// for full added/removed/changed comparison.
		Model *struct {
			Roles []model.Role `json:"roles"`
		} `json:"model"`
	}
	if err := json.Unmarshal(baselineJSON, &base); err != nil {
		return nil, fmt.Errorf("drift: invalid baseline report JSON: %w", err)
	}
	if base.Schema != "trustgate.report/v1" {
		return nil, fmt.Errorf("drift: unsupported baseline schema %q (want trustgate.report/v1)", base.Schema)
	}
	snapRoles, warnings := snap.ModelRoles()

	key := func(arn, name string) string {
		if arn != "" {
			return arn
		}
		return "name:" + name
	}
	// Baseline roles: prefer ARN; if placeholder unknown-account ARN, key by name
	// so it can still match an imported role with the same name. When the
	// baseline report embeds the parsed model, attach trust/policies to each role.
	// If an imported role has a concrete ARN but the baseline only knows the name
	// (unknown-account placeholder), the baseline key is re-associated with the
	// imported role's ARN so they are compared instead of reported as add+remove.
	baseByKey := map[string]model.Role{}
	modelByName := map[string]model.Role{}
	modelByARN := map[string]model.Role{}
	if base.Model != nil {
		for _, r := range base.Model.Roles {
			modelByName[r.Name] = r
			modelByARN[r.ARN()] = r
		}
	}
	snapKeyByName := map[string]string{}
	for _, r := range snapRoles {
		arn := r.ARN()
		if strings.Contains(arn, "<unknown-account>") {
			arn = ""
		}
		if arn != "" {
			snapKeyByName[r.Name] = key(arn, r.Name)
		}
	}
	for _, r := range base.Roles {
		arn := r.ARN
		if strings.Contains(arn, "<unknown-account>") || arn == "" {
			arn = ""
		}
		k := key(arn, r.Name)
		if arn == "" {
			if sk, ok := snapKeyByName[r.Name]; ok {
				k = sk
			}
		}
		if _, exists := baseByKey[k]; exists {
			continue
		}
		br := model.Role{Name: r.Name, Account: r.Account, Source: r.Source}
		if mr, ok := modelByARN[r.ARN]; ok {
			br.Trust = mr.Trust
			br.Policies = mr.Policies
		} else if mr, ok := modelByName[r.Name]; ok {
			br.Trust = mr.Trust
			br.Policies = mr.Policies
		}
		baseByKey[k] = br
	}
	snapByKey := map[string]model.Role{}
	for _, r := range snapRoles {
		arn := r.ARN()
		if strings.Contains(arn, "<unknown-account>") {
			arn = ""
		}
		snapByKey[key(arn, r.Name)] = r
	}

	rep := &Report{
		Schema: SchemaV1, Baseline: opts.BaselineLabel, Snapshot: opts.SnapshotLabel,
		Account: snap.Account, Region: snap.Region,
		Added: []Change{}, Removed: []Change{}, Changed: []Change{},
	}
	rep.Warnings = append(rep.Warnings, warnings...)
	rep.Warnings = append(rep.Warnings, snap.Warnings...)
	sort.Strings(rep.Warnings)

	var keys []string
	for k := range snapByKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sr := snapByKey[k]
		br, ok := baseByKey[k]
		if !ok {
			rep.Added = append(rep.Added, Change{Kind: "role", Name: sr.Name, Role: sr.ARN(), Details: describeRole(sr)})
			continue
		}
		// Trust policy diff (normalized statements). Only reported when the
		// baseline carries trust policy documents (embedded model); otherwise
		// the comparison is limited to role existence and policy names.
		if base.Model != nil {
			if td := diffTrust(br.Trust, sr.Trust); len(td) > 0 {
				rep.Changed = append(rep.Changed, Change{Kind: "trust_policy", Name: sr.Name, Role: sr.ARN(), Details: td})
			}
		}
		// Permission policy diffs keyed by kind+name/arn. Added/removed policies
		// and their statements are always compared; document-level changes need
		// baseline documents.
		bp := policyMap(br.Policies)
		sp := policyMap(sr.Policies)
		var pkeys []string
		for pk := range bp {
			pkeys = append(pkeys, pk)
		}
		for pk := range sp {
			if _, ok := bp[pk]; !ok {
				pkeys = append(pkeys, pk)
			}
		}
		sort.Strings(pkeys)
		for _, pk := range pkeys {
			ba, bok := bp[pk]
			sa, sok := sp[pk]
			switch {
			case !bok && sok:
				rep.Added = append(rep.Added, Change{Kind: "policy", Name: displayPolicy(sa), Role: sr.ARN(), Policy: displayPolicy(sa), PolicyKind: sa.Kind, Details: describePolicy(sa)})
			case bok && !sok:
				rep.Removed = append(rep.Removed, Change{Kind: "policy", Name: displayPolicy(ba), Role: sr.ARN(), Policy: displayPolicy(ba), PolicyKind: ba.Kind, Details: describePolicy(ba)})
			default:
				if base.Model != nil {
					if d := diffPolicyDocs(ba.Document, sa.Document); len(d) > 0 {
						rep.Changed = append(rep.Changed, Change{Kind: "policy", Name: displayPolicy(sa), Role: sr.ARN(), Policy: displayPolicy(sa), PolicyKind: sa.Kind, Details: d})
					}
				}
			}
		}
	}
	var baseKeys []string
	for k := range baseByKey {
		if _, ok := snapByKey[k]; !ok {
			baseKeys = append(baseKeys, k)
		}
	}
	sort.Strings(baseKeys)
	for _, k := range baseKeys {
		br := baseByKey[k]
		rep.Removed = append(rep.Removed, Change{Kind: "role", Name: br.Name, Role: k, Details: []string{"role is in the baseline report but not in the AWS snapshot"}})
	}
	rep.Summary = Summary{Added: len(rep.Added), Removed: len(rep.Removed), Changed: len(rep.Changed)}
	return rep, nil
}

func describeRole(r model.Role) []string {
	var out []string
	out = append(out, fmt.Sprintf("trust statements: %d", len(r.Trust.Statement)))
	if len(r.Policies) > 0 {
		var names []string
		for _, p := range r.Policies {
			names = append(names, p.Kind+":"+displayPolicy(p))
		}
		sort.Strings(names)
		out = append(out, "policies: "+strings.Join(names, ", "))
	}
	return out
}

func describePolicy(p model.PolicyAttachment) []string {
	var out []string
	if p.ARN != "" {
		out = append(out, "arn: "+p.ARN)
	}
	if p.Document == nil {
		return append(out, "document: (not available)")
	}
	out = append(out, fmt.Sprintf("statements: %d", len(p.Document.Statement)))
	return out
}

func displayPolicy(p model.PolicyAttachment) string {
	if p.Name != "" {
		return p.Name
	}
	if p.ARN != "" {
		return p.ARN
	}
	return "(unnamed)"
}

func policyMap(list []model.PolicyAttachment) map[string]model.PolicyAttachment {
	out := map[string]model.PolicyAttachment{}
	for _, p := range list {
		// Key by attachment identity: inline policies by name, attached policies
		// by ARN (or name when the baseline had no ARN). Kind is not part of the
		// key because IaC and imported AWS policies classify AWS-managed vs
		// customer-managed differently for the same policy ARN.
		var k string
		switch {
		case p.Kind == "inline":
			k = "inline|" + p.Name
		case p.ARN != "":
			k = "arn|" + p.ARN
		default:
			k = "name|" + displayPolicy(p)
		}
		if _, exists := out[k]; !exists {
			out[k] = p
		}
	}
	return out
}

// canonicalStmt renders a statement deterministically for equality and diffs.
func canonicalStmt(st model.Statement) string {
	// Re-marshal through a normalized map so list ordering is preserved as-is
	// but keys are sorted by encoding/json.
	b, _ := json.Marshal(st)
	return string(b)
}

func stmtSet(doc model.PolicyDocument) map[string]int {
	out := map[string]int{}
	for _, st := range doc.Statement {
		out[canonicalStmt(st)]++
	}
	return out
}

func diffTrust(base, snap model.PolicyDocument) []string {
	return diffStatementSets("trust statement", stmtSet(base), stmtSet(snap))
}

func diffPolicyDocs(base, snap *model.PolicyDocument) []string {
	var bd, sd model.PolicyDocument
	if base != nil {
		bd = *base
	}
	if snap != nil {
		sd = *snap
	}
	if base == nil && snap != nil {
		return []string{"policy document became readable in the snapshot"}
	}
	if base != nil && snap == nil {
		return []string{"policy document is no longer readable in the snapshot"}
	}
	return diffStatementSets("statement", stmtSet(bd), stmtSet(sd))
}

func diffStatementSets(label string, base, snap map[string]int) []string {
	var out []string
	// Deterministic order.
	var all []string
	seen := map[string]bool{}
	for k := range base {
		if !seen[k] {
			seen[k] = true
			all = append(all, k)
		}
	}
	for k := range snap {
		if !seen[k] {
			seen[k] = true
			all = append(all, k)
		}
	}
	sort.Strings(all)
	for _, k := range all {
		bc, sc := base[k], snap[k]
		if bc == sc {
			continue
		}
		if sc > bc {
			out = append(out, fmt.Sprintf("+ %s: %s", label, compactStatement(k)))
		}
		if bc > sc {
			out = append(out, fmt.Sprintf("- %s: %s", label, compactStatement(k)))
		}
	}
	return out
}

func compactStatement(canonical string) string {
	var st model.Statement
	if err := json.Unmarshal([]byte(canonical), &st); err != nil {
		return canonical
	}
	var parts []string
	effect := st.Effect
	if effect == "" {
		effect = "Allow"
	}
	parts = append(parts, effect)
	if st.Principal.Wildcard {
		parts = append(parts, "Principal=*")
	} else {
		if len(st.Principal.AWS) > 0 {
			parts = append(parts, "AWS="+strings.Join(st.Principal.AWS, ","))
		}
		if len(st.Principal.Federated) > 0 {
			parts = append(parts, "Federated="+strings.Join(st.Principal.Federated, ","))
		}
		if len(st.Principal.Service) > 0 {
			parts = append(parts, "Service="+strings.Join(st.Principal.Service, ","))
		}
	}
	if len(st.Action) > 0 {
		parts = append(parts, "Action="+strings.Join(st.Action, ","))
	}
	if len(st.Resource) > 0 {
		parts = append(parts, "Resource="+strings.Join(st.Resource, ","))
	}
	for _, ck := range st.ConditionKeys() {
		parts = append(parts, "Condition="+ck)
	}
	return strings.Join(parts, " ")
}

// RenderText renders the drift report for terminals and CI logs.
func RenderText(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "TrustGate drift — %s -> %s\n", r.Baseline, r.Snapshot)
	if r.Account != "" || r.Region != "" {
		fmt.Fprintf(&b, "AWS account: %s  region: %s\n", r.Account, r.Region)
	}
	fmt.Fprintf(&b, "Summary: added=%d removed=%d changed=%d\n", r.Summary.Added, r.Summary.Removed, r.Summary.Changed)
	writeSection := func(title string, items []Change) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n%s:\n", title)
		for _, c := range items {
			label := c.Name
			if c.Role != "" && c.Kind != "role" {
				label = c.Role + " / " + c.Name
			}
			fmt.Fprintf(&b, "  [%s] %s\n", strings.ToUpper(c.Kind), label)
			for _, d := range c.Details {
				fmt.Fprintf(&b, "      %s\n", d)
			}
		}
	}
	writeSection("Added (in live snapshot, not in baseline)", r.Added)
	writeSection("Removed (in baseline, not in live snapshot)", r.Removed)
	writeSection("Changed", r.Changed)
	if r.Summary.Added+r.Summary.Removed+r.Summary.Changed == 0 {
		b.WriteString("\nNo drift detected.\n")
	}
	if len(r.Warnings) > 0 {
		b.WriteString("\nWarnings:\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "  - %s\n", w)
		}
	}
	return b.String()
}
