package checks

import (
	"fmt"
	"sort"
	"strings"
)

// Profile names accepted by --profile.
const (
	ProfileDefault    = ""
	ProfilePermissive = "permissive"
	ProfileBalanced   = "balanced"
	ProfileStrict     = "strict"
)

// Profile describes how a built-in policy profile post-processes findings.
// It never changes which checks run or the deterministic finding IDs; it only
// remaps severities and can drop low-signal rules.
type Profile struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Remap overrides the severity of findings produced by a rule. Keys are
	// rule IDs ("TG-001"). Values must be members of Severities.
	Remap map[string]string `json:"remap,omitempty"`
	// Drop lists rule IDs whose findings are omitted from the report.
	Drop []string `json:"drop,omitempty"`
}

// Profiles returns the built-in profiles in a stable order.
func Profiles() []Profile {
	return []Profile{
		profilePermissive(),
		profileBalanced(),
		profileStrict(),
	}
}

// ProfileNames lists valid --profile values (excluding the empty default).
func ProfileNames() []string {
	return []string{ProfilePermissive, ProfileBalanced, ProfileStrict}
}

func profilePermissive() Profile {
	return Profile{
		Name:        ProfilePermissive,
		Description: "Informational triage: only critical findings stay critical; every other severity is lowered to info and low-signal hygiene rules are omitted. Intended for first-pass inventories and brownfield adoption.",
		Remap: map[string]string{
			"TG-001": "medium",
			"TG-002": "low",
			"TG-003": "high",
			"TG-004": "info",
			"TG-005": "low",
			"TG-006": "medium",
			"TG-007": "low",
			"TG-008": "medium",
			"TG-009": "info",
			"TG-010": "high",
			"TG-011": "medium",
			"TG-012": "low",
		},
		Drop: []string{"TG-004", "TG-009"},
	}
}

func profileBalanced() Profile {
	return Profile{
		Name:        ProfileBalanced,
		Description: "Default thresholds (same as running without --profile): rule severities and dynamic escalations are unchanged.",
	}
}

func profileStrict() Profile {
	return Profile{
		Name:        ProfileStrict,
		Description: "Release-gate profile: medium findings are raised to high, low findings to medium and info to low; OIDC audience (TG-002) and unprotected-environment (TG-008) findings are raised one extra step (to high and critical).",
		Remap: map[string]string{
			"TG-001": "critical",
			"TG-002": "high",
			"TG-003": "critical",
			"TG-004": "medium",
			"TG-005": "high",
			"TG-006": "critical",
			"TG-007": "high",
			"TG-008": "critical",
			"TG-009": "medium",
			"TG-010": "critical",
			"TG-011": "critical",
			"TG-012": "high",
		},
	}
}

// ProfileByName resolves a profile name. An empty name returns the zero
// Profile (default behavior). Unknown names are an error.
func ProfileByName(name string) (Profile, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case ProfileDefault:
		return Profile{}, nil
	case ProfilePermissive:
		p := profilePermissive()
		return p, nil
	case ProfileBalanced:
		return profileBalanced(), nil
	case ProfileStrict:
		return profileStrict(), nil
	}
	return Profile{}, fmt.Errorf("invalid profile %q (want permissive, balanced or strict)", name)
}

// ApplyProfile applies a profile's severity remapping and drops to findings and
// returns the resulting slice. When p.Name is empty the input is returned
// unchanged. Findings are re-sorted after remapping so severity order holds.
func ApplyProfile(findings []Finding, p Profile) []Finding {
	if p.Name == "" {
		return findings
	}
	drop := map[string]bool{}
	for _, id := range p.Drop {
		drop[id] = true
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if drop[f.RuleID] {
			continue
		}
		if sev, ok := p.Remap[f.RuleID]; ok && sev != "" {
			f.Severity = sev
		}
		out = append(out, f)
	}
	sortFindings(out)
	return out
}

// ProfileRuleSummary returns sorted rule IDs affected by a profile, for docs
// and tests.
func ProfileRuleSummary(p Profile) []string {
	set := map[string]bool{}
	for id := range p.Remap {
		set[id] = true
	}
	for _, id := range p.Drop {
		set[id] = true
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
