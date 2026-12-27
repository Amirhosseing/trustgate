package checks

import (
	"testing"
)

func sampleFindingsForProfile() []Finding {
	fs := []Finding{
		{ID: "TG-001-aaaaaaaa", RuleID: "TG-001", Severity: "high"},
		{ID: "TG-002-bbbbbbbb", RuleID: "TG-002", Severity: "medium"},
		{ID: "TG-004-cccccccc", RuleID: "TG-004", Severity: "low"},
		{ID: "TG-007-dddddddd", RuleID: "TG-007", Severity: "medium"},
		{ID: "TG-009-eeeeeeee", RuleID: "TG-009", Severity: "low"},
		{ID: "TG-011-ffffffff", RuleID: "TG-011", Severity: "high"},
		{ID: "TG-012-11111111", RuleID: "TG-012", Severity: "high"},
	}
	sortFindings(fs)
	return fs
}

func TestProfileByName(t *testing.T) {
	if _, err := ProfileByName(""); err != nil {
		t.Fatalf("empty profile should be valid: %v", err)
	}
	for _, name := range []string{"permissive", "balanced", "strict", " STRICT "} {
		if _, err := ProfileByName(name); err != nil {
			t.Errorf("profile %q should be valid: %v", name, err)
		}
	}
	for _, bad := range []string{"loose", "off", "none", "strictest"} {
		if _, err := ProfileByName(bad); err == nil {
			t.Errorf("profile %q should be rejected", bad)
		}
	}
}

func TestApplyProfileDefaultUnchanged(t *testing.T) {
	in := sampleFindingsForProfile()
	out := ApplyProfile(in, Profile{})
	if len(out) != len(in) {
		t.Fatalf("default profile changed count: %d -> %d", len(in), len(out))
	}
	for i := range in {
		if in[i].ID != out[i].ID || in[i].Severity != out[i].Severity {
			t.Errorf("default profile changed finding %d: %+v -> %+v", i, in[i], out[i])
		}
	}
}

func TestApplyProfileBalanced(t *testing.T) {
	p, _ := ProfileByName("balanced")
	in := sampleFindingsForProfile()
	out := ApplyProfile(in, p)
	if len(out) != len(in) {
		t.Fatalf("balanced changed count: %d -> %d", len(in), len(out))
	}
	for i := range in {
		if in[i].ID != out[i].ID || in[i].Severity != out[i].Severity {
			t.Errorf("balanced changed finding %d: %+v -> %+v", i, in[i], out[i])
		}
	}
}

func TestApplyProfilePermissive(t *testing.T) {
	p, _ := ProfileByName("permissive")
	out := ApplyProfile(sampleFindingsForProfile(), p)
	// TG-004 and TG-009 are dropped; TG-011 high->medium; TG-002 medium->low;
	// TG-012 high->low; TG-001 high->medium; TG-007 medium->low.
	got := map[string]string{}
	for _, f := range out {
		got[f.RuleID] = f.Severity
		if f.ID == "" || f.ID[:6] != f.RuleID {
			t.Errorf("finding ID changed: %+v", f)
		}
	}
	want := map[string]string{"TG-001": "medium", "TG-002": "low", "TG-007": "low", "TG-011": "medium", "TG-012": "low"}
	if len(got) != len(want) {
		t.Fatalf("permissive kept %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("permissive %s severity = %q, want %q", k, got[k], v)
		}
	}
}

func TestApplyProfileStrict(t *testing.T) {
	p, _ := ProfileByName("strict")
	out := ApplyProfile(sampleFindingsForProfile(), p)
	if len(out) != len(sampleFindingsForProfile()) {
		t.Fatalf("strict dropped findings: %d", len(out))
	}
	got := map[string]string{}
	for _, f := range out {
		got[f.RuleID] = f.Severity
	}
	want := map[string]string{"TG-001": "critical", "TG-002": "high", "TG-004": "medium", "TG-007": "high", "TG-009": "medium", "TG-011": "critical", "TG-012": "high"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("strict %s severity = %q, want %q", k, got[k], v)
		}
	}
	// Sorted by severity: critical findings first.
	for i := 1; i < len(out); i++ {
		if SeverityRank(out[i-1].Severity) > SeverityRank(out[i].Severity) {
			t.Errorf("strict findings not sorted by severity: %+v", out)
		}
	}
}

func TestProfileMetadataCoversAllRules(t *testing.T) {
	rules := Rules()
	for _, p := range Profiles() {
		if p.Name == "" || p.Description == "" {
			t.Errorf("profile missing name/description: %+v", p)
		}
		for id, sev := range p.Remap {
			if _, ok := RuleByID(id); !ok {
				t.Errorf("profile %s remaps unknown rule %s", p.Name, id)
			}
			if SeverityRank(sev) >= len(Severities) {
				t.Errorf("profile %s remaps %s to invalid severity %q", p.Name, id, sev)
			}
		}
		for _, id := range p.Drop {
			if _, ok := RuleByID(id); !ok {
				t.Errorf("profile %s drops unknown rule %s", p.Name, id)
			}
		}
	}
	if len(rules) != 13 {
		t.Errorf("rule count = %d, want 13", len(rules))
	}
	for _, r := range rules {
		if r.ID == "" || r.Title == "" || r.Description == "" || r.Recommendation == "" || len(r.Tags) == 0 {
			t.Errorf("incomplete rule metadata: %+v", r)
		}
	}
}
