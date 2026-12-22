package baseline

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/report"
)

func TestParseAndLoad(t *testing.T) {
	data := []byte(`{
  "schema": "trustgate.report/v1",
  "findings": [
    {"id": "TG-001-aaaaaaaa"},
    {"id": "TG-001-aaaaaaaa"},
    {"id": "TG-002-bbbbbbbb"}
  ]
}`)
	set, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if set.Total != 2 || !set.Contains("TG-001-aaaaaaaa") || !set.Contains("TG-002-bbbbbbbb") || set.Contains("TG-003-cccccccc") {
		t.Errorf("set = %+v", set)
	}
	var nilSet *Set
	if nilSet.Contains("TG-001-aaaaaaaa") {
		t.Error("nil set should not contain findings")
	}

	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.Total != 2 {
		t.Fatalf("Load: set=%+v err=%v", loaded, err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("expected error for missing baseline file")
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{"invalid json", `{not json`},
		{"wrong schema", `{"schema":"other/v1","findings":[]}`},
		{"missing schema", `{"findings":[]}`},
		{"missing id", `{"schema":"trustgate.report/v1","findings":[{"rule_id":"TG-001"}]}`},
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c.data)); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func TestApply(t *testing.T) {
	set := &Set{IDs: map[string]bool{"TG-001-existing": true}, Total: 3}
	r := report.ScanReport{
		Findings: []checks.Finding{
			{ID: "TG-001-existing", RuleID: "TG-001", Severity: "high"},
			{ID: "TG-002-new", RuleID: "TG-002", Severity: "medium"},
		},
		Summary: report.Summary{Findings: 2},
	}
	set.Apply(&r)
	if r.Summary.NewFindings != 1 || r.Summary.ExistingFindings != 1 || r.Summary.Findings != 2 {
		t.Errorf("summary = %+v", r.Summary)
	}
	if !r.Findings[0].Baseline || r.Findings[0].Status != "existing" {
		t.Errorf("existing finding = %+v", r.Findings[0])
	}
	if r.Findings[1].Baseline || r.Findings[1].Status != "new" {
		t.Errorf("new finding = %+v", r.Findings[1])
	}
	if r.Baseline == nil || r.Baseline.New != 1 || r.Baseline.Existing != 1 || r.Baseline.BaselineTotal != 3 {
		t.Errorf("baseline info = %+v", r.Baseline)
	}
	// Nil set is a no-op.
	var nilSet *Set
	before := r.Summary
	nilSet.Apply(&r)
	if r.Summary != before {
		t.Error("nil baseline apply mutated summary")
	}
}
