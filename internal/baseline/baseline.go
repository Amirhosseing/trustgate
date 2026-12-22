// Package baseline loads a previous trustgate JSON report and marks findings
// that already existed so only new findings fail the scan.
package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/report"
)

// Set is the set of finding IDs recorded in a baseline report.
type Set struct {
	IDs   map[string]bool
	Total int
}

type baselineFile struct {
	Schema   string `json:"schema"`
	Findings []struct {
		ID string `json:"id"`
	} `json:"findings"`
}

// Load reads and validates a previous trustgate JSON report.
func Load(path string) (*Set, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	set, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return set, nil
}

// Parse validates and parses a baseline JSON report.
func Parse(data []byte) (*Set, error) {
	var f baselineFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("invalid baseline JSON: %w", err)
	}
	if f.Schema != report.SchemaV1 {
		return nil, fmt.Errorf("unsupported baseline schema %q (want %s)", f.Schema, report.SchemaV1)
	}
	set := &Set{IDs: map[string]bool{}}
	for i, finding := range f.Findings {
		id := strings.TrimSpace(finding.ID)
		if id == "" {
			return nil, fmt.Errorf("baseline finding #%d has no id", i+1)
		}
		if !set.IDs[id] {
			set.IDs[id] = true
			set.Total++
		}
	}
	return set, nil
}

// Contains reports whether a finding ID was present in the baseline.
func (s *Set) Contains(id string) bool {
	if s == nil {
		return false
	}
	return s.IDs[id]
}

// Apply marks findings as existing (baseline) or new, updates summary counts,
// and records baseline metadata on the report. Existing findings keep their
// full evidence in the report but are excluded from threshold failures.
func (s *Set) Apply(r *report.ScanReport) {
	if s == nil || r == nil {
		return
	}
	newCount, existing := 0, 0
	for i := range r.Findings {
		if s.Contains(r.Findings[i].ID) {
			r.Findings[i].Baseline = true
			r.Findings[i].Status = "existing"
			existing++
		} else {
			r.Findings[i].Baseline = false
			r.Findings[i].Status = "new"
			newCount++
		}
	}
	r.Summary.Findings = len(r.Findings)
	r.Summary.NewFindings = newCount
	r.Summary.ExistingFindings = existing
	r.Baseline = &report.BaselineInfo{
		New:           newCount,
		Existing:      existing,
		BaselineTotal: s.Total,
	}
}
