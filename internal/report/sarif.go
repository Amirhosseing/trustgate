package report

import (
	"encoding/json"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/checks"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	ShortDescription     sarifMessage       `json:"shortDescription"`
	FullDescription      sarifMessage       `json:"fullDescription"`
	Help                 sarifMessage       `json:"help"`
	HelpURI              string             `json:"helpUri"`
	DefaultConfiguration sarifConfiguration `json:"defaultConfiguration"`
	Properties           map[string]any     `json:"properties"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

// RenderSARIF renders findings as SARIF 2.1.0 for GitHub code scanning and other SIEMs.
func RenderSARIF(r ScanReport) ([]byte, error) {
	rules := checks.Rules()
	ruleIndex := map[string]int{}
	var sarifRules []sarifRule
	for i, rule := range rules {
		ruleIndex[rule.ID] = i
		sev := securitySeverity(rule.Severity)
		sarifRules = append(sarifRules, sarifRule{
			ID:                   rule.ID,
			Name:                 rule.Title,
			ShortDescription:     sarifMessage{Text: rule.Title},
			FullDescription:      sarifMessage{Text: rule.Description},
			Help:                 sarifMessage{Text: rule.Description + " Recommendation: " + rule.Recommendation, Markdown: rule.Description + "\n\n**Recommendation:** " + rule.Recommendation},
			HelpURI:              "https://github.com/Amirhosseing/trustgate/blob/main/docs/checks.md#" + strings.ToLower(rule.ID),
			DefaultConfiguration: sarifConfiguration{Level: sarifLevel(rule.Severity)},
			Properties: map[string]any{
				"tags":              rule.Tags,
				"security-severity": sev,
			},
		})
	}
	fileByARN := map[string]string{}
	for _, role := range r.Roles {
		fileByARN[role.ARN] = sourceFile(role.Source)
	}
	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		idx, ok := ruleIndex[f.RuleID]
		if !ok {
			continue
		}
		msg := f.Message
		if f.Recommendation != "" {
			msg += " Recommendation: " + f.Recommendation
		}
		fingerprints := map[string]string{"trustgateFindingId": f.ID}
		if f.Key != "" {
			fingerprints["trustgateFindingKey"] = f.Key
		}
		props := map[string]any{
			"severity": f.Severity, "role": f.Role, "role_arn": f.RoleARN,
			"workflow": f.Workflow, "job": f.Job, "path": f.Path, "evidence": f.Evidence,
		}
		if f.Baseline || f.Status != "" {
			props["baseline"] = f.Baseline
			props["status"] = f.Status
		}
		res := sarifResult{
			RuleID: f.RuleID, RuleIndex: idx, Level: sarifLevel(f.Severity),
			Message:             sarifMessage{Text: msg},
			PartialFingerprints: fingerprints,
			Properties:          props,
		}
		file := f.Workflow
		if file == "" {
			file = fileByARN[f.RoleARN]
		}
		loc := sarifLocation{}
		if file != "" {
			loc.PhysicalLocation = &sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: file}}
		}
		for _, step := range f.Path {
			kind := "resource"
			if i := strings.Index(step, ":"); i > 0 {
				kind = step[:i]
			}
			loc.LogicalLocations = append(loc.LogicalLocations, sarifLogicalLocation{FullyQualifiedName: step, Kind: kind})
		}
		if loc.PhysicalLocation != nil || len(loc.LogicalLocations) > 0 {
			res.Locations = []sarifLocation{loc}
		}
		results = append(results, res)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name: "trustgate", Version: r.Tool.Version,
				InformationURI: "https://github.com/Amirhosseing/trustgate",
				Rules:          sarifRules,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func securitySeverity(severity string) string {
	switch severity {
	case "critical":
		return "9.5"
	case "high":
		return "8.0"
	case "medium":
		return "5.5"
	case "low":
		return "2.5"
	default:
		return "0.0"
	}
}

func sourceFile(source string) string {
	source = strings.TrimSpace(source)
	if i := strings.Index(source, ": "); i > 0 {
		return source[:i]
	}
	return source
}
