package schemacheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func schemaFile(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(repoRoot(t), "schemas", name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("schema %s: %v", name, err)
	}
	return p
}

func TestAWSImportAndDriftExamplesValidate(t *testing.T) {
	root := repoRoot(t)
	importSchema := schemaFile(t, "trustgate.aws-import.v1.schema.json")
	driftSchema := schemaFile(t, "trustgate.drift.v1.schema.json")
	importDoc := filepath.Join(root, "examples", "aws-import", "snapshot.json")
	if err := Validate(importSchema, importDoc); err != nil {
		t.Errorf("aws-import snapshot does not validate: %v", err)
	}
	driftDoc := filepath.Join(root, "schemas", "examples", "aws-import", "trustgate.drift.v1.json")
	if err := Validate(driftSchema, driftDoc); err != nil {
		t.Errorf("drift example does not validate: %v", err)
	}
	baselineDoc := filepath.Join(root, "examples", "aws-import", "baseline.json")
	if err := Validate(schemaPath(t), baselineDoc); err != nil {
		t.Errorf("embedded-model baseline report does not validate: %v", err)
	}
}

func TestAWSImportSchemaRejectsBadDocs(t *testing.T) {
	schemaBytes, err := os.ReadFile(schemaFile(t, "trustgate.aws-import.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	good := `{"schema":"trustgate.aws-import/v1","provider":"aws","collected_at":"2026-12-27T00:00:00Z","roles":[{"name":"deploy"}]}`
	if err := ValidateBytes(schemaBytes, []byte(good)); err != nil {
		t.Fatalf("good import should validate: %v", err)
	}
	bad := []string{
		`{"schema":"trustgate.aws-import/v2","provider":"aws","collected_at":"x","roles":[]}`,
		`{"schema":"trustgate.aws-import/v1","provider":"gcp","collected_at":"x","roles":[]}`,
		`{"schema":"trustgate.aws-import/v1","provider":"aws","roles":[]}`,
		`{"schema":"trustgate.aws-import/v1","provider":"aws","collected_at":"x","roles":[{}]}`,
		`{"schema":"trustgate.aws-import/v1","provider":"aws","collected_at":"x","roles":"nope"}`,
	}
	for _, doc := range bad {
		if err := ValidateBytes(schemaBytes, []byte(doc)); err == nil {
			t.Errorf("bad import should fail: %s", doc)
		}
	}
}

func TestDriftSchemaRejectsBadDocs(t *testing.T) {
	schemaBytes, err := os.ReadFile(schemaFile(t, "trustgate.drift.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	good := `{"schema":"trustgate.drift/v1","baseline":"b.json","snapshot":"live","summary":{"added":1,"removed":0,"changed":0},"added":[{"kind":"role","name":"x"}],"removed":[],"changed":[]}`
	if err := ValidateBytes(schemaBytes, []byte(good)); err != nil {
		t.Fatalf("good drift should validate: %v", err)
	}
	bad := []string{
		`{"schema":"trustgate.drift/v2","baseline":"b","snapshot":"live","summary":{"added":0,"removed":0,"changed":0},"added":[],"removed":[],"changed":[]}`,
		`{"schema":"trustgate.drift/v1","baseline":"b","snapshot":"live","summary":{"added":-1,"removed":0,"changed":0},"added":[],"removed":[],"changed":[]}`,
		`{"schema":"trustgate.drift/v1","baseline":"b","snapshot":"live","summary":{"added":0,"removed":0,"changed":0},"added":[{"kind":"bucket","name":"x"}],"removed":[],"changed":[]}`,
		`{"schema":"trustgate.drift/v1","baseline":"b","snapshot":"live","summary":{"added":0,"removed":0,"changed":0},"added":[],"removed":[]}`,
	}
	for _, doc := range bad {
		if err := ValidateBytes(schemaBytes, []byte(doc)); err == nil {
			t.Errorf("bad drift should fail: %s", doc)
		}
	}
}

func TestReportSchemaAdditiveFields(t *testing.T) {
	schemaBytes, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatal(err)
	}
	base, _ := loadExample(t)
	// profile, changed_only and provider validate with valid values.
	doc := mutated(t, base, func(m map[string]any) {
		m["profile"] = "strict"
		m["changed_only"] = map[string]any{"since": "HEAD~1", "files": []string{"infra/main.tf"}, "dropped_findings": 1}
		m["findings"].([]any)[0].(map[string]any)["provider"] = "gcp"
		m["model"] = map[string]any{"roles": []any{}}
	})
	if err := ValidateBytes(schemaBytes, doc); err != nil {
		t.Errorf("additive fields should validate: %v", err)
	}
	badCases := []struct {
		name    string
		mutate  func(map[string]any)
		wantSub string
	}{
		{"unknown profile", func(m map[string]any) { m["profile"] = "loose" }, "is not one of"},
		{"unknown provider", func(m map[string]any) {
			m["findings"].([]any)[0].(map[string]any)["provider"] = "digitalocean"
		}, "is not one of"},
		{"changed_only missing files", func(m map[string]any) {
			m["changed_only"] = map[string]any{"since": "HEAD", "dropped_findings": 0}
		}, `missing required property "files"`},
		{"changed_only negative dropped", func(m map[string]any) {
			m["changed_only"] = map[string]any{"since": "", "files": []string{}, "dropped_findings": -1}
		}, "less than minimum"},
		{"changed_only files wrong type", func(m map[string]any) {
			m["changed_only"] = map[string]any{"since": "", "files": "a.tf", "dropped_findings": 0}
		}, "expected type array"},
		{"model wrong type", func(m map[string]any) { m["model"] = "nope" }, "expected type object"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := mutated(t, base, tc.mutate)
			err := ValidateBytes(schemaBytes, doc)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("err = %v, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestSchemaFilesAreValidJSON(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "schemas")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".schema.json") {
			continue
		}
		n++
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Errorf("%s is not valid JSON: %v", e.Name(), err)
		}
	}
	if n != 3 {
		t.Errorf("found %d schema files, want 3 (report, aws-import, drift)", n)
	}
}
