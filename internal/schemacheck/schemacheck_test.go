package schemacheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func schemaPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "schemas", "trustgate.report.v1.schema.json")
}

func TestSchemaDocumentMetadata(t *testing.T) {
	path := schemaPath(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	if got := schema["$schema"]; got != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %v", got)
	}
	wantID := "https://github.com/Amirhosseing/trustgate/blob/main/schemas/trustgate.report.v1.schema.json"
	if got := schema["$id"]; got != wantID {
		t.Errorf("$id = %v, want %s", got, wantID)
	}
	props, _ := schema["properties"].(map[string]any)
	schemaProp, _ := props["schema"].(map[string]any)
	if got := schemaProp["const"]; got != "trustgate.report/v1" {
		t.Errorf("properties.schema.const = %v", got)
	}
}

func TestPublishedExamplesValidate(t *testing.T) {
	root := repoRoot(t)
	docs, err := filepath.Glob(filepath.Join(root, "schemas", "examples", "*.json"))
	if err != nil {
		t.Fatalf("glob examples: %v", err)
	}
	if len(docs) == 0 {
		t.Fatal("no example reports found in schemas/examples")
	}
	for _, doc := range docs {
		doc := doc
		t.Run(filepath.Base(doc), func(t *testing.T) {
			if err := Validate(schemaPath(t), doc); err != nil {
				t.Errorf("example report does not match schema: %v", err)
			}
		})
	}
}

func loadExample(t *testing.T) (map[string]any, []byte) {
	t.Helper()
	path := filepath.Join(repoRoot(t), "schemas", "examples", "trustgate.report.v1.cross-account-chain.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode example: %v", err)
	}
	return doc, raw
}

func mutated(t *testing.T, base map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	mutate(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReportExampleMutationChecks(t *testing.T) {
	schemaBytes, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatal(err)
	}
	base, raw := loadExample(t)
	if err := ValidateBytes(schemaBytes, raw); err != nil {
		t.Fatalf("base example should validate: %v", err)
	}
	findings, _ := base["findings"].([]any)
	reach, _ := base["reachability"].([]any)
	if len(findings) == 0 || len(reach) == 0 {
		t.Fatal("cross-account-chain example should contain findings and reachability paths")
	}

	cases := []struct {
		name    string
		mutate  func(map[string]any)
		wantSub string
	}{
		{
			name:    "missing required top-level field",
			mutate:  func(m map[string]any) { delete(m, "findings") },
			wantSub: `missing required property "findings"`,
		},
		{
			name:    "wrong schema const",
			mutate:  func(m map[string]any) { m["schema"] = "trustgate.report/v2" },
			wantSub: "does not equal const",
		},
		{
			name:    "unknown severity",
			mutate:  func(m map[string]any) { m["findings"].([]any)[0].(map[string]any)["severity"] = "urgent" },
			wantSub: "is not one of",
		},
		{
			name:    "bad finding id pattern",
			mutate:  func(m map[string]any) { m["findings"].([]any)[0].(map[string]any)["id"] = "finding-1" },
			wantSub: "does not match pattern",
		},
		{
			name:    "wrong field type",
			mutate:  func(m map[string]any) { m["findings"].([]any)[0].(map[string]any)["message"] = 42 },
			wantSub: "expected type string",
		},
		{
			name:    "negative summary count",
			mutate:  func(m map[string]any) { m["summary"].(map[string]any)["critical"] = -1 },
			wantSub: "less than minimum",
		},
		{
			name:    "wrong context_used type",
			mutate:  func(m map[string]any) { m["context_used"] = "yes" },
			wantSub: "expected type boolean",
		},
		{
			name:    "fractional statement index",
			mutate:  func(m map[string]any) { m["reachability"].([]any)[0].(map[string]any)["statement_index"] = 1.5 },
			wantSub: "expected type integer",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			doc := mutated(t, base, tc.mutate)
			err := ValidateBytes(schemaBytes, doc)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error = %q, want substring %q", err, tc.wantSub)
			}
		})
	}

	t.Run("unknown properties are allowed", func(t *testing.T) {
		doc := mutated(t, base, func(m map[string]any) {
			m["future_field"] = map[string]any{"added_in": "v1.x"}
			m["findings"].([]any)[0].(map[string]any)["future_detail"] = []string{"a"}
		})
		if err := ValidateBytes(schemaBytes, doc); err != nil {
			t.Errorf("forward-compatible document should validate: %v", err)
		}
	})
}

func TestValidatorKeywords(t *testing.T) {
	cases := []struct {
		name    string
		schema  string
		doc     string
		wantErr bool
	}{
		{"type string ok", `{"type":"string"}`, `"x"`, false},
		{"type string fail", `{"type":"string"}`, `1`, true},
		{"type union null ok", `{"type":["string","null"]}`, `null`, false},
		{"type union fail", `{"type":["string","null"]}`, `true`, true},
		{"integer accepts integral number", `{"type":"integer"}`, `1.0`, false},
		{"integer rejects fraction", `{"type":"integer"}`, `1.25`, true},
		{"required ok", `{"required":["a"]}`, `{"a":1}`, false},
		{"required fail", `{"required":["a"]}`, `{}`, true},
		{"properties nested fail", `{"properties":{"a":{"type":"string"}}}`, `{"a":3}`, true},
		{"items fail", `{"type":"array","items":{"type":"string"}}`, `["a",2]`, true},
		{"enum ok", `{"enum":["new","existing"]}`, `"new"`, false},
		{"enum fail", `{"enum":["new","existing"]}`, `"old"`, true},
		{"const ok", `{"const":"v1"}`, `"v1"`, false},
		{"const fail", `{"const":"v1"}`, `"v2"`, true},
		{"pattern ok", `{"pattern":"^TG-[0-9]{3}$"}`, `"TG-010"`, false},
		{"pattern fail", `{"pattern":"^TG-[0-9]{3}$"}`, `"TG-10"`, true},
		{"minimum boundary ok", `{"minimum":0}`, `0`, false},
		{"minimum fail", `{"minimum":0}`, `-1`, true},
		{"maximum boundary ok", `{"maximum":5}`, `5`, false},
		{"maximum fail", `{"maximum":5}`, `6`, true},
		{"additionalProperties false fail", `{"properties":{"a":{}},"additionalProperties":false}`, `{"a":1,"b":2}`, true},
		{"additionalProperties false ok", `{"properties":{"a":{}},"additionalProperties":false}`, `{"a":1}`, false},
		{"additionalProperties default allows", `{"properties":{"a":{}}}`, `{"a":1,"b":2}`, false},
		{"anyOf ok", `{"anyOf":[{"type":"string"},{"type":"integer"}]}`, `3`, false},
		{"anyOf fail", `{"anyOf":[{"type":"string"},{"type":"integer"}]}`, `false`, true},
		{"oneOf ok", `{"oneOf":[{"type":"number"},{"type":"string"}]}`, `3`, false},
		{"oneOf zero fail", `{"oneOf":[{"type":"number"},{"type":"string"}]}`, `false`, true},
		{"oneOf multiple fail", `{"oneOf":[{"minimum":0},{"maximum":10}]}`, `5`, true},
		{"ref ok", `{"$defs":{"s":{"type":"string"}},"$ref":"#/$defs/s"}`, `"ok"`, false},
		{"ref fail", `{"$defs":{"s":{"type":"string"}},"$ref":"#/$defs/s"}`, `1`, true},
		{"boolean schema true", `true`, `123`, false},
		{"boolean schema false", `false`, `123`, true},
		{"trailing JSON rejected", `{"type":"string"}`, `"a" "b"`, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateBytes([]byte(tc.schema), []byte(tc.doc))
			if tc.wantErr && err == nil {
				t.Errorf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}
