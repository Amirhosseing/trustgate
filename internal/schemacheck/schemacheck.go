// Package schemacheck implements a small JSON Schema (draft 2020-12 subset)
// validator used to test TrustGate's published report schema against real
// report output. It depends only on the standard library.
//
// Supported keywords: type (string or array), required, properties, items,
// enum, const, pattern, minimum, maximum, additionalProperties (bool),
// anyOf, oneOf and local $ref pointers (for example #/$defs/finding).
// Annotation keywords such as format, title and description are ignored.
package schemacheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"reflect"
	"regexp"
	"strings"
)

// Validate loads a JSON Schema document and a JSON instance and validates the
// instance against the schema.
func Validate(schemaPath, docPath string) error {
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		return fmt.Errorf("read document: %w", err)
	}
	return ValidateBytes(schemaBytes, docBytes)
}

// ValidateBytes validates a JSON document against a JSON Schema document.
func ValidateBytes(schemaBytes, docBytes []byte) error {
	schema, err := decodeJSON(schemaBytes)
	if err != nil {
		return fmt.Errorf("decode schema: %w", err)
	}
	switch schema.(type) {
	case map[string]any, bool:
	default:
		return fmt.Errorf("schema must be a JSON object or boolean")
	}
	doc, err := decodeJSON(docBytes)
	if err != nil {
		return fmt.Errorf("decode document: %w", err)
	}
	return (&validator{root: schema}).validate(schema, doc, "$")
}

func decodeJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON data")
	}
	return v, nil
}

type validator struct {
	root any
}

func (v *validator) validate(schema, value any, path string) error {
	if allow, ok := schema.(bool); ok {
		if allow {
			return nil
		}
		return fmt.Errorf("%s: value is not allowed by schema", path)
	}
	s, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: invalid schema node", path)
	}

	if ref, ok := s["$ref"]; ok {
		refStr, ok := ref.(string)
		if !ok {
			return fmt.Errorf("%s: invalid $ref", path)
		}
		target, err := v.resolve(refStr)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := v.validate(target, value, path); err != nil {
			return err
		}
	}

	if c, ok := s["const"]; ok && !reflect.DeepEqual(c, value) {
		return fmt.Errorf("%s: value %v does not equal const %v", path, value, c)
	}
	if raw, ok := s["enum"]; ok {
		options, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("%s: invalid enum in schema", path)
		}
		found := false
		for _, option := range options {
			if reflect.DeepEqual(option, value) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value %v is not one of %v", path, value, options)
		}
	}

	if raw, ok := s["type"]; ok {
		want, err := typeList(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		matches := false
		for _, t := range want {
			if typeMatches(t, value) {
				matches = true
				break
			}
		}
		if !matches {
			return fmt.Errorf("%s: expected type %s, got %s", path, strings.Join(want, " or "), typeName(value))
		}
	}

	if obj, ok := value.(map[string]any); ok {
		if raw, ok := s["required"]; ok {
			keys, ok := raw.([]any)
			if !ok {
				return fmt.Errorf("%s: invalid required in schema", path)
			}
			for _, keyVal := range keys {
				key, _ := keyVal.(string)
				if _, present := obj[key]; !present {
					return fmt.Errorf("%s: missing required property %q", path, key)
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		for key, child := range props {
			if childVal, present := obj[key]; present {
				if err := v.validate(child, childVal, path+"."+key); err != nil {
					return err
				}
			}
		}
		if raw, ok := s["additionalProperties"]; ok {
			if allow, isBool := raw.(bool); isBool && !allow {
				for key := range obj {
					if _, known := props[key]; !known {
						return fmt.Errorf("%s: additional property %q is not allowed", path, key)
					}
				}
			}
		}
	}

	if arr, ok := value.([]any); ok {
		if items, ok := s["items"]; ok {
			for i, item := range arr {
				if err := v.validate(items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}

	if str, ok := value.(string); ok {
		if raw, ok := s["pattern"]; ok {
			pattern, ok := raw.(string)
			if !ok {
				return fmt.Errorf("%s: invalid pattern in schema", path)
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("%s: invalid pattern %q: %w", path, pattern, err)
			}
			if !re.MatchString(str) {
				return fmt.Errorf("%s: value %q does not match pattern %q", path, str, pattern)
			}
		}
	}

	if num, ok := value.(json.Number); ok {
		f, err := num.Float64()
		if err != nil {
			return fmt.Errorf("%s: invalid number %q", path, num)
		}
		if raw, ok := s["minimum"]; ok {
			if min, err := schemaNumber(raw); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			} else if f < min {
				return fmt.Errorf("%s: value %s is less than minimum %v", path, num, min)
			}
		}
		if raw, ok := s["maximum"]; ok {
			if max, err := schemaNumber(raw); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			} else if f > max {
				return fmt.Errorf("%s: value %s is greater than maximum %v", path, num, max)
			}
		}
	}

	if raw, ok := s["anyOf"]; ok {
		matched, firstErr, err := v.matchBranches(raw, value, path)
		if err != nil {
			return err
		}
		if matched == 0 {
			return fmt.Errorf("%s: value does not match any anyOf branch (%v)", path, firstErr)
		}
	}
	if raw, ok := s["oneOf"]; ok {
		matched, firstErr, err := v.matchBranches(raw, value, path)
		if err != nil {
			return err
		}
		if matched != 1 {
			if matched == 0 {
				return fmt.Errorf("%s: value does not match any oneOf branch (%v)", path, firstErr)
			}
			return fmt.Errorf("%s: value matches %d oneOf branches, want exactly 1", path, matched)
		}
	}
	return nil
}

func (v *validator) matchBranches(raw, value any, path string) (matched int, firstErr error, err error) {
	branches, ok := raw.([]any)
	if !ok || len(branches) == 0 {
		return 0, nil, fmt.Errorf("%s: branches keyword must be a non-empty array", path)
	}
	for _, branch := range branches {
		if branchErr := v.validate(branch, value, path); branchErr == nil {
			matched++
		} else if firstErr == nil {
			firstErr = branchErr
		}
	}
	return matched, firstErr, nil
}

func (v *validator) resolve(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported $ref %q", ref)
	}
	var cur any = v.root
	for _, token := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("$ref %q: %q is not an object", ref, token)
		}
		cur, ok = obj[token]
		if !ok {
			return nil, fmt.Errorf("$ref %q: missing %q", ref, token)
		}
	}
	return cur, nil
}

func typeList(raw any) ([]string, error) {
	switch t := raw.(type) {
	case string:
		return []string{t}, nil
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("invalid type array in schema")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("invalid type in schema")
	}
}

func typeMatches(want string, value any) bool {
	switch want {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	case "number":
		_, ok := value.(json.Number)
		return ok
	case "integer":
		num, ok := value.(json.Number)
		if !ok {
			return false
		}
		f, err := num.Float64()
		return err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) && math.Trunc(f) == f
	default:
		return false
	}
}

func typeName(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number:
		return "number"
	default:
		return fmt.Sprintf("%T", value)
	}
}

func schemaNumber(raw any) (float64, error) {
	num, ok := raw.(json.Number)
	if !ok {
		return 0, fmt.Errorf("bound must be a number in schema")
	}
	return num.Float64()
}
