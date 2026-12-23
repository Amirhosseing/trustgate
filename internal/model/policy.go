package model

import (
	"encoding/json"
	"fmt"
	"strings"
)

// StringList unmarshals either a JSON string or an array of strings.
type StringList []string

// UnmarshalJSON accepts "x", ["x","y"], or null.
func (s *StringList) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "null" || trimmed == "" {
		*s = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []string
		if err := json.Unmarshal(b, &list); err != nil {
			return err
		}
		*s = list
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*s = []string{one}
		return nil
	}
	// Some policies contain numbers/booleans in unlikely places; stringify scalars.
	var scalar any
	if err := json.Unmarshal(b, &scalar); err != nil {
		return err
	}
	*s = []string{fmt.Sprint(scalar)}
	return nil
}

// Principal models the IAM policy Principal element in its common shapes.
type Principal struct {
	Wildcard      bool       `json:"wildcard,omitempty"`
	AWS           StringList `json:"AWS,omitempty"`
	Federated     StringList `json:"Federated,omitempty"`
	Service       StringList `json:"Service,omitempty"`
	CanonicalUser StringList `json:"CanonicalUser,omitempty"`
}

// UnmarshalJSON accepts "*" or an object of type -> string(s).
func (p *Principal) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "null" || trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		if v == "*" {
			p.Wildcard = true
			return nil
		}
		return fmt.Errorf("unsupported principal string %q", v)
	}
	var raw map[string]StringList
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for key, values := range raw {
		switch strings.ToLower(key) {
		case "aws":
			p.AWS = append(p.AWS, values...)
		case "federated":
			p.Federated = append(p.Federated, values...)
		case "service":
			p.Service = append(p.Service, values...)
		case "canonicaluser":
			p.CanonicalUser = append(p.CanonicalUser, values...)
		}
	}
	// {"AWS":"*"} / {"Federated":"*"} is equivalent to "Principal":"*" in IAM.
	// Treat it as a wildcard principal so GitHub-OIDC checks and findings see it.
	if containsExactStar(p.AWS) || containsExactStar(p.Federated) || containsExactStar(p.Service) || containsExactStar(p.CanonicalUser) {
		p.Wildcard = true
	}
	return nil
}

func containsExactStar(list StringList) bool {
	for _, v := range list {
		if strings.TrimSpace(v) == "*" {
			return true
		}
	}
	return false
}

// IsEmpty reports whether the principal has no values.
func (p Principal) IsEmpty() bool {
	return !p.Wildcard && len(p.AWS) == 0 && len(p.Federated) == 0 && len(p.Service) == 0 && len(p.CanonicalUser) == 0
}

// Statement is a normalized IAM policy statement.
type Statement struct {
	Sid          string                           `json:"Sid,omitempty"`
	Effect       string                           `json:"Effect"`
	Principal    Principal                        `json:"Principal,omitempty"`
	NotPrincipal *Principal                       `json:"NotPrincipal,omitempty"`
	Action       StringList                       `json:"Action,omitempty"`
	NotAction    StringList                       `json:"NotAction,omitempty"`
	Resource     StringList                       `json:"Resource,omitempty"`
	NotResource  StringList                       `json:"NotResource,omitempty"`
	Condition    map[string]map[string]StringList `json:"Condition,omitempty"`
}

// IsAllow reports whether the statement has Effect Allow.
func (s Statement) IsAllow() bool { return strings.EqualFold(s.Effect, "Allow") }

// PolicyDocument is an IAM policy document (trust policy or permission policy).
type PolicyDocument struct {
	Version   string      `json:"Version,omitempty"`
	Statement []Statement `json:"Statement"`
}

// UnmarshalJSON accepts Statement as either a single object or an array.
func (d *PolicyDocument) UnmarshalJSON(b []byte) error {
	var raw struct {
		Version   string          `json:"Version"`
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	d.Version = raw.Version
	trimmed := strings.TrimSpace(string(raw.Statement))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		return json.Unmarshal(raw.Statement, &d.Statement)
	}
	var one Statement
	if err := json.Unmarshal(raw.Statement, &one); err != nil {
		return err
	}
	d.Statement = []Statement{one}
	return nil
}

// ParsePolicy parses an IAM policy JSON document.
func ParsePolicy(data []byte) (PolicyDocument, error) {
	var doc PolicyDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return PolicyDocument{}, err
	}
	if doc.Version == "" && len(doc.Statement) == 0 {
		return doc, fmt.Errorf("policy has no Statement")
	}
	return doc, nil
}

// MarshalJSONIndent renders a policy deterministically.
func (d PolicyDocument) MarshalJSONIndent() []byte {
	b, _ := json.MarshalIndent(d, "", "  ")
	return b
}

// ConditionKeys returns sorted operator -> key pairs for deterministic output.
func (s Statement) ConditionKeys() []string {
	var out []string
	ops := make([]string, 0, len(s.Condition))
	for op := range s.Condition {
		ops = append(ops, op)
	}
	sortStrings(ops)
	for _, op := range ops {
		keys := make([]string, 0, len(s.Condition[op]))
		for key := range s.Condition[op] {
			keys = append(keys, key)
		}
		sortStrings(keys)
		for _, key := range keys {
			out = append(out, op+"|"+key+"|"+strings.Join(s.Condition[op][key], ","))
		}
	}
	return out
}

func sortStrings(v []string) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}
