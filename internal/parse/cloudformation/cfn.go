// Package cloudformation extracts AWS IAM roles, trust policies and permission
// policies from CloudFormation JSON or YAML templates.
package cloudformation

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
	"gopkg.in/yaml.v3"
)

var skipDirs = map[string]bool{
	".git": true, ".github": true, ".terraform": true, "node_modules": true,
	"vendor": true, "dist": true, "bin": true, ".venv": true, "venv": true, "__pycache__": true,
}

// ParseDir walks root for CloudFormation templates containing IAM resources.
func ParseDir(root string) ([]model.Role, []string, error) {
	var warnings []string
	var paths []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".json" && ext != ".yaml" && ext != ".yml" && ext != ".template" {
			return nil
		}
		info, err := d.Info()
		if err == nil && info.Size() > 2<<20 {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return nil, warnings, err
	}
	sort.Strings(paths)

	var roles []model.Role
	for _, p := range paths {
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, warnings, err
		}
		doc, err := decodeTemplate(rel, data)
		if err != nil {
			// Non-YAML/JSON files are ignored; malformed YAML/JSON is a warning.
			if isYAMLorJSON(rel) {
				warnings = append(warnings, fmt.Sprintf("cloudformation %s: %v", rel, err))
			}
			continue
		}
		doc = normalizeIntrinsics(doc)
		rootMap, ok := doc.(map[string]any)
		if !ok {
			continue
		}
		if !isIAMTemplate(rootMap) {
			continue
		}
		parsed, warns := parseTemplate(rel, rootMap)
		warnings = append(warnings, warns...)
		roles = append(roles, parsed...)
	}
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].Source != roles[j].Source {
			return roles[i].Source < roles[j].Source
		}
		return roles[i].Name < roles[j].Name
	})
	return roles, warnings, nil
}

func isYAMLorJSON(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml" || ext == ".json"
}

func decodeTemplate(path string, data []byte) (any, error) {
	if strings.EqualFold(filepath.Ext(path), ".json") {
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			return nil, err
		}
		return normalizeIntrinsics(v), nil
	}
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return nil, err
	}
	if len(node.Content) == 0 {
		return nil, fmt.Errorf("empty template")
	}
	budget := 200000
	return nodeToAny(node.Content[0], &budget, 0), nil
}

// normalizeIntrinsics renders simple JSON intrinsic functions as strings so
// role references such as {"Ref":"AppRole"} resolve to "AppRole".
func normalizeIntrinsics(v any) any {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 1 {
			if ref, ok := t["Ref"].(string); ok {
				return ref
			}
			if ga, ok := t["Fn::GetAtt"]; ok {
				switch g := ga.(type) {
				case string:
					return g
				case []any:
					if len(g) == 2 {
						return fmt.Sprint(g[0]) + "." + fmt.Sprint(g[1])
					}
				}
			}
		}
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeIntrinsics(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeIntrinsics(val)
		}
		return out
	default:
		return v
	}
}

const maxYAMLDepth = 64

// nodeToAny converts a yaml.Node with bounded alias expansion and depth.
func nodeToAny(n *yaml.Node, budget *int, depth int) any {
	if n == nil || depth > maxYAMLDepth || *budget <= 0 {
		return nil
	}
	*budget--
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil
		}
		return nodeToAny(n.Content[0], budget, depth+1)
	case yaml.AliasNode:
		return nodeToAny(n.Alias, budget, depth+1)
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i].Value
			out[key] = nodeToAny(n.Content[i+1], budget, depth+1)
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			out = append(out, nodeToAny(c, budget, depth+1))
		}
		return out
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return nil
		}
		return n.Value
	default:
		return nil
	}
}

func isIAMTemplate(root map[string]any) bool {
	resources, _ := root["Resources"].(map[string]any)
	if len(resources) == 0 {
		return false
	}
	for _, v := range resources {
		rm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := rm["Type"].(string)
		if strings.HasPrefix(typ, "AWS::IAM::") {
			return true
		}
	}
	return false
}

func parseTemplate(file string, root map[string]any) ([]model.Role, []string) {
	var warnings []string
	resources, _ := root["Resources"].(map[string]any)
	type cfnRole struct {
		role    *model.Role
		logical string
	}
	byLogical := map[string]*cfnRole{}
	byName := map[string]*cfnRole{}
	var order []*cfnRole

	logicalIDs := make([]string, 0, len(resources))
	for id := range resources {
		logicalIDs = append(logicalIDs, id)
	}
	sort.Strings(logicalIDs)

	// Pass 1: roles.
	for _, id := range logicalIDs {
		rm, _ := resources[id].(map[string]any)
		typ, _ := rm["Type"].(string)
		if typ != "AWS::IAM::Role" {
			continue
		}
		props, _ := rm["Properties"].(map[string]any)
		source := fmt.Sprintf("%s: AWS::IAM::Role.%s", file, id)
		role := &model.Role{Source: source}
		name, _ := props["RoleName"].(string)
		if name == "" || strings.Contains(name, "${") || strings.HasPrefix(name, "Fn::") {
			name = id
			warnings = append(warnings, fmt.Sprintf("%s: RoleName is not a literal; using logical ID %q (generated names cannot be matched to workflow role ARNs)", source, id))
		}
		role.Name = name
		if raw, ok := props["AssumeRolePolicyDocument"]; ok {
			if doc, err := policyFromAny(raw); err != nil {
				role.TrustError = "AssumeRolePolicyDocument: " + err.Error()
				warnings = append(warnings, fmt.Sprintf("%s: %s", source, role.TrustError))
			} else {
				role.Trust = doc
			}
		} else {
			role.TrustError = "missing AssumeRolePolicyDocument"
		}
		if arns, ok := stringList(props["ManagedPolicyArns"]); ok {
			for _, arn := range arns {
				att := model.PolicyAttachment{Kind: "managed", ARN: arn, Name: lastSegment(arn), Source: source}
				role.Policies = append(role.Policies, att)
			}
		}
		if inline, ok := props["Policies"].([]any); ok {
			for i, item := range inline {
				im, _ := item.(map[string]any)
				att := model.PolicyAttachment{Kind: "inline", Source: fmt.Sprintf("%s.Policies[%d]", source, i)}
				att.Name, _ = im["PolicyName"].(string)
				if doc, err := policyFromAny(im["PolicyDocument"]); err != nil {
					warnings = append(warnings, fmt.Sprintf("%s: inline policy %q could not be parsed: %v", source, att.Name, err))
					continue
				} else {
					att.Document = &doc
				}
				role.Policies = append(role.Policies, att)
			}
		}
		cr := &cfnRole{role: role, logical: id}
		byLogical[id] = cr
		byName[name] = cr
		order = append(order, cr)
	}
	if len(order) == 0 {
		return nil, warnings
	}

	resolveRole := func(ref string) *model.Role {
		ref = strings.TrimSpace(ref)
		if cr := byName[ref]; cr != nil {
			return cr.role
		}
		if cr := byLogical[ref]; cr != nil {
			return cr.role
		}
		// Handle !Ref / !GetAtt rendered as "MyRole" or "MyRole.Arn".
		if i := strings.Index(ref, "."); i > 0 {
			if cr := byLogical[ref[:i]]; cr != nil {
				return cr.role
			}
		}
		if i := strings.LastIndex(ref, "/"); i >= 0 {
			if cr := byName[ref[i+1:]]; cr != nil {
				return cr.role
			}
		}
		return nil
	}

	// Pass 2: standalone policies.
	for _, id := range logicalIDs {
		rm, _ := resources[id].(map[string]any)
		typ, _ := rm["Type"].(string)
		props, _ := rm["Properties"].(map[string]any)
		source := fmt.Sprintf("%s: %s.%s", file, typ, id)
		switch typ {
		case "AWS::IAM::Policy":
			doc, err := policyFromAny(props["PolicyDocument"])
			name, _ := props["PolicyName"].(string)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s: PolicyDocument could not be parsed: %v", source, err))
				continue
			}
			roleRefs, _ := stringList(props["Roles"])
			for _, ref := range roleRefs {
				role := resolveRole(ref)
				if role == nil {
					warnings = append(warnings, fmt.Sprintf("%s: role %q could not be resolved", source, ref))
					continue
				}
				role.Policies = append(role.Policies, model.PolicyAttachment{Kind: "inline", Name: name, Source: source, Document: &doc})
			}
		case "AWS::IAM::RolePolicy":
			doc, err := policyFromAny(props["PolicyDocument"])
			name, _ := props["PolicyName"].(string)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s: PolicyDocument could not be parsed: %v", source, err))
				continue
			}
			roleName, _ := props["RoleName"].(string)
			role := resolveRole(roleName)
			if role == nil {
				warnings = append(warnings, fmt.Sprintf("%s: role %q could not be resolved", source, roleName))
				continue
			}
			role.Policies = append(role.Policies, model.PolicyAttachment{Kind: "inline", Name: name, Source: source, Document: &doc})
		case "AWS::IAM::ManagedPolicy":
			doc, err := policyFromAny(props["PolicyDocument"])
			name, _ := props["ManagedPolicyName"].(string)
			if name == "" {
				name = id
			}
			roleRefs, _ := stringList(props["Roles"])
			for _, ref := range roleRefs {
				role := resolveRole(ref)
				if role == nil {
					warnings = append(warnings, fmt.Sprintf("%s: role %q could not be resolved", source, ref))
					continue
				}
				att := model.PolicyAttachment{Kind: "customer_managed", Name: name, ARN: "arn:aws:iam::<account>:policy/" + name, Source: source}
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("%s: PolicyDocument could not be parsed: %v", source, err))
				} else {
					att.Document = &doc
				}
				role.Policies = append(role.Policies, att)
			}
		}
	}

	out := make([]model.Role, 0, len(order))
	for _, cr := range order {
		out = append(out, *cr.role)
	}
	return out, warnings
}

func policyFromAny(v any) (model.PolicyDocument, error) {
	if v == nil {
		return model.PolicyDocument{}, fmt.Errorf("missing policy document")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return model.PolicyDocument{}, fmt.Errorf("policy document is not an object")
	}
	if _, hasIntrinsic := m["Fn::Sub"]; hasIntrinsic {
		return model.PolicyDocument{}, fmt.Errorf("intrinsic function policy documents are not evaluated")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return model.PolicyDocument{}, err
	}
	doc, err := model.ParsePolicy(b)
	if err != nil {
		return model.PolicyDocument{}, err
	}
	return doc, nil
}

func stringList(v any) ([]string, bool) {
	switch t := v.(type) {
	case string:
		return []string{t}, true
	case []any:
		var out []string
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func lastSegment(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}
