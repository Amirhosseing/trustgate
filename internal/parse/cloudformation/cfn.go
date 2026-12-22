// Package cloudformation extracts AWS IAM roles, trust policies and permission
// policies from CloudFormation JSON or YAML templates.
package cloudformation

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
		rootMap, ok := doc.(map[string]any)
		if !ok {
			continue
		}
		rootMap, _ = normalizeIntrinsics(rootMap, parameterDefaults(rootMap)).(map[string]any)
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
		return v, nil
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

// parameterDefaults extracts literal template parameter defaults so Ref and
// Fn::Sub can resolve them offline.
func parameterDefaults(root map[string]any) map[string]string {
	out := map[string]string{}
	params, _ := root["Parameters"].(map[string]any)
	for name, v := range params {
		pm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if s, ok := scalarString(pm["Default"]); ok && s != "" {
			out[name] = s
		}
	}
	return out
}

// normalizeIntrinsics renders simple JSON intrinsic functions as strings so
// role references such as {"Ref":"AppRole"} resolve to "AppRole" (or to the
// parameter default when Ref targets a template parameter).
func normalizeIntrinsics(v any, params map[string]string) any {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 1 {
			if ref, ok := t["Ref"].(string); ok {
				if def, ok := params[ref]; ok {
					return def
				}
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
			out[k] = normalizeIntrinsics(val, params)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeIntrinsics(val, params)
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
	// CloudFormation YAML short-form intrinsics (!Ref, !Sub, !GetAtt, ...) are
	// represented as YAML tags. Convert them to their long-form maps so they go
	// through the same normalization and Fn::Sub evaluation as JSON templates.
	if strings.HasPrefix(n.Tag, "!") && !strings.HasPrefix(n.Tag, "!!") && n.Tag != "!" {
		tag := strings.TrimPrefix(n.Tag, "!")
		key := "Fn::" + tag
		switch strings.ToLower(tag) {
		case "ref":
			key = "Ref"
		case "condition":
			key = "Condition"
		}
		copied := *n
		copied.Tag = ""
		val := nodeToAny(&copied, budget, depth+1)
		return map[string]any{key: val}
	}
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
	sub := newSubEvaluator(root)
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
			if doc, err := policyFromAny(raw, sub); err != nil {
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
				if doc, err := policyFromAny(im["PolicyDocument"], sub); err != nil {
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
			doc, err := policyFromAny(props["PolicyDocument"], sub)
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
			doc, err := policyFromAny(props["PolicyDocument"], sub)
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
			doc, err := policyFromAny(props["PolicyDocument"], sub)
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
	if len(sub.unresolved) > 0 {
		names := make([]string, 0, len(sub.unresolved))
		for name := range sub.unresolved {
			names = append(names, "${"+name+"}")
		}
		sort.Strings(names)
		warnings = append(warnings, fmt.Sprintf("%s: Fn::Sub placeholder(s) not resolved offline: %s", file, strings.Join(names, ", ")))
	}
	return out, warnings
}

func policyFromAny(v any, sub *subEvaluator) (model.PolicyDocument, error) {
	if v == nil {
		return model.PolicyDocument{}, fmt.Errorf("missing policy document")
	}
	resolved, err := sub.resolvePolicyValue(v)
	if err != nil {
		return model.PolicyDocument{}, err
	}
	if s, ok := resolved.(string); ok {
		// A top-level Fn::Sub policy document resolves to a JSON string.
		doc, err := model.ParsePolicy([]byte(s))
		if err != nil {
			return model.PolicyDocument{}, fmt.Errorf("Fn::Sub policy document is not valid policy JSON: %w", err)
		}
		return doc, nil
	}
	m, ok := resolved.(map[string]any)
	if !ok {
		return model.PolicyDocument{}, fmt.Errorf("policy document is not an object")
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

// subEvaluator resolves CloudFormation Fn::Sub values inside IAM policy
// documents using template parameter defaults, explicit mappings, resource
// references and the deterministic pseudo parameters. Unresolved placeholders
// are kept literally and reported as warnings.
type subEvaluator struct {
	params     map[string]string
	resources  map[string]map[string]any
	unresolved map[string]bool
}

func newSubEvaluator(root map[string]any) *subEvaluator {
	e := &subEvaluator{
		params:     parameterDefaults(root),
		resources:  map[string]map[string]any{},
		unresolved: map[string]bool{},
	}
	if res, ok := root["Resources"].(map[string]any); ok {
		for id, v := range res {
			if rm, ok := v.(map[string]any); ok {
				e.resources[id] = rm
			}
		}
	}
	return e
}

// resolvePolicyValue recursively evaluates Fn::Sub maps inside a policy value.
func (e *subEvaluator) resolvePolicyValue(v any) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 1 {
			if raw, ok := t["Fn::Sub"]; ok {
				return e.evalSub(raw)
			}
		}
		out := make(map[string]any, len(t))
		for k, val := range t {
			rv, err := e.resolvePolicyValue(val)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			rv, err := e.resolvePolicyValue(val)
			if err != nil {
				return nil, err
			}
			out[i] = rv
		}
		return out, nil
	default:
		return v, nil
	}
}

func (e *subEvaluator) evalSub(raw any) (string, error) {
	tmpl := ""
	local := map[string]string{}
	switch t := raw.(type) {
	case string:
		tmpl = t
	case []any:
		if len(t) < 1 || len(t) > 2 {
			return "", fmt.Errorf("Fn::Sub expects a string or [string, mapping]")
		}
		s, ok := t[0].(string)
		if !ok {
			return "", fmt.Errorf("Fn::Sub template must be a string")
		}
		tmpl = s
		if len(t) == 2 {
			mapping, ok := t[1].(map[string]any)
			if !ok {
				return "", fmt.Errorf("Fn::Sub mapping must be an object")
			}
			keys := make([]string, 0, len(mapping))
			for k := range mapping {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				sv, ok := e.mappingValue(mapping[k])
				if !ok {
					return "", fmt.Errorf("Fn::Sub mapping value for %q is not a scalar", k)
				}
				local[k] = sv
			}
		}
	default:
		return "", fmt.Errorf("Fn::Sub expects a string or [string, mapping]")
	}
	return e.substitute(tmpl, local), nil
}

func (e *subEvaluator) mappingValue(v any) (string, bool) {
	s, ok := scalarString(v)
	if !ok {
		return "", false
	}
	if res, ok := e.resources[s]; ok {
		return e.resourceRef(s, res), true
	}
	if i := strings.Index(s, "."); i > 0 {
		if res, ok := e.resources[s[:i]]; ok {
			if out, ok := e.resourceAttr(s[:i], res, s[i+1:]); ok {
				return out, true
			}
		}
	}
	return s, true
}

var subPlaceholderRe = regexp.MustCompile(`\$\{([^}]*)\}`)

func (e *subEvaluator) substitute(tmpl string, local map[string]string) string {
	return subPlaceholderRe.ReplaceAllStringFunc(tmpl, func(match string) string {
		inner := match[2 : len(match)-1]
		if strings.HasPrefix(inner, "!") {
			// ${!Literal} is CloudFormation's escape for a literal ${Literal}.
			return "${" + inner[1:] + "}"
		}
		name := strings.TrimSpace(inner)
		if name == "" {
			return match
		}
		if v, ok := local[name]; ok {
			return v
		}
		if v, ok := e.params[name]; ok {
			return v
		}
		if v, ok := e.resolvePlaceholder(name); ok {
			return v
		}
		e.unresolved[name] = true
		return match
	})
}

func (e *subEvaluator) resolvePlaceholder(name string) (string, bool) {
	switch name {
	case "AWS::Partition":
		return "aws", true
	case "AWS::URLSuffix":
		return "amazonaws.com", true
	}
	if i := strings.Index(name, "."); i > 0 {
		logical, attr := name[:i], name[i+1:]
		if res, ok := e.resources[logical]; ok {
			return e.resourceAttr(logical, res, attr)
		}
		return "", false
	}
	if res, ok := e.resources[name]; ok {
		return e.resourceRef(name, res), true
	}
	return "", false
}

func (e *subEvaluator) resourceRef(logical string, res map[string]any) string {
	typ, _ := res["Type"].(string)
	props, _ := res["Properties"].(map[string]any)
	switch typ {
	case "AWS::IAM::Role":
		if name, ok := literalString(props["RoleName"]); ok {
			return name
		}
	case "AWS::S3::Bucket":
		if name, ok := literalString(props["BucketName"]); ok {
			return name
		}
	}
	return logical
}

func (e *subEvaluator) resourceAttr(logical string, res map[string]any, attr string) (string, bool) {
	typ, _ := res["Type"].(string)
	props, _ := res["Properties"].(map[string]any)
	switch typ {
	case "AWS::IAM::Role":
		if attr == "Arn" {
			name, ok := literalString(props["RoleName"])
			if !ok {
				name = logical
			}
			path := ""
			if p, ok := literalString(props["Path"]); ok {
				if trimmed := strings.Trim(p, "/"); trimmed != "" {
					path = trimmed + "/"
				}
			}
			return "arn:aws:iam::<unknown-account>:role/" + path + name, true
		}
	case "AWS::S3::Bucket":
		name, ok := literalString(props["BucketName"])
		if !ok {
			name = strings.ToLower(logical)
		}
		switch attr {
		case "Arn":
			return "arn:aws:s3:::" + name, true
		case "DomainName":
			return name + ".s3.amazonaws.com", true
		}
	}
	return "", false
}

func literalString(v any) (string, bool) {
	s, ok := scalarString(v)
	if !ok || s == "" || strings.Contains(s, "${") || strings.HasPrefix(s, "Fn::") {
		return "", false
	}
	return s, true
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int:
		return strconv.Itoa(t), true
	case json.Number:
		return t.String(), true
	default:
		return "", false
	}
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
