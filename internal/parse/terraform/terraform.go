// Package terraform extracts AWS IAM roles, trust policies and permission
// policies from Terraform HCL. It evaluates literal values, jsonencode(),
// common data.aws_iam_policy_document blocks and resolves resource references.
package terraform

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

var skipDirs = map[string]bool{
	".git": true, ".terraform": true, "node_modules": true, "vendor": true,
	"dist": true, "bin": true, ".venv": true, "venv": true, "__pycache__": true,
}

type parsedFile struct {
	rel  string
	body *hclsyntax.Body
}

type tfResource struct {
	typ   string
	name  string
	file  string
	block *hclsyntax.Block
}

type customerPolicy struct {
	key    string
	name   string
	doc    *model.PolicyDocument
	source string
	docErr string
}

// ParseDir parses all .tf files under root (recursively, skipping vendor/build dirs)
// and returns AWS IAM roles plus warnings. Use ParseFacts to also obtain GCP
// Workload Identity Federation and Azure federated credential facts.
func ParseDir(root string) ([]model.Role, []string, error) {
	facts, err := ParseFacts(root)
	return facts.Roles, facts.Warnings, err
}

// ParseFacts parses all .tf files under root and returns AWS IAM roles plus
// GCP/Azure federated identity facts and warnings.
func ParseFacts(root string) (Facts, error) {
	facts, err := parseFacts(root)
	if err != nil {
		return facts, err
	}
	return facts, nil
}

func parseFacts(root string) (Facts, error) {
	var facts Facts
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
		if strings.HasSuffix(strings.ToLower(d.Name()), ".tf") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return facts, err
	}
	sort.Strings(paths)

	var files []parsedFile
	for _, p := range paths {
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if info, err := os.Stat(p); err == nil && info.Size() > 2<<20 {
			warnings = append(warnings, fmt.Sprintf("terraform %s exceeds 2 MiB and was skipped", rel))
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return facts, err
		}
		f, diags := hclsyntax.ParseConfig(data, rel, hcl.Pos{Line: 1, Column: 1})
		if diags.HasErrors() {
			warnings = append(warnings, fmt.Sprintf("terraform %s: %s", rel, compactDiags(diags)))
			continue
		}
		body, ok := f.Body.(*hclsyntax.Body)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("terraform %s: unsupported body type", rel))
			continue
		}
		files = append(files, parsedFile{rel: rel, body: body})
	}

	// Collect resource and data blocks.
	var resources []tfResource
	var dataBlocks []tfResource
	for _, f := range files {
		for _, b := range f.body.Blocks {
			switch b.Type {
			case "resource":
				if len(b.Labels) >= 2 {
					resources = append(resources, tfResource{typ: b.Labels[0], name: b.Labels[1], file: f.rel, block: b})
				}
			case "data":
				if len(b.Labels) >= 2 {
					dataBlocks = append(dataBlocks, tfResource{typ: b.Labels[0], name: b.Labels[1], file: f.rel, block: b})
				}
			}
		}
	}

	ctx := buildEvalContext(files)

	// Build data.aws_iam_policy_document.*.json values.
	docJSON := map[string]cty.Value{}
	var dataWarnings []string
	for _, db := range dataBlocks {
		if db.typ != "aws_iam_policy_document" {
			continue
		}
		doc, ok, warns := buildPolicyDocument(db.block, ctx, db.file)
		dataWarnings = append(dataWarnings, warns...)
		if !ok {
			continue
		}
		docJSON[db.name] = cty.StringVal(doc)
	}
	if len(docJSON) > 0 {
		attrVals := map[string]cty.Value{}
		for name, js := range docJSON {
			attrVals[name] = cty.ObjectVal(map[string]cty.Value{"json": js})
		}
		variables := ctx.Variables
		if variables == nil {
			variables = map[string]cty.Value{}
		}
		variables["data"] = cty.ObjectVal(map[string]cty.Value{
			"aws_iam_policy_document": cty.ObjectVal(attrVals),
		})
		ctx.Variables = variables
	}
	warnings = append(warnings, dataWarnings...)

	// Non-AWS federated identity facts (GCP WIF, Azure federated credentials).
	fedFacts, fedWarnings := parseFederationResources(resources, ctx)
	warnings = append(warnings, fedWarnings...)

	rolesByKey := map[string]*model.Role{}
	var roles []*model.Role
	policiesByKey := map[string]*customerPolicy{}

	// Pass 1: aws_iam_role and aws_iam_policy.
	for _, r := range resources {
		switch r.typ {
		case "aws_iam_role":
			source := fmt.Sprintf("%s: aws_iam_role.%s", r.file, r.name)
			role := &model.Role{Source: source}
			name, ok := evalStringStrict(r.block.Body.Attributes["name"], ctx)
			if !ok || name == "" {
				name = r.name
				warnings = append(warnings, fmt.Sprintf("%s: role name is not a literal; using resource label %q", source, r.name))
			}
			if pathAttr, ok := r.block.Body.Attributes["path"]; ok {
				if p, ok := evalStringStrict(pathAttr, ctx); ok {
					p = strings.Trim(p, "/")
					if p != "" {
						name = p + "/" + name
					}
				}
			}
			role.Name = name
			if attr, ok := r.block.Body.Attributes["assume_role_policy"]; ok {
				js, ok := evalStringRef(attr.Expr, ctx)
				if !ok {
					role.TrustError = "assume_role_policy could not be evaluated offline"
				} else if doc, err := model.ParsePolicy([]byte(js)); err != nil {
					role.TrustError = "assume_role_policy is not valid policy JSON: " + err.Error()
					warnings = append(warnings, fmt.Sprintf("%s: %s", source, role.TrustError))
				} else {
					role.Trust = doc
				}
			} else {
				role.TrustError = "missing assume_role_policy"
			}
			if attr, ok := r.block.Body.Attributes["managed_policy_arns"]; ok {
				refs, ok := evalStringList(attr.Expr, ctx)
				if !ok {
					warnings = append(warnings, fmt.Sprintf("%s: managed_policy_arns could not be evaluated", source))
				}
				for _, ref := range refs {
					role.Policies = append(role.Policies, resolvePolicyRef(ref, policiesByKey, source))
				}
			}
			rolesByKey[r.name] = role
			roles = append(roles, role)

		case "aws_iam_policy":
			source := fmt.Sprintf("%s: aws_iam_policy.%s", r.file, r.name)
			cp := &customerPolicy{key: r.name, source: source}
			if attr, ok := r.block.Body.Attributes["name"]; ok {
				if name, ok := evalStringStrict(attr, ctx); ok && name != "" {
					cp.name = name
				}
			}
			if cp.name == "" {
				cp.name = r.name
			}
			if attr, ok := r.block.Body.Attributes["policy"]; ok {
				js, ok := evalStringRef(attr.Expr, ctx)
				if !ok {
					cp.docErr = "policy could not be evaluated offline"
					warnings = append(warnings, fmt.Sprintf("%s: %s", source, cp.docErr))
				} else if doc, err := model.ParsePolicy([]byte(js)); err != nil {
					cp.docErr = "policy is not valid JSON: " + err.Error()
					warnings = append(warnings, fmt.Sprintf("%s: %s", source, cp.docErr))
				} else {
					cp.doc = &doc
				}
			} else {
				cp.docErr = "missing policy attribute"
			}
			policiesByKey[r.name] = cp
		}
	}

	// Pass 2: attachments and inline role policies, after policies exist.
	for _, r := range resources {
		source := fmt.Sprintf("%s: %s.%s", r.file, r.typ, r.name)
		switch r.typ {
		case "aws_iam_role_policy":
			role := resolveRoleRef(optionalRef(r.block.Body.Attributes["role"], ctx), rolesByKey, roles)
			if role == nil {
				warnings = append(warnings, fmt.Sprintf("%s: role reference could not be resolved", source))
				continue
			}
			att := model.PolicyAttachment{Kind: "inline", Source: source}
			if attr, ok := r.block.Body.Attributes["name"]; ok {
				att.Name, _ = evalStringStrict(attr, ctx)
			}
			if attr, ok := r.block.Body.Attributes["policy"]; ok {
				js, ok := evalStringRef(attr.Expr, ctx)
				if !ok {
					warnings = append(warnings, fmt.Sprintf("%s: inline policy could not be evaluated", source))
					continue
				}
				doc, err := model.ParsePolicy([]byte(js))
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("%s: inline policy is not valid JSON: %v", source, err))
					continue
				}
				att.Document = &doc
				role.Policies = append(role.Policies, att)
			}

		case "aws_iam_role_policy_attachment":
			role := resolveRoleRef(optionalRef(r.block.Body.Attributes["role"], ctx), rolesByKey, roles)
			if role == nil {
				warnings = append(warnings, fmt.Sprintf("%s: role reference could not be resolved", source))
				continue
			}
			ref := optionalRef(r.block.Body.Attributes["policy_arn"], ctx)
			if ref == "" {
				warnings = append(warnings, fmt.Sprintf("%s: missing policy_arn", source))
				continue
			}
			role.Policies = append(role.Policies, resolvePolicyRef(ref, policiesByKey, source))

		case "aws_iam_role_policy_attachments_exclusive":
			role := resolveRoleRef(optionalRef(r.block.Body.Attributes["role"], ctx), rolesByKey, roles)
			if role == nil {
				warnings = append(warnings, fmt.Sprintf("%s: role reference could not be resolved", source))
				continue
			}
			attr, ok := r.block.Body.Attributes["policy_arns"]
			if !ok {
				continue
			}
			refs, ok := evalStringList(attr.Expr, ctx)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("%s: policy_arns could not be evaluated", source))
				continue
			}
			for _, ref := range refs {
				role.Policies = append(role.Policies, resolvePolicyRef(ref, policiesByKey, source))
			}

		case "aws_iam_policy_attachment":
			attr, ok := r.block.Body.Attributes["roles"]
			if !ok {
				continue
			}
			refs, ok := evalStringList(attr.Expr, ctx)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("%s: roles list could not be evaluated", source))
				continue
			}
			ref := optionalRef(r.block.Body.Attributes["policy_arn"], ctx)
			if ref == "" {
				warnings = append(warnings, fmt.Sprintf("%s: missing policy_arn", source))
				continue
			}
			for _, rr := range refs {
				role := resolveRoleRef(rr, rolesByKey, roles)
				if role == nil {
					warnings = append(warnings, fmt.Sprintf("%s: role reference %q could not be resolved", source, rr))
					continue
				}
				role.Policies = append(role.Policies, resolvePolicyRef(ref, policiesByKey, source))
			}
		}
	}

	out := make([]model.Role, 0, len(roles))
	for _, r := range roles {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Name < out[j].Name
	})
	facts.Roles = out
	facts.GCPProviders = fedFacts.GCPProviders
	facts.GCPServiceAccounts = fedFacts.GCPServiceAccounts
	facts.GCPBindings = fedFacts.GCPBindings
	facts.AzureIdentities = fedFacts.AzureIdentities
	facts.AzureFederatedCredentials = fedFacts.AzureFederatedCredentials
	facts.AzureRoleAssignments = fedFacts.AzureRoleAssignments
	facts.Warnings = warnings
	return facts, nil
}

func baseEvalContext() *hcl.EvalContext {
	return &hcl.EvalContext{
		Functions: map[string]function.Function{
			"jsonencode": jsonencodeFunc,
		},
	}
}

// buildEvalContext resolves top-level variable defaults and locals blocks with
// pure offline evaluation so policy documents can reference var.x, local.y and
// string interpolation. Locals are resolved iteratively to support references
// between them; anything that cannot be evaluated is omitted rather than guessed.
func buildEvalContext(files []parsedFile) *hcl.EvalContext {
	base := baseEvalContext()
	ctx := baseEvalContext()
	vars := map[string]cty.Value{}
	for _, f := range files {
		for _, b := range f.body.Blocks {
			if b.Type != "variable" || len(b.Labels) < 1 {
				continue
			}
			name := b.Labels[0]
			if _, exists := vars[name]; exists {
				continue
			}
			attr, ok := b.Body.Attributes["default"]
			if !ok {
				continue
			}
			v, diags := attr.Expr.Value(base)
			if diags.HasErrors() || v == cty.NilVal || !v.IsKnown() || v.IsNull() {
				continue
			}
			vars[name] = v
		}
	}

	type localDef struct {
		name string
		expr hcl.Expression
	}
	var localsDefs []localDef
	seenLocal := map[string]bool{}
	for _, f := range files {
		for _, b := range f.body.Blocks {
			if b.Type != "locals" {
				continue
			}
			names := make([]string, 0, len(b.Body.Attributes))
			for name := range b.Body.Attributes {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if seenLocal[name] {
					continue
				}
				seenLocal[name] = true
				localsDefs = append(localsDefs, localDef{name: name, expr: b.Body.Attributes[name].Expr})
			}
		}
	}

	locals := map[string]cty.Value{}
	setEvalVariables(ctx, vars, locals)
	for progress := true; progress; {
		progress = false
		for _, ld := range localsDefs {
			if _, done := locals[ld.name]; done {
				continue
			}
			v, diags := ld.expr.Value(ctx)
			if diags.HasErrors() || v == cty.NilVal || !v.IsKnown() || v.IsNull() {
				continue
			}
			locals[ld.name] = v
			setEvalVariables(ctx, vars, locals)
			progress = true
		}
	}
	return ctx
}

func setEvalVariables(ctx *hcl.EvalContext, vars, locals map[string]cty.Value) {
	variables := map[string]cty.Value{}
	if len(vars) > 0 {
		variables["var"] = cty.ObjectVal(vars)
	}
	if len(locals) > 0 {
		variables["local"] = cty.ObjectVal(locals)
	}
	ctx.Variables = variables
}

var jsonencodeFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "val", Type: cty.DynamicPseudoType}},
	Type:   function.StaticReturnType(cty.String),
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		b, err := ctyjson.Marshal(args[0], args[0].Type())
		if err != nil {
			return cty.UnknownVal(cty.String), err
		}
		return cty.StringVal(string(b)), nil
	},
})

func compactDiags(diags hcl.Diagnostics) string {
	var parts []string
	for _, d := range diags {
		if d.Severity == hcl.DiagError {
			loc := ""
			if d.Subject != nil {
				loc = fmt.Sprintf("line %d: ", d.Subject.Start.Line)
			}
			parts = append(parts, loc+d.Summary+": "+d.Detail)
		}
	}
	if len(parts) == 0 {
		return "parse error"
	}
	return strings.Join(parts, "; ")
}

func optionalRef(attr *hclsyntax.Attribute, ctx *hcl.EvalContext) string {
	if attr == nil {
		return ""
	}
	s, _ := evalStringRef(attr.Expr, ctx)
	return s
}

// evalStringStrict evaluates a string attribute; no traversal fallback.
func evalStringStrict(attr *hclsyntax.Attribute, ctx *hcl.EvalContext) (string, bool) {
	if attr == nil {
		return "", false
	}
	v, diags := attr.Expr.Value(ctx)
	if diags.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return "", false
	}
	return v.AsString(), true
}

// evalStringRef evaluates an expression to a string and falls back to the
// literal traversal text (for resource references such as aws_iam_role.x.name).
func evalStringRef(expr hcl.Expression, ctx *hcl.EvalContext) (string, bool) {
	if expr == nil {
		return "", false
	}
	v, diags := expr.Value(ctx)
	if !diags.HasErrors() && v.IsKnown() && !v.IsNull() && v.Type() == cty.String {
		return v.AsString(), true
	}
	if ref, ok := traversalString(expr); ok {
		return ref, true
	}
	return "", false
}

func evalStringList(expr hcl.Expression, ctx *hcl.EvalContext) ([]string, bool) {
	if expr == nil {
		return nil, false
	}
	v, diags := expr.Value(ctx)
	if !diags.HasErrors() && v.IsKnown() && !v.IsNull() {
		if list, err := ctyToStrings(v); err == nil {
			return list, true
		}
	}
	if exprs, diags := hcl.ExprList(expr); !diags.HasErrors() {
		var out []string
		for _, e := range exprs {
			s, ok := evalStringRef(e, ctx)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	if s, ok := evalStringRef(expr, ctx); ok {
		return []string{s}, true
	}
	return nil, false
}

func ctyToStrings(v cty.Value) ([]string, error) {
	if !v.IsKnown() || v.IsNull() {
		return nil, fmt.Errorf("unknown or null value")
	}
	t := v.Type()
	if t == cty.String {
		return []string{v.AsString()}, nil
	}
	if t.IsListType() || t.IsTupleType() || t.IsSetType() {
		var out []string
		it := v.ElementIterator()
		for it.Next() {
			_, ev := it.Element()
			if !ev.IsKnown() || ev.IsNull() || ev.Type() != cty.String {
				return nil, fmt.Errorf("non-string list element")
			}
			out = append(out, ev.AsString())
		}
		return out, nil
	}
	return nil, fmt.Errorf("not a string list")
}

func traversalString(expr hcl.Expression) (string, bool) {
	traversal, diags := hcl.AbsTraversalForExpr(expr)
	if diags.HasErrors() || len(traversal) == 0 {
		return "", false
	}
	var parts []string
	for _, step := range traversal {
		switch t := step.(type) {
		case hcl.TraverseRoot:
			parts = append(parts, t.Name)
		case hcl.TraverseAttr:
			parts = append(parts, t.Name)
		default:
			return "", false
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "."), true
}

func resolveRoleRef(ref string, byKey map[string]*model.Role, ordered []*model.Role) *model.Role {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	if key, ok := resourceKey(ref, "aws_iam_role"); ok {
		if r := byKey[key]; r != nil {
			return r
		}
	}
	for _, r := range ordered {
		if r.Name == ref {
			return r
		}
	}
	for _, r := range ordered {
		if ref == "aws_iam_role."+r.Name || strings.HasSuffix(ref, "/"+r.Name) && strings.HasPrefix(ref, "aws_iam_role.") {
			return r
		}
	}
	return nil
}

func resolvePolicyRef(ref string, policies map[string]*customerPolicy, source string) model.PolicyAttachment {
	ref = strings.TrimSpace(ref)
	if key, ok := resourceKey(ref, "aws_iam_policy"); ok {
		if cp := policies[key]; cp != nil {
			att := model.PolicyAttachment{Kind: "customer_managed", Name: cp.name, Source: cp.source, Document: cp.doc}
			if cp.name != "" {
				att.ARN = "arn:aws:iam::<account>:policy/" + cp.name
			}
			return att
		}
	}
	att := model.PolicyAttachment{Kind: "managed", ARN: ref, Source: source}
	if idx := strings.LastIndex(ref, "/"); idx >= 0 {
		att.Name = ref[idx+1:]
	} else {
		att.Name = ref
	}
	return att
}

// resourceKey extracts "name" from "aws_iam_role.name.attr".
func resourceKey(ref, resourceType string) (string, bool) {
	parts := strings.Split(ref, ".")
	if len(parts) >= 2 && parts[0] == resourceType {
		return parts[1], true
	}
	return "", false
}

// buildPolicyDocument converts a data "aws_iam_policy_document" block into JSON.
func buildPolicyDocument(block *hclsyntax.Block, ctx *hcl.EvalContext, file string) (string, bool, []string) {
	var warnings []string
	body := block.Body
	for _, unsupported := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
		if _, ok := body.Attributes[unsupported]; ok {
			warnings = append(warnings, fmt.Sprintf("%s: data.aws_iam_policy_document.%s uses %s, which is not evaluated", file, block.Labels[1], unsupported))
		}
	}
	var statements []any
	for _, nb := range body.Blocks {
		if nb.Type != "statement" {
			continue
		}
		stmt := map[string]any{}
		effect := "Allow"
		if a, ok := nb.Body.Attributes["effect"]; ok {
			if v, ok := evalStringStrict(a, ctx); ok && v != "" {
				effect = v
			}
		}
		stmt["Effect"] = effect
		if a, ok := nb.Body.Attributes["sid"]; ok {
			if v, ok := evalStringStrict(a, ctx); ok {
				stmt["Sid"] = v
			}
		}
		for attrName, key := range map[string]string{
			"actions": "Action", "not_actions": "NotAction",
			"resources": "Resource", "not_resources": "NotResource",
		} {
			if a, ok := nb.Body.Attributes[attrName]; ok {
				if list, ok := evalStringList(a.Expr, ctx); ok && len(list) > 0 {
					stmt[key] = list
				}
			}
		}
		principal := map[string][]string{}
		anyPrincipal := false
		wildcardPrincipal := false
		for _, pb := range nb.Body.Blocks {
			switch pb.Type {
			case "principals":
				ptype, ids := principalBlock(pb, ctx)
				if len(ids) == 0 {
					continue
				}
				anyPrincipal = true
				if ptype == "*" || (len(ids) == 1 && ids[0] == "*") {
					wildcardPrincipal = true
					continue
				}
				principal[ptype] = append(principal[ptype], ids...)
			case "condition":
				test, variable, values := conditionBlock(pb, ctx)
				if test == "" || variable == "" || len(values) == 0 {
					continue
				}
				cond, _ := stmt["Condition"].(map[string]map[string][]string)
				if cond == nil {
					cond = map[string]map[string][]string{}
				}
				if cond[test] == nil {
					cond[test] = map[string][]string{}
				}
				cond[test][variable] = append(cond[test][variable], values...)
				stmt["Condition"] = cond
			}
		}
		if anyPrincipal {
			if wildcardPrincipal && len(principal) == 0 {
				stmt["Principal"] = "*"
			} else {
				if wildcardPrincipal {
					principal["*"] = []string{"*"}
				}
				stmt["Principal"] = principal
			}
		}
		statements = append(statements, stmt)
	}
	if len(statements) == 0 {
		warnings = append(warnings, fmt.Sprintf("%s: data.aws_iam_policy_document.%s has no statement blocks", file, block.Labels[1]))
		return "", false, warnings
	}
	doc := map[string]any{"Version": "2012-10-17", "Statement": statements}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("%s: data.aws_iam_policy_document.%s could not be rendered: %v", file, block.Labels[1], err))
		return "", false, warnings
	}
	return string(b), true, warnings
}

func principalBlock(b *hclsyntax.Block, ctx *hcl.EvalContext) (string, []string) {
	ptype := ""
	if a, ok := b.Body.Attributes["type"]; ok {
		ptype, _ = evalStringStrict(a, ctx)
	}
	var ids []string
	if a, ok := b.Body.Attributes["identifiers"]; ok {
		ids, _ = evalStringList(a.Expr, ctx)
	}
	if ptype == "" {
		ptype = "AWS"
	}
	return ptype, ids
}

func conditionBlock(b *hclsyntax.Block, ctx *hcl.EvalContext) (test, variable string, values []string) {
	if a, ok := b.Body.Attributes["test"]; ok {
		test, _ = evalStringStrict(a, ctx)
	}
	if a, ok := b.Body.Attributes["variable"]; ok {
		variable, _ = evalStringStrict(a, ctx)
	}
	if a, ok := b.Body.Attributes["values"]; ok {
		values, _ = evalStringList(a.Expr, ctx)
	}
	return test, variable, values
}
