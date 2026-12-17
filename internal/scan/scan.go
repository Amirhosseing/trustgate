// Package scan runs the offline TrustGate pipeline: parse files, build the
// identity reachability graph, evaluate checks, generate fixes and build a report.
package scan

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/trustgate/internal/checks"
	"github.com/Amirhosseing/trustgate/internal/fix"
	"github.com/Amirhosseing/trustgate/internal/graph"
	"github.com/Amirhosseing/trustgate/internal/model"
	cfn "github.com/Amirhosseing/trustgate/internal/parse/cloudformation"
	gha "github.com/Amirhosseing/trustgate/internal/parse/github"
	tf "github.com/Amirhosseing/trustgate/internal/parse/terraform"
	"github.com/Amirhosseing/trustgate/internal/report"
	"github.com/Amirhosseing/trustgate/internal/scancontext"
)

// Options configures a scan.
type Options struct {
	Root        string
	Repo        string // owner/repo override
	Context     *scancontext.Context
	Version     string
	GeneratedAt string
	Now         time.Time
}

// Result contains everything produced by one scan.
type Result struct {
	Report  report.ScanReport
	Model   model.Model
	Graph   graph.Result
	FixPlan fix.Plan
	Context *scancontext.Context
}

// Run executes the full offline pipeline. It reads only local files (and, if
// the context lacks branches, the local git clone's refs). It never uses the network.
func Run(opts Options) (Result, error) {
	root := opts.Root
	if root == "" {
		root = "."
	}
	info, err := os.Stat(root)
	if err != nil {
		return Result{}, fmt.Errorf("root %q: %w", root, err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("root %q is not a directory", root)
	}

	var warnings []string
	wfs, wfWarnings, err := gha.ParseDir(root)
	if err != nil {
		return Result{}, fmt.Errorf("parse workflows: %w", err)
	}
	warnings = append(warnings, wfWarnings...)
	tfRoles, tfWarnings, err := tf.ParseDir(root)
	if err != nil {
		return Result{}, fmt.Errorf("parse terraform: %w", err)
	}
	warnings = append(warnings, tfWarnings...)
	cfnRoles, cfnWarnings, err := cfn.ParseDir(root)
	if err != nil {
		return Result{}, fmt.Errorf("parse cloudformation: %w", err)
	}
	warnings = append(warnings, cfnWarnings...)

	// Context and repository identity.
	var ctx *scancontext.Context
	if opts.Context != nil {
		c := *opts.Context
		ctx = &c
	} else {
		ctx = &scancontext.Context{}
	}
	explicitContext := opts.Context != nil
	if !ctx.BranchesCollected && len(ctx.Branches) == 0 && !explicitContext {
		ctx = scancontext.MergeLocalBranches(ctx, scancontext.LocalBranches(root))
	} else if !ctx.BranchesCollected && len(ctx.Branches) > 0 {
		ctx.BranchesCollected = true
	}
	repoStr, inferred := scancontext.InferRepository(root, opts.Repo, ctx.Repository)
	if !inferred {
		warnings = append(warnings, fmt.Sprintf("repository owner/name could not be inferred (no --repo, context repository or git origin); OIDC subjects use repo:%s:... and will not match real trust policies -- pass --repo OWNER/REPO", repoStr))
	}
	owner, name := "", repoStr
	if o, n, ok := strings.Cut(repoStr, "/"); ok {
		owner, name = o, n
	}
	if name == "" {
		name = "repository"
	}
	defaultBranch := ctx.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	repo := model.Repository{Owner: owner, Name: name, DefaultBranch: defaultBranch}

	roles := append(append([]model.Role(nil), tfRoles...), cfnRoles...)
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].Source != roles[j].Source {
			return roles[i].Source < roles[j].Source
		}
		return roles[i].Name < roles[j].Name
	})

	m := model.Model{Repository: repo, Workflows: wfs, Roles: roles}
	graphRes := graph.Build(m, ctx)
	findings := checks.Analyze(m, graphRes, ctx)
	plan := fix.Generate(m, graphRes)

	if !ctx.BranchesCollected {
		warnings = append(warnings, "branch list unavailable (no --context branches and no local git refs); TG-009 stale-branch check skipped")
	}
	if !ctx.EnvironmentsCollected {
		warnings = append(warnings, "environment protection data unavailable (run `trustgate context --repo OWNER/REPO` and pass --context); TG-008 unprotected-environment check skipped")
	}

	generatedAt := opts.GeneratedAt
	if generatedAt == "" {
		now := opts.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		generatedAt = now.UTC().Format(time.RFC3339)
	}

	contextUsed := explicitContext || ctx.BranchesCollected || ctx.EnvironmentsCollected || len(ctx.RoleAccounts) > 0
	r := report.Build(report.BuildOptions{
		Version:     opts.Version,
		GeneratedAt: generatedAt,
		Model:       m,
		Graph:       graphRes,
		Findings:    findings,
		ContextUsed: contextUsed,
		Warnings:    warnings,
	})
	return Result{Report: r, Model: m, Graph: graphRes, FixPlan: plan, Context: ctx}, nil
}
