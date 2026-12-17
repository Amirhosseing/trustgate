// Package scancontext models optional repository context (branches, environment
// protection, role accounts) that cannot be inferred from IaC files alone.
package scancontext

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const SchemaV1 = "trustgate.context/v1"

// EnvironmentInfo records environment protection evidence.
type EnvironmentInfo struct {
	Protected bool     `json:"protected"`
	Rules     []string `json:"rules,omitempty"`
}

// Context is the optional evidence file passed with --context.
type Context struct {
	Schema                string                     `json:"schema,omitempty"`
	Repository            string                     `json:"repository,omitempty"`
	DefaultBranch         string                     `json:"default_branch,omitempty"`
	Branches              []string                   `json:"branches,omitempty"`
	BranchesCollected     bool                       `json:"branches_collected,omitempty"`
	Environments          map[string]EnvironmentInfo `json:"environments,omitempty"`
	EnvironmentsCollected bool                       `json:"environments_collected,omitempty"`
	RoleAccounts          map[string]string          `json:"role_accounts,omitempty"`
	FetchedAt             string                     `json:"fetched_at,omitempty"`
	Warnings              []string                   `json:"warnings,omitempty"`
}

// Load reads and validates a context JSON file.
func Load(path string) (*Context, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Context
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse context: %w", err)
	}
	if c.Schema != "" && c.Schema != SchemaV1 {
		return nil, fmt.Errorf("unsupported context schema %q (want %q)", c.Schema, SchemaV1)
	}
	if len(c.Branches) > 0 {
		c.BranchesCollected = true
	}
	if len(c.Environments) > 0 {
		c.EnvironmentsCollected = true
	}
	sort.Strings(c.Branches)
	return &c, nil
}

// MergeLocalBranches fills branches from the local git clone when the context
// does not provide them. A context with BranchesCollected=true is authoritative.
func MergeLocalBranches(c *Context, local []string) *Context {
	if c == nil {
		c = &Context{}
	}
	if c.BranchesCollected || len(c.Branches) > 0 {
		return c
	}
	if len(local) > 0 {
		c.Branches = append([]string(nil), local...)
		sort.Strings(c.Branches)
		c.BranchesCollected = true
	}
	return c
}

// isGitRoot reports whether root itself is the top-level of a git clone.
// Requiring an exact match avoids inheriting metadata from an unrelated parent
// repository (for example a dotfiles repository in a home directory).
func isGitRoot(root string) bool {
	cmd := exec.Command("git", "-C", root, "rev-parse", "--show-toplevel")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	data, err := cmd.Output()
	if err != nil {
		return false
	}
	top := strings.TrimSpace(string(data))
	if top == "" {
		return false
	}
	absRoot, err1 := filepath.Abs(root)
	absTop, err2 := filepath.Abs(top)
	if err1 != nil || err2 != nil {
		return false
	}
	if eval, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = eval
	}
	if eval, err := filepath.EvalSymlinks(absTop); err == nil {
		absTop = eval
	}
	absRoot = filepath.Clean(absRoot)
	absTop = filepath.Clean(absTop)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(absRoot, absTop)
	}
	return absRoot == absTop
}

// LocalBranches returns local and origin branch names when root is a git clone.
// It never contacts a remote.
func LocalBranches(root string) []string {
	if !isGitRoot(root) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, pattern := range []string{"refs/heads", "refs/remotes/origin"} {
		cmd := exec.Command("git", "-C", root, "for-each-ref", "--format=%(refname)", pattern)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		data, err := cmd.Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			name := strings.TrimPrefix(line, "refs/heads/")
			name = strings.TrimPrefix(name, "refs/remotes/origin/")
			if name == "" || name == "HEAD" || strings.HasSuffix(name, "/HEAD") {
				continue
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// InferRepository resolves owner/name from an explicit flag, context, or the
// local git origin remote. It returns owner/name (or bare directory name) and
// whether the result looks like a GitHub owner/repo pair.
func InferRepository(root, flagRepo, contextRepo string) (repo string, inferred bool) {
	flagRepo = strings.TrimSpace(flagRepo)
	if flagRepo != "" {
		return flagRepo, true
	}
	if r := strings.TrimSpace(contextRepo); r != "" {
		return r, true
	}
	if isGitRoot(root) {
		cmd := exec.Command("git", "-C", root, "remote", "get-url", "origin")
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if data, err := cmd.Output(); err == nil {
			if owner, name, ok := ParseGitRemote(strings.TrimSpace(string(data))); ok {
				return owner + "/" + name, true
			}
		}
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	return filepath.Base(abs), false
}

// ParseGitRemote extracts owner and repo from common GitHub remote URLs.
func ParseGitRemote(remote string) (owner, name string, ok bool) {
	remote = strings.TrimSpace(remote)
	remote = strings.TrimSuffix(remote, "/")
	remote = strings.TrimSuffix(remote, ".git")
	var path string
	switch {
	case strings.HasPrefix(remote, "git@"):
		// git@github.com:owner/repo
		idx := strings.Index(remote, ":")
		if idx < 0 {
			return "", "", false
		}
		path = remote[idx+1:]
	case strings.HasPrefix(remote, "https://"), strings.HasPrefix(remote, "http://"), strings.HasPrefix(remote, "ssh://"):
		idx := strings.Index(remote, "://")
		rest := remote[idx+3:]
		slash := strings.Index(rest, "/")
		if slash < 0 {
			return "", "", false
		}
		path = rest[slash+1:]
	default:
		return "", "", false
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		return "", "", false
	}
	owner = parts[len(parts)-2]
	name = parts[len(parts)-1]
	if owner == "" || name == "" {
		return "", "", false
	}
	return owner, name, true
}

// KnownRolesAccounts returns a copy of the role account map.
func (c *Context) RoleAccount(roleName string) string {
	if c == nil || c.RoleAccounts == nil {
		return ""
	}
	return c.RoleAccounts[roleName]
}
