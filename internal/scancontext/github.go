package scancontext

import (
	stdctx "context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	DefaultAPIURL = "https://api.github.com"
	maxPages      = 10
	maxBody       = 4 << 20
)

// FetchOptions configures the read-only GitHub context fetcher.
type FetchOptions struct {
	Repository string // owner/repo
	Token      string
	APIURL     string
	HTTPClient *http.Client
	Now        time.Time
}

type repoResponse struct {
	DefaultBranch string `json:"default_branch"`
}

type branchResponse struct {
	Name string `json:"name"`
}

type environmentsResponse struct {
	Environments []struct {
		Name            string `json:"name"`
		ProtectionRules []struct {
			Type string `json:"type"`
		} `json:"protection_rules"`
		DeploymentBranchPolicy any `json:"deployment_branch_policy"`
	} `json:"environments"`
}

// FetchContext reads repository metadata, branches and environment protection
// rules using GET requests only. It requires no AWS credentials.
func FetchContext(ctx stdctx.Context, opts FetchOptions) (*Context, error) {
	owner, name, ok := strings.Cut(strings.TrimSpace(opts.Repository), "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return nil, fmt.Errorf("repository must be owner/repo, got %q", opts.Repository)
	}
	api := strings.TrimRight(opts.APIURL, "/")
	if api == "" {
		api = DefaultAPIURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	getJSON := func(path string, out any) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+path, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "trustgate-context")
		if opts.Token != "" {
			req.Header.Set("Authorization", "Bearer "+opts.Token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		if err != nil {
			return resp.StatusCode, err
		}
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, fmt.Errorf("GET %s: %w", path, err)
		}
		return resp.StatusCode, nil
	}

	repoPath := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
	var info repoResponse
	if _, err := getJSON(repoPath, &info); err != nil {
		return nil, err
	}

	c := &Context{
		Schema:                SchemaV1,
		Repository:            owner + "/" + name,
		DefaultBranch:         info.DefaultBranch,
		Environments:          map[string]EnvironmentInfo{},
		BranchesCollected:     true,
		EnvironmentsCollected: true,
		FetchedAt:             now.UTC().Format(time.RFC3339),
	}

	seenBranches := map[string]bool{}
	for page := 1; page <= maxPages; page++ {
		var branches []branchResponse
		if _, err := getJSON(fmt.Sprintf("%s/branches?per_page=100&page=%d", repoPath, page), &branches); err != nil {
			return nil, err
		}
		for _, b := range branches {
			if b.Name != "" && !seenBranches[b.Name] {
				seenBranches[b.Name] = true
				c.Branches = append(c.Branches, b.Name)
			}
		}
		if len(branches) < 100 {
			break
		}
	}
	sort.Strings(c.Branches)

	envOK := true
	for page := 1; page <= maxPages; page++ {
		var resp environmentsResponse
		status, err := getJSON(fmt.Sprintf("%s/environments?per_page=100&page=%d", repoPath, page), &resp)
		if err != nil {
			envOK = false
			c.EnvironmentsCollected = false
			c.Warnings = append(c.Warnings, fmt.Sprintf("environment protection could not be read (HTTP %d); TG-008 will be skipped. A token with repository read access is usually required", status))
			break
		}
		for _, env := range resp.Environments {
			ei := EnvironmentInfo{Protected: len(env.ProtectionRules) > 0 || env.DeploymentBranchPolicy != nil}
			for _, rule := range env.ProtectionRules {
				if rule.Type != "" {
					ei.Rules = append(ei.Rules, rule.Type)
				}
			}
			sort.Strings(ei.Rules)
			if env.Name != "" {
				c.Environments[env.Name] = ei
			}
		}
		if len(resp.Environments) < 100 {
			break
		}
	}
	if envOK && len(c.Environments) == 0 {
		// An empty list is valid: no environments configured.
		c.EnvironmentsCollected = true
	}
	if len(c.Environments) > 0 {
		c.EnvironmentsCollected = true
	}
	return c, nil
}
