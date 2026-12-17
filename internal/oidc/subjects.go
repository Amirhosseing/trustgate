package oidc

import (
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/model"
)

// SubjectPattern is a possible OIDC sub claim value (possibly containing * or ?)
// paired with the event that produces it.
type SubjectPattern struct {
	Pattern string `json:"pattern"`
	Event   string `json:"event"`
}

// SubjectPrefix returns the repo:owner/name portion of a GitHub OIDC subject.
func SubjectPrefix(repo model.Repository) string {
	return "repo:" + repo.FullName() + ":"
}

// JobSubjects returns the OIDC subject patterns a job can obtain, based on the
// workflow triggers and whether the job uses an environment. It is intentionally
// an over-approximation when branch filters contain globs; patterns are matched
// with glob intersection in the trust evaluator.
func JobSubjects(repo model.Repository, triggers []model.Trigger, job model.Job, defaultBranch string) []SubjectPattern {
	prefix := SubjectPrefix(repo)
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	return jobSubjectsWithPrefix(prefix, triggers, job, defaultBranch)
}

func jobSubjectsWithPrefix(prefix string, triggers []model.Trigger, job model.Job, defaultBranch string) []SubjectPattern {
	seen := map[string]bool{}
	var out []SubjectPattern
	add := func(pattern, event string) {
		key := event + "|" + pattern
		if seen[key] || pattern == "" {
			return
		}
		seen[key] = true
		out = append(out, SubjectPattern{Pattern: pattern, Event: event})
	}

	// Jobs with an environment use the environment subject regardless of event.
	if job.Environment != "" {
		for _, tr := range triggers {
			add(prefix+"environment:"+job.Environment, tr.Event)
		}
		sortSubjects(out)
		return out
	}

	for _, tr := range triggers {
		switch tr.Event {
		case "push":
			branches := positiveFilters(tr.Branches)
			tags := positiveFilters(tr.Tags)
			if len(branches) == 0 && len(tags) == 0 {
				add(prefix+"ref:refs/heads/*", "push")
				add(prefix+"ref:refs/tags/*", "push")
				continue
			}
			for _, b := range branches {
				add(prefix+"ref:refs/heads/"+b, "push")
			}
			for _, t := range tags {
				add(prefix+"ref:refs/tags/"+t, "push")
			}
		case "pull_request", "pull_request_target":
			add(prefix+"pull_request", tr.Event)
		case "workflow_dispatch":
			add(prefix+"ref:refs/heads/*", "workflow_dispatch")
			add(prefix+"ref:refs/tags/*", "workflow_dispatch")
		case "schedule":
			add(prefix+"ref:refs/heads/"+defaultBranch, "schedule")
		case "release":
			add(prefix+"ref:refs/tags/*", "release")
		case "workflow_call":
			// The caller's ref/environment decides the subject; we cannot see callers offline.
			add(prefix+"*", "workflow_call")
		}
	}
	sortSubjects(out)
	return out
}

// positiveFilters drops GitHub filter negations ("!pattern"); if only negations
// exist the caller treats the filter as unfiltered.
func positiveFilters(filters []string) []string {
	var out []string
	for _, f := range filters {
		f = strings.TrimSpace(f)
		if f == "" || strings.HasPrefix(f, "!") {
			continue
		}
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func sortSubjects(s []SubjectPattern) {
	sort.Slice(s, func(i, j int) bool {
		if s[i].Event != s[j].Event {
			return s[i].Event < s[j].Event
		}
		return s[i].Pattern < s[j].Pattern
	})
}

// SplitSubject parses a GitHub OIDC subject of the scanned repository.
// It returns kind ("ref"|"environment"|"pull_request"|"other") and the value.
// ok is false when the subject belongs to a different repository or format.
func SplitSubject(repo model.Repository, subject string) (kind, value string, ok bool) {
	prefix := "repo:" + repo.FullName() + ":"
	if !strings.HasPrefix(subject, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(subject, prefix)
	switch {
	case strings.HasPrefix(rest, "ref:refs/heads/"):
		return "branch", strings.TrimPrefix(rest, "ref:refs/heads/"), true
	case strings.HasPrefix(rest, "ref:refs/tags/"):
		return "tag", strings.TrimPrefix(rest, "ref:refs/tags/"), true
	case strings.HasPrefix(rest, "environment:"):
		return "environment", strings.TrimPrefix(rest, "environment:"), true
	case rest == "pull_request":
		return "pull_request", rest, true
	default:
		return "other", rest, true
	}
}
