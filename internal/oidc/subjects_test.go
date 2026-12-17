package oidc

import (
	"testing"

	"github.com/Amirhosseing/trustgate/internal/model"
)

func TestJobSubjects(t *testing.T) {
	repo := model.Repository{Owner: "acme", Name: "payments"}

	cases := []struct {
		name     string
		triggers []model.Trigger
		job      model.Job
		want     []string
	}{
		{
			name:     "push branch filter",
			triggers: []model.Trigger{{Event: "push", Branches: []string{"main", "release/*"}}},
			want:     []string{"repo:acme/payments:ref:refs/heads/main", "repo:acme/payments:ref:refs/heads/release/*"},
		},
		{
			name:     "push unfiltered",
			triggers: []model.Trigger{{Event: "push"}},
			want:     []string{"repo:acme/payments:ref:refs/heads/*", "repo:acme/payments:ref:refs/tags/*"},
		},
		{
			name:     "push tag only",
			triggers: []model.Trigger{{Event: "push", Tags: []string{"v*"}}},
			want:     []string{"repo:acme/payments:ref:refs/tags/v*"},
		},
		{
			name:     "pull request events keep distinct event labels",
			triggers: []model.Trigger{{Event: "pull_request"}, {Event: "pull_request_target"}},
			want:     []string{"repo:acme/payments:pull_request", "repo:acme/payments:pull_request"},
		},
		{
			name:     "environment overrides ref and keeps per-event entries",
			triggers: []model.Trigger{{Event: "push", Branches: []string{"main"}}, {Event: "pull_request_target"}},
			job:      model.Job{Environment: "prod"},
			want:     []string{"repo:acme/payments:environment:prod", "repo:acme/payments:environment:prod"},
		},
		{
			name:     "schedule uses default branch",
			triggers: []model.Trigger{{Event: "schedule"}},
			want:     []string{"repo:acme/payments:ref:refs/heads/trunk"},
		},
		{
			name:     "release tags",
			triggers: []model.Trigger{{Event: "release"}},
			want:     []string{"repo:acme/payments:ref:refs/tags/*"},
		},
		{
			name:     "reusable workflow caller unknown",
			triggers: []model.Trigger{{Event: "workflow_call"}},
			want:     []string{"repo:acme/payments:*"},
		},
		{
			name:     "unknown event produces nothing",
			triggers: []model.Trigger{{Event: "issues"}},
			want:     nil,
		},
	}
	for _, c := range cases {
		subs := JobSubjects(repo, c.triggers, c.job, "trunk")
		if len(subs) != len(c.want) {
			t.Fatalf("%s: got %d subjects %v, want %v", c.name, len(subs), subs, c.want)
		}
		for i := range c.want {
			if subs[i].Pattern != c.want[i] {
				t.Errorf("%s: subject[%d] = %q, want %q", c.name, i, subs[i].Pattern, c.want[i])
			}
		}
	}
}

func TestSplitSubject(t *testing.T) {
	repo := model.Repository{Owner: "acme", Name: "payments"}
	cases := []struct {
		subject, kind, val string
		ok                 bool
	}{
		{"repo:acme/payments:ref:refs/heads/main", "branch", "main", true},
		{"repo:acme/payments:ref:refs/tags/v1.0.0", "tag", "v1.0.0", true},
		{"repo:acme/payments:environment:prod", "environment", "prod", true},
		{"repo:acme/payments:pull_request", "pull_request", "pull_request", true},
		{"repo:other/repo:ref:refs/heads/main", "", "", false},
	}
	for _, c := range cases {
		kind, val, ok := SplitSubject(repo, c.subject)
		if kind != c.kind || val != c.val || ok != c.ok {
			t.Errorf("SplitSubject(%q) = %q,%q,%v", c.subject, kind, val, ok)
		}
	}
}
