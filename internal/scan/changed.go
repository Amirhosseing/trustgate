package scan

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// ChangedSet is the set of repository-relative files (forward-slash form)
// changed in the working tree (or since a git ref), plus untracked files.
type ChangedSet struct {
	Since string
	Files []string
	set   map[string]bool
}

// Contains reports whether rel (forward or backslash form) is in the set.
func (c *ChangedSet) Contains(rel string) bool {
	if c == nil {
		return true
	}
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	rel = strings.TrimPrefix(rel, "./")
	return c.set[rel]
}

// ValidateSince rejects refs that could be interpreted as git options or
// contain control characters. A leading '-' is never a valid git revision here.
func ValidateSince(since string) error {
	since = strings.TrimSpace(since)
	if since == "" {
		return nil
	}
	if strings.HasPrefix(since, "-") {
		return fmt.Errorf("invalid --since %q: ref must not start with '-'", since)
	}
	for _, r := range since {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid --since %q: ref contains control characters", since)
		}
	}
	if strings.ContainsAny(since, " \t\r\n") {
		return fmt.Errorf("invalid --since %q: ref must not contain whitespace", since)
	}
	if len(since) > 256 {
		return fmt.Errorf("invalid --since: ref is too long")
	}
	return nil
}

// ChangedFiles computes the changed file set for root using git:
//   - `git -C root rev-parse --show-toplevel` must succeed and root must be
//     inside that repository (nested directories are allowed, and results are
//     reported relative to root).
//   - tracked changes: `git -C root diff --name-only --relative <since>` plus
//     `git -C root diff --name-only --relative <since> --cached`? The cached
//     diff is included so staged changes are also considered. When since is
//     empty, unstaged + staged changes against HEAD are used (or against the
//     empty tree in a repository without commits).
//   - untracked files: `git -C root ls-files --others --exclude-standard`.
//
// It refuses to operate when the scan root is a filesystem root or a bare git
// directory without a work tree.
func ChangedFiles(root, since string) (*ChangedSet, error) {
	if err := ValidateSince(since); err != nil {
		return nil, err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("changed-only: resolve root: %w", err)
	}
	if isFilesystemRoot(absRoot) {
		return nil, fmt.Errorf("changed-only: refusing to use filesystem root %q as a git repository", absRoot)
	}
	if fi, err := os.Stat(absRoot); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("changed-only: root %q is not a directory", root)
	}
	// A .git directory at the root without a worktree (bare repo) is rejected.
	if _, err := os.Stat(filepath.Join(absRoot, "HEAD")); err == nil {
		if _, err2 := os.Stat(filepath.Join(absRoot, "objects")); err2 == nil {
			if _, err3 := os.Stat(filepath.Join(absRoot, ".git")); os.IsNotExist(err3) {
				return nil, fmt.Errorf("changed-only: %q looks like a bare git repository; a work tree is required", absRoot)
			}
		}
	}

	git := func(args ...string) ([]byte, error) {
		cmd := exec.Command("git", append([]string{"-C", absRoot}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return nil, fmt.Errorf("%s", msg)
		}
		return stdout.Bytes(), nil
	}

	topOut, err := git("rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("changed-only requires the scan root to be inside a git repository (git rev-parse failed: %v)", err)
	}
	top := strings.TrimSpace(string(topOut))
	if top == "" {
		return nil, fmt.Errorf("changed-only requires the scan root to be inside a git repository")
	}
	absTop, err := filepath.Abs(top)
	if err != nil {
		return nil, fmt.Errorf("changed-only: resolve git top-level: %w", err)
	}
	if !pathWithin(absRoot, absTop) {
		return nil, fmt.Errorf("changed-only: git top-level %q is not a parent of scan root %q", absTop, absRoot)
	}
	if isFilesystemRoot(absTop) {
		return nil, fmt.Errorf("changed-only: refusing to use filesystem root %q as a git repository", absTop)
	}

	// Determine the base revision. An explicit ref must resolve to a commit.
	baseArgs := []string{"diff", "--name-only", "--relative", "-z"}
	if since != "" {
		if _, err := git("rev-parse", "--verify", "--quiet", "--end-of-options", since+"^{commit}"); err != nil {
			return nil, fmt.Errorf("changed-only: --since %q is not a known commit or ref", since)
		}
		baseArgs = append(baseArgs, since)
	} else {
		// In a repository with no commits yet, diff against the empty tree.
		if _, err := git("rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err != nil {
			baseArgs = append(baseArgs, "4b825dc642cb6eb9a060e54bf8d69288fbee4904")
		}
	}

	set := map[string]bool{}
	addList := func(out []byte) {
		for _, item := range bytes.Split(out, []byte{0}) {
			rel := filepath.ToSlash(strings.TrimSpace(string(item)))
			rel = strings.TrimPrefix(rel, "./")
			if rel == "" || rel == "." {
				continue
			}
			set[rel] = true
		}
	}
	// Unstaged tracked changes.
	out, err := git(baseArgs...)
	if err != nil {
		return nil, fmt.Errorf("changed-only: git diff failed: %v", err)
	}
	addList(out)
	// Staged changes relative to the same base (when a ref was given) or HEAD.
	if since != "" {
		cachedArgs := append(append([]string{}, baseArgs...), "--cached")
		if out, err := git(cachedArgs...); err == nil {
			addList(out)
		}
	} else {
		if out, err := git("diff", "--name-only", "--relative", "--cached", "-z"); err == nil {
			addList(out)
		}
	}
	// Untracked files (respecting .gitignore).
	if out, err := git("ls-files", "--others", "--exclude-standard", "-z"); err == nil {
		addList(out)
	}

	files := make([]string, 0, len(set))
	for f := range set {
		files = append(files, f)
	}
	sort.Strings(files)
	return &ChangedSet{Since: since, Files: files, set: set}, nil
}

func isFilesystemRoot(p string) bool {
	clean := filepath.Clean(p)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	if rest == "" || rest == string(filepath.Separator) || rest == "/" {
		return true
	}
	// UNC share root: \\server\share
	if strings.HasPrefix(vol, `\\`) {
		parts := strings.Split(strings.TrimPrefix(clean, vol), string(filepath.Separator))
		if len(parts) <= 1 {
			return true
		}
	}
	return false
}

func pathWithin(root, top string) bool {
	r := filepath.Clean(root)
	t := filepath.Clean(top)
	if eval, err := filepath.EvalSymlinks(r); err == nil {
		r = eval
	}
	if eval, err := filepath.EvalSymlinks(t); err == nil {
		t = eval
	}
	if runtime.GOOS == "windows" {
		r = strings.ToLower(r)
		t = strings.ToLower(t)
	}
	if r == t {
		return true
	}
	sep := string(filepath.Separator)
	return strings.HasPrefix(r, strings.TrimSuffix(t, sep)+sep)
}
