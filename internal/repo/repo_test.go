package repo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initTestRepo(t *testing.T) (repoDir, c1, c2 string) {
	t.Helper()
	repoDir = t.TempDir()

	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "REPO.star"), []byte("name = 'test'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "REPO.star")
	run("commit", "-m", "initial commit")
	c1 = run("rev-parse", "HEAD")
	run("tag", "v0.1.0") // lightweight tag

	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "hello.txt")
	run("commit", "-m", "second commit")
	c2 = run("rev-parse", "HEAD")
	run("tag", "-a", "v0.2.0", "-m", "annotated release")

	return repoDir, c1, c2
}

func TestResolveAndFetch(t *testing.T) {
	ctx := context.Background()
	srcRepo, c1, c2 := initTestRepo(t)
	storeDir := t.TempDir()
	mgr := NewManager(storeDir, map[string]string{
		"test": srcRepo,
	})

	// 1. Bare lightweight tag
	r1, err := mgr.ResolveAndFetch(ctx, "test", "v0.1.0", "")
	if err != nil {
		t.Fatalf("ResolveAndFetch lightweight tag error: %v", err)
	}
	if r1.CommitSHA != c1 {
		t.Fatalf("got SHA %s, want %s", r1.CommitSHA, c1)
	}
	if r1.Alias != "test" {
		t.Fatalf("got alias %q, want %q", r1.Alias, "test")
	}

	// 2. Annotated tag must peel to commit SHA (c2), not tag object SHA
	r2, err := mgr.ResolveAndFetch(ctx, "test", "v0.2.0", "")
	if err != nil {
		t.Fatalf("ResolveAndFetch annotated tag error: %v", err)
	}
	if r2.CommitSHA != c2 {
		t.Fatalf("got SHA %s, want %s", r2.CommitSHA, c2)
	}

	// 3. Inline tag + matching commit prefix
	r3, err := mgr.ResolveAndFetch(ctx, "file://"+srcRepo, "v0.2.0", c2[:7])
	if err != nil {
		t.Fatalf("ResolveAndFetch tag+prefix error: %v", err)
	}
	if r3.CommitSHA != c2 {
		t.Fatalf("got SHA %s, want %s", r3.CommitSHA, c2)
	}

	// 4. Inline tag + wrong commit prefix must fail loudly
	if _, err := mgr.ResolveAndFetch(ctx, "file://"+srcRepo, "v0.2.0", "deadbeef"); err == nil {
		t.Fatal("expected mismatch error for wrong commit prefix, got nil")
	}

	// 5. Commit hash prefix alone
	r4, err := mgr.ResolveAndFetch(ctx, srcRepo, c1[:8], "")
	if err != nil {
		t.Fatalf("ResolveAndFetch short SHA error: %v", err)
	}
	if r4.CommitSHA != c1 {
		t.Fatalf("got SHA %s, want %s", r4.CommitSHA, c1)
	}

	// 6. Second fetch hits cached TreeDir
	r5, err := mgr.ResolveAndFetch(ctx, "test", "v0.1.0", c1[:7])
	if err != nil {
		t.Fatalf("cached ResolveAndFetch error: %v", err)
	}
	if r5.TreeDir != r1.TreeDir {
		t.Fatalf("expected same cached TreeDir %q, got %q", r1.TreeDir, r5.TreeDir)
	}

	// 7. RepoFS reads safely and blocks traversal
	fs := &RepoFS{Root: r2.TreeDir}
	data, err := fs.ReadFile("hello.txt")
	if err != nil {
		t.Fatalf("ReadFile hello.txt error: %v", err)
	}
	if string(data) != "v2\n" {
		t.Fatalf("got %q, want %q", string(data), "v2\n")
	}
	for _, bad := range []string{"../REPO.star", "/etc/passwd", "a/../../etc/passwd"} {
		if _, err := fs.ReadFile(bad); err == nil {
			t.Fatalf("ReadFile(%q) expected traversal error, got nil", bad)
		}
	}

	// Symlink escape test
	escapeLink := filepath.Join(r2.TreeDir, "escape.txt")
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadFile("escape.txt"); err == nil {
		t.Fatal("ReadFile(escape.txt) expected symlink escape error, got nil")
	}
}
