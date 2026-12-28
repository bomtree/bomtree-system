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
	if err := os.WriteFile(filepath.Join(repoDir, "REPO.bt"), []byte("name = 'test'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "REPO.bt")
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
	for _, bad := range []string{"../REPO.bt", "/etc/passwd", "a/../../etc/passwd"} {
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

func commitFile(t *testing.T, repoDir, relPath, content, msg string) string {
	t.Helper()
	full := filepath.Join(repoDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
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
	run("add", relPath)
	run("commit", "-m", msg)
	return run("rev-parse", "HEAD")
}

func TestResolveAndFetchRefreshesMovingBranch(t *testing.T) {
	ctx := context.Background()
	srcRepo, _, c2 := initTestRepo(t)
	storeDir := t.TempDir()

	mgr1 := NewManager(storeDir, map[string]string{"bomtree": srcRepo})
	r1, err := mgr1.ResolveAndFetch(ctx, "bomtree", "main", "")
	if err != nil {
		t.Fatalf("initial ResolveAndFetch(main) error: %v", err)
	}
	if r1.CommitSHA != c2 {
		t.Fatalf("got initial SHA %s, want %s", r1.CommitSHA, c2)
	}

	// Add a new package commit on main in the upstream repo.
	c3 := commitFile(t, srcRepo, "pkgs/f/ffmpeg/BUILD.bt", "package(name = 'ffmpeg')\n", "add ffmpeg")

	// A new Manager sharing the same store must refresh main and pick up c3.
	mgr2 := NewManager(storeDir, map[string]string{"bomtree": srcRepo})
	r2, err := mgr2.ResolveAndFetch(ctx, "bomtree", "main", "")
	if err != nil {
		t.Fatalf("refreshed ResolveAndFetch(main) error: %v", err)
	}
	if r2.CommitSHA != c3 {
		t.Fatalf("got refreshed SHA %s, want %s", r2.CommitSHA, c3)
	}
	data, err := (&RepoFS{Root: r2.TreeDir}).ReadFile("pkgs/f/ffmpeg/BUILD.bt")
	if err != nil {
		t.Fatalf("expected pkgs/f/ffmpeg/BUILD.bt in refreshed tree: %v", err)
	}
	if !strings.Contains(string(data), "ffmpeg") {
		t.Fatalf("unexpected BUILD.bt content: %q", string(data))
	}

	// Simulate offline by removing the upstream repo; cached main must still resolve to c3.
	if err := os.RemoveAll(srcRepo); err != nil {
		t.Fatal(err)
	}
	mgr3 := NewManager(storeDir, map[string]string{"bomtree": srcRepo})
	r3, err := mgr3.ResolveAndFetch(ctx, "bomtree", "main", "")
	if err != nil {
		t.Fatalf("offline ResolveAndFetch(main) error: %v", err)
	}
	if r3.CommitSHA != c3 {
		t.Fatalf("got offline cached SHA %s, want %s", r3.CommitSHA, c3)
	}
}

func TestRefreshMirrors(t *testing.T) {
	ctx := context.Background()
	srcRepo, _, c2 := initTestRepo(t)
	storeDir := t.TempDir()

	mgr1 := NewManager(storeDir, map[string]string{"bomtree": srcRepo})
	r1, err := mgr1.ResolveAndFetch(ctx, "bomtree", "main", "")
	if err != nil {
		t.Fatalf("initial ResolveAndFetch error: %v", err)
	}
	if r1.CommitSHA != c2 {
		t.Fatalf("got %s, want %s", r1.CommitSHA, c2)
	}

	c3 := commitFile(t, srcRepo, "pkgs/f/ffmpeg/BUILD.bt", "package(name = 'ffmpeg')\n", "add ffmpeg")

	mgr2 := NewManager(storeDir, nil)
	refreshed, errs := mgr2.RefreshMirrors(ctx)
	if refreshed != 1 || len(errs) != 0 {
		t.Fatalf("RefreshMirrors() = (%d, %v), want (1, nil)", refreshed, errs)
	}

	id := repoID("file://" + filepath.ToSlash(srcRepo))
	mirrorDir := filepath.Join(storeDir, "repos", "_mirrors", id+".git")
	gotSHA, err := revParseCommit(ctx, mirrorDir, "main")
	if err != nil {
		t.Fatalf("revParseCommit(main) after RefreshMirrors error: %v", err)
	}
	if gotSHA != c3 {
		t.Fatalf("mirror main SHA = %s, want %s", gotSHA, c3)
	}
}

func TestResolveAndFetchRefreshesFloatingTag(t *testing.T) {
	ctx := context.Background()
	srcRepo, _, c2 := initTestRepo(t)
	storeDir := t.TempDir()

	tagDaily := func() {
		t.Helper()
		cmd := exec.Command("git", "-C", srcRepo, "tag", "-f", "daily")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git tag -f daily failed: %v\n%s", err, string(out))
		}
	}
	tagDaily()

	mgr1 := NewManager(storeDir, map[string]string{"bomtree": srcRepo})
	r1, err := mgr1.ResolveAndFetch(ctx, "bomtree", "daily", "")
	if err != nil {
		t.Fatalf("initial ResolveAndFetch(daily) error: %v", err)
	}
	if r1.CommitSHA != c2 {
		t.Fatalf("got initial daily SHA %s, want %s", r1.CommitSHA, c2)
	}

	// Add a new package commit and force-move the floating 'daily' tag.
	c3 := commitFile(t, srcRepo, "pkgs/f/ffmpeg/BUILD.bt", "package(name = 'ffmpeg')\n", "add ffmpeg")
	tagDaily()

	// Fresh Manager sharing the same store must refresh the floating 'daily' tag to c3.
	mgr2 := NewManager(storeDir, map[string]string{"bomtree": srcRepo})
	r2, err := mgr2.ResolveAndFetch(ctx, "bomtree", "daily", "")
	if err != nil {
		t.Fatalf("refreshed ResolveAndFetch(daily) error: %v", err)
	}
	if r2.CommitSHA != c3 {
		t.Fatalf("got refreshed daily SHA %s, want %s", r2.CommitSHA, c3)
	}
	data, err := (&RepoFS{Root: r2.TreeDir}).ReadFile("pkgs/f/ffmpeg/BUILD.bt")
	if err != nil {
		t.Fatalf("expected pkgs/f/ffmpeg/BUILD.bt in refreshed daily tree: %v", err)
	}
	if !strings.Contains(string(data), "ffmpeg") {
		t.Fatalf("unexpected BUILD.bt content: %q", string(data))
	}

	// Simulate offline by removing the upstream repo; cached daily must still resolve to c3.
	if err := os.RemoveAll(srcRepo); err != nil {
		t.Fatal(err)
	}
	mgr3 := NewManager(storeDir, map[string]string{"bomtree": srcRepo})
	r3, err := mgr3.ResolveAndFetch(ctx, "bomtree", "daily", "")
	if err != nil {
		t.Fatalf("offline ResolveAndFetch(daily) error: %v", err)
	}
	if r3.CommitSHA != c3 {
		t.Fatalf("got offline cached daily SHA %s, want %s", r3.CommitSHA, c3)
	}
}

func TestResolveAndFetchOfflineFullSHA(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()
	fakeURL := "file:///srv/nonexistent-bomtree-repo"
	sha := strings.Repeat("a", 40)
	treeDir := filepath.Join(storeDir, "repos", repoID(fakeURL), sha)
	if err := os.MkdirAll(filepath.Join(treeDir, "pkgs", "j", "jq"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(treeDir, "pkgs", "j", "jq", "BUILD.bt"), []byte("package(name='jq')\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Ensure git is not required at all.
	t.Setenv("PATH", t.TempDir())

	mgr := NewManager(storeDir, map[string]string{"bomtree": fakeURL})
	got, err := mgr.ResolveAndFetch(ctx, "bomtree", sha, "")
	if err != nil {
		t.Fatalf("offline full-SHA ResolveAndFetch failed: %v", err)
	}
	if got.CommitSHA != sha || got.TreeDir != treeDir {
		t.Fatalf("unexpected resolved repo: %+v", got)
	}

	// Mismatched commit prefix must still be rejected.
	if _, err := mgr.ResolveAndFetch(ctx, "bomtree", sha, "bbbb"); err == nil {
		t.Fatalf("expected error for mismatched commitPrefix")
	}
}


