package composefs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/store"
)

func fakeSHA(tag string) string {
	sum := sha256.Sum256([]byte(tag))
	return hex.EncodeToString(sum[:])
}

func TestMergeManifestsDedupConflictAndLibSymlinks(t *testing.T) {
	m1 := &store.Manifest{
		Package:    "libgreet",
		Version:    "1.0",
		Output:     "out",
		OutputHash: "sha256:" + fakeSHA("m1"),
		Entries: []store.Entry{
			{Path: "usr/lib/bomtree/libgreet-aaa111/libgreet.so.1", Type: "reg", Mode: 0o755, Size: 10, SHA256: fakeSHA("greet1")},
			{Path: "usr/lib/bomtree/libmath-111aaa/libmath.so.1", Type: "reg", Mode: 0o755, Size: 10, SHA256: fakeSHA("math1")},
		},
	}
	m2 := &store.Manifest{
		Package:    "libmath",
		Version:    "1.0",
		Output:     "out",
		OutputHash: "sha256:" + fakeSHA("m2"),
		Entries: []store.Entry{
			{Path: "usr/lib/bomtree/libmath-222bbb/libmath.so.1", Type: "reg", Mode: 0o755, Size: 10, SHA256: fakeSHA("math2")},
			{Path: "usr/bin/app", Type: "reg", Mode: 0o755, Size: 5, SHA256: fakeSHA("app")},
		},
	}

	tree, err := MergeManifests([]*store.Manifest{m1, m2})
	if err != nil {
		t.Fatalf("MergeManifests: %v", err)
	}
	if tree.SymlinksGenerated != 1 {
		t.Fatalf("SymlinksGenerated = %d, want 1 (libgreet.so.1 only)", tree.SymlinksGenerated)
	}
	if len(tree.LibConflicts) != 1 || tree.LibConflicts[0] != "libmath.so.1" {
		t.Fatalf("LibConflicts = %v, want [libmath.so.1]", tree.LibConflicts)
	}

	foundGreetLink := false
	for _, e := range tree.Entries {
		if e.Path == "usr/lib/libgreet.so.1" && e.Type == "symlink" && e.Target == "bomtree/libgreet-aaa111/libgreet.so.1" {
			foundGreetLink = true
		}
		if e.Path == "usr/lib/libmath.so.1" {
			t.Fatalf("conflicted library libmath.so.1 must NOT get /usr/lib symlink")
		}
	}
	if !foundGreetLink {
		t.Fatal("expected unconflicted /usr/lib/libgreet.so.1 symlink")
	}

	// Conflicting regular file at same path must error loudly.
	mConflict := &store.Manifest{
		Package:    "other",
		Version:    "2.0",
		Output:     "out",
		OutputHash: "sha256:" + fakeSHA("m3"),
		Entries: []store.Entry{
			{Path: "usr/bin/app", Type: "reg", Mode: 0o755, Size: 9, SHA256: fakeSHA("app-other")},
		},
	}
	if _, err := MergeManifests([]*store.Manifest{m2, mConflict}); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("expected path conflict error, got: %v", err)
	}
}

func TestCompileEROFSDeterminismInspectAndMultiBlockDir(t *testing.T) {
	st := store.New(t.TempDir())
	entries := []store.Entry{
		{Path: "usr/bin/hello", Type: "reg", Mode: 0o755, Size: 12, SHA256: fakeSHA("hello")},
		{Path: "usr/lib/bomtree/libgreet-aaa111/libgreet.so.1", Type: "reg", Mode: 0o755, Size: 10, SHA256: fakeSHA("greet")},
	}
	// Add >350 entries in one directory to force multi-block directory splitting.
	for i := 0; i < 380; i++ {
		name := fmt.Sprintf("usr/share/items/file-%04d.txt", i)
		entries = append(entries, store.Entry{
			Path:   name,
			Type:   "reg",
			Mode:   0o644,
			Size:   1,
			SHA256: fakeSHA(name),
		})
	}
	m := &store.Manifest{
		Package:    "big",
		Version:    "1.0",
		Output:     "out",
		OutputHash: "sha256:" + fakeSHA("big-manifest"),
		Entries:    entries,
	}

	cfs1, tree1, hit1, err := CompileOrGet(st, []*store.Manifest{m})
	if err != nil {
		t.Fatalf("CompileOrGet 1: %v", err)
	}
	if hit1 {
		t.Fatal("expected cache miss on first compile")
	}
	cfs2, _, hit2, err := CompileOrGet(st, []*store.Manifest{m})
	if err != nil {
		t.Fatalf("CompileOrGet 2: %v", err)
	}
	if !hit2 || cfs2 != cfs1 {
		t.Fatalf("expected cache hit returning %q, got hit=%v path=%q", cfs1, hit2, cfs2)
	}

	// Recompile to a separate path and assert byte-for-byte determinism.
	cfsCopy := filepath.Join(t.TempDir(), "copy.cfs")
	if err := CompileEROFS(tree1, cfsCopy); err != nil {
		t.Fatalf("CompileEROFS copy: %v", err)
	}
	b1, _ := os.ReadFile(cfs1)
	b2, _ := os.ReadFile(cfsCopy)
	if sha256.Sum256(b1) != sha256.Sum256(b2) {
		t.Fatal("EROFS compilation is not byte-for-byte deterministic")
	}

	// Inspect & verify with pure-Go parser.
	info, err := InspectEROFS(cfs1)
	if err != nil {
		t.Fatalf("InspectEROFS: %v", err)
	}
	if info.VolumeName != "bomtree-cfs" {
		t.Fatalf("VolumeName = %q, want bomtree-cfs", info.VolumeName)
	}
	hello, ok := info.Nodes["bin/hello"]
	if !ok {
		t.Fatalf("missing bin/hello in EROFS info")
	}
	if hello.Size != 12 {
		t.Fatalf("bin/hello size = %d, want 12", hello.Size)
	}
	wantRedir := "/" + fakeSHA("hello")[:2] + "/" + fakeSHA("hello")
	if hello.Xattrs["trusted.overlay.redirect"] != wantRedir {
		t.Fatalf("redirect = %q, want %q", hello.Xattrs["trusted.overlay.redirect"], wantRedir)
	}
	if _, hasMeta := hello.Xattrs["trusted.overlay.metacopy"]; !hasMeta {
		t.Fatal("missing trusted.overlay.metacopy xattr on regular file")
	}
	link, ok := info.Nodes["lib/libgreet.so.1"]
	if !ok || link.Target != "bomtree/libgreet-aaa111/libgreet.so.1" {
		t.Fatalf("unexpected lib/libgreet.so.1 node: %+v", link)
	}
	for i := 0; i < 380; i++ {
		key := fmt.Sprintf("share/items/file-%04d.txt", i)
		if _, ok := info.Nodes[key]; !ok {
			t.Fatalf("missing multi-block dir entry %q", key)
		}
	}

	// Optional cross-verification with upstream fsck.erofs if installed.
	if fsck, err := exec.LookPath("fsck.erofs"); err == nil {
		out, err := exec.Command(fsck, cfs1).CombinedOutput()
		if err != nil {
			t.Fatalf("fsck.erofs failed: %v\n%s", err, string(out))
		}
	}
}

func TestCompileEROFSSetuidMode(t *testing.T) {
	st := store.New(t.TempDir())
	m := &store.Manifest{
		Package:    "sudo",
		Version:    "1.9.17p2",
		Output:     "out",
		OutputHash: "sha256:" + fakeSHA("sudo-manifest"),
		Entries: []store.Entry{
			{Path: "usr/bin/sudo", Type: "reg", Mode: 0o4755, Size: 10, SHA256: fakeSHA("sudo")},
			{Path: "usr/bin/visudo", Type: "reg", Mode: 0o755, Size: 10, SHA256: fakeSHA("visudo")},
		},
	}
	cfsPath, _, _, err := CompileOrGet(st, []*store.Manifest{m})
	if err != nil {
		t.Fatalf("CompileOrGet: %v", err)
	}
	info, err := InspectEROFS(cfsPath)
	if err != nil {
		t.Fatalf("InspectEROFS: %v", err)
	}
	sudoNode, ok := info.Nodes["bin/sudo"]
	if !ok {
		t.Fatal("missing bin/sudo in EROFS")
	}
	if sudoNode.Mode != 0o104755 {
		t.Fatalf("bin/sudo iMode = %o, want 104755", sudoNode.Mode)
	}
	visudoNode, ok := info.Nodes["bin/visudo"]
	if !ok {
		t.Fatal("missing bin/visudo in EROFS")
	}
	if visudoNode.Mode != 0o100755 {
		t.Fatalf("bin/visudo iMode = %o, want 100755", visudoNode.Mode)
	}
}
