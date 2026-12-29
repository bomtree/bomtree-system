package etc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestSyncInstallUpgradeAndConflictPreservation(t *testing.T) {
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")

	// Gen 1: fresh install.
	rep1, err := Sync(SyncOptions{
		EtcDir:    etcDir,
		VarLibDir: varLib,
		GenID:     "1",
		FactoryFiles: []FactoryFile{
			{RelPath: "hostname", Mode: 0o644, Content: []byte("bomtree\n")},
			{RelPath: "app.conf", Mode: 0o644, Content: []byte("line1=base\nline2=base\nline3=base\n")},
			{RelPath: "motd", Mode: 0o644, Content: []byte("Welcome v1\n")},
		},
	})
	if err != nil {
		t.Fatalf("gen1 sync: %v", err)
	}
	if rep1.Installed != 3 || rep1.Conflicts != 0 {
		t.Fatalf("unexpected gen1 report: %+v", rep1)
	}
	if rep1.SnapshotDir == "" {
		t.Fatalf("expected snapshot dir for gen1")
	}

	// Admin edits app.conf locally (non-overlapping line1).
	appPath := filepath.Join(etcDir, "app.conf")
	if err := os.WriteFile(appPath, []byte("line1=admin\nline2=base\nline3=base\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Gen 2: motd updated (unmodified locally -> auto-update), app.conf updated (line3 -> preserve + pending).
	rep2, err := Sync(SyncOptions{
		EtcDir:    etcDir,
		VarLibDir: varLib,
		GenID:     "2",
		FactoryFiles: []FactoryFile{
			{RelPath: "hostname", Mode: 0o644, Content: []byte("bomtree\n")},
			{RelPath: "app.conf", Mode: 0o644, Content: []byte("line1=base\nline2=base\nline3=v2\n")},
			{RelPath: "motd", Mode: 0o644, Content: []byte("Welcome v2\n")},
		},
	})
	if err != nil {
		t.Fatalf("gen2 sync: %v", err)
	}
	if rep2.Unchanged != 1 || rep2.Updated != 1 || rep2.Conflicts != 1 {
		t.Fatalf("unexpected gen2 report: %+v", rep2)
	}

	gotMotd, _ := os.ReadFile(filepath.Join(etcDir, "motd"))
	if string(gotMotd) != "Welcome v2\n" {
		t.Fatalf("expected motd updated to v2, got %q", string(gotMotd))
	}
	gotApp, _ := os.ReadFile(appPath)
	if string(gotApp) != "line1=admin\nline2=base\nline3=base\n" {
		t.Fatalf("expected admin-modified app.conf preserved, got %q", string(gotApp))
	}

	// Diff should show pending_upgrade for app.conf only.
	diffs, err := Diff(DiffOptions{EtcDir: etcDir, VarLibDir: varLib})
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	if len(diffs) != 1 || diffs[0].RelPath != "app.conf" || diffs[0].Status != "pending_upgrade" {
		t.Fatalf("unexpected diffs: %+v", diffs)
	}
	if !strings.Contains(diffs[0].LocalDiff, "+line1=admin") || !strings.Contains(diffs[0].UpgradeDiff, "+line3=v2") {
		t.Fatalf("diff missing expected lines: %+v", diffs[0])
	}

	// 3-way merge should combine non-overlapping edits cleanly!
	results, err := Merge(MergeOptions{EtcDir: etcDir, VarLibDir: varLib, Strategy: "3way"})
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if len(results) != 1 || results[0].HasConflicts || results[0].Status != "merged" {
		t.Fatalf("unexpected merge result: %+v", results)
	}
	mergedApp, _ := os.ReadFile(appPath)
	want := "line1=admin\nline2=base\nline3=v2\n"
	if string(mergedApp) != want {
		t.Fatalf("got merged %q, want %q", string(mergedApp), want)
	}

	// No pending upgrade should remain; only local modification vs new baseline.
	diffsAfter, err := Diff(DiffOptions{EtcDir: etcDir, VarLibDir: varLib})
	if err != nil {
		t.Fatalf("diff after merge: %v", err)
	}
	if len(diffsAfter) != 1 || diffsAfter[0].Status != "modified" {
		t.Fatalf("expected modified status after merge, got %+v", diffsAfter)
	}
}

func TestMergeConflictsAndStrategies(t *testing.T) {
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")

	_, err := Sync(SyncOptions{
		EtcDir:    etcDir,
		VarLibDir: varLib,
		GenID:     "1",
		FactoryFiles: []FactoryFile{
			{RelPath: "k.conf", Mode: 0o644, Content: []byte("key=base\n")},
			{RelPath: "t.conf", Mode: 0o644, Content: []byte("key=base\n")},
			{RelPath: "c.conf", Mode: 0o644, Content: []byte("key=base\n")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"k.conf", "t.conf", "c.conf"} {
		if err := os.WriteFile(filepath.Join(etcDir, f), []byte("key=admin\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err = Sync(SyncOptions{
		EtcDir:    etcDir,
		VarLibDir: varLib,
		GenID:     "2",
		FactoryFiles: []FactoryFile{
			{RelPath: "k.conf", Mode: 0o644, Content: []byte("key=v2\n")},
			{RelPath: "t.conf", Mode: 0o644, Content: []byte("key=v2\n")},
			{RelPath: "c.conf", Mode: 0o644, Content: []byte("key=v2\n")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Overlapping 3-way merge -> conflict markers.
	resC, err := Merge(MergeOptions{EtcDir: etcDir, VarLibDir: varLib, Strategy: "3way", Paths: []string{"c.conf"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resC) != 1 || !resC[0].HasConflicts || resC[0].Status != "conflict_markers" {
		t.Fatalf("expected conflict markers, got %+v", resC)
	}
	gotC, _ := os.ReadFile(filepath.Join(etcDir, "c.conf"))
	if !strings.Contains(string(gotC), "<<<<<<<") || !strings.Contains(string(gotC), ">>>>>>>") {
		t.Fatalf("missing conflict markers in %q", string(gotC))
	}

	// keep-local preserves admin edit.
	if _, err := Merge(MergeOptions{EtcDir: etcDir, VarLibDir: varLib, Strategy: "keep-local", Paths: []string{"k.conf"}}); err != nil {
		t.Fatal(err)
	}
	gotK, _ := os.ReadFile(filepath.Join(etcDir, "k.conf"))
	if string(gotK) != "key=admin\n" {
		t.Fatalf("keep-local got %q", string(gotK))
	}

	// take-factory overwrites with v2.
	if _, err := Merge(MergeOptions{EtcDir: etcDir, VarLibDir: varLib, Strategy: "take-factory", Paths: []string{"t.conf"}}); err != nil {
		t.Fatal(err)
	}
	gotT, _ := os.ReadFile(filepath.Join(etcDir, "t.conf"))
	if string(gotT) != "key=v2\n" {
		t.Fatalf("take-factory got %q", string(gotT))
	}
}

func TestSnapshotAndRestore(t *testing.T) {
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	snapsDir := filepath.Join(root, "snaps")

	if err := os.MkdirAll(filepath.Join(etcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "a.conf"), []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "sub", "b.conf"), []byte("suborig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.conf", filepath.Join(etcDir, "a.link")); err != nil {
		t.Fatal(err)
	}

	if _, err := Snapshot(etcDir, snapsDir, "1"); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	snaps, err := ListSnapshots(snapsDir)
	if err != nil || len(snaps) != 1 || snaps[0].GenID != "1" || snaps[0].FileCount != 3 {
		t.Fatalf("unexpected snapshots: %+v err=%v", snaps, err)
	}

	// Mutate /etc: modify a.conf, delete sub/b.conf, add extra.conf.
	if err := os.WriteFile(filepath.Join(etcDir, "a.conf"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(etcDir, "sub", "b.conf"))
	if err := os.WriteFile(filepath.Join(etcDir, "extra.conf"), []byte("extra\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := RestoreSnapshot(snapsDir, "1", etcDir); err != nil {
		t.Fatalf("restore: %v", err)
	}

	gotA, _ := os.ReadFile(filepath.Join(etcDir, "a.conf"))
	if string(gotA) != "orig\n" {
		t.Fatalf("a.conf not restored: %q", string(gotA))
	}
	gotB, _ := os.ReadFile(filepath.Join(etcDir, "sub", "b.conf"))
	if string(gotB) != "suborig\n" {
		t.Fatalf("sub/b.conf not restored: %q", string(gotB))
	}
	tgt, err := os.Readlink(filepath.Join(etcDir, "a.link"))
	if err != nil || tgt != "a.conf" {
		t.Fatalf("a.link not restored: tgt=%q err=%v", tgt, err)
	}
	if _, err := os.Stat(filepath.Join(etcDir, "extra.conf")); !os.IsNotExist(err) {
		t.Fatalf("expected extra.conf removed on restore")
	}
}

func TestCollectFactoryFromTree(t *testing.T) {
	root := t.TempDir()
	st := store.New(filepath.Join(root, "bomtree"))
	srcDir := filepath.Join(root, "pkgsrc")
	if err := os.MkdirAll(filepath.Join(srcDir, "usr", "share", "factory", "etc", "bomtree"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "usr", "share", "factory", "etc", "os-release"), []byte("ID=bomtree\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "usr", "share", "factory", "etc", "bomtree", "system.bt"), []byte("system()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, outHash, err := st.IngestDir(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	m := &store.Manifest{
		Kind:       "binary",
		Package:    "base",
		Version:    "1.0",
		Output:     "out",
		Entries:    entries,
		OutputHash: outHash,
	}
	tree, err := composefs.MergeManifests([]*store.Manifest{m})
	if err != nil {
		t.Fatal(err)
	}
	files, err := CollectFactoryFromTree(st, tree)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 factory files, got %d: %+v", len(files), files)
	}
	if files[0].RelPath != "bomtree/system.bt" || files[1].RelPath != "os-release" {
		t.Fatalf("unexpected factory files order: %+v", files)
	}
}

func TestAdjacentLineThreeWayMerge(t *testing.T) {
	merged, hasConflicts := ThreeWayMerge(
		"a=1\nb=2\n",
		"a=admin\nb=2\n",
		"a=1\nb=3\n",
		"local",
		"factory",
	)
	if hasConflicts {
		t.Fatalf("expected adjacent-line edits to auto-merge cleanly, got conflict:\n%s", merged)
	}
	if merged != "a=admin\nb=3\n" {
		t.Fatalf("unexpected merged output: %q", merged)
	}
}

func TestRemoveTrackedPathsAndConvergedHash(t *testing.T) {
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")

	// Gen 1: install two tracked symlinks.
	rep1, err := Sync(SyncOptions{
		EtcDir:    etcDir,
		VarLibDir: varLib,
		GenID:     "1",
		FactoryFiles: []FactoryFile{
			{RelPath: "systemd/system/display-manager.service", Mode: 0o777, SymlinkTarget: "/usr/lib/systemd/system/greetd.service"},
			{RelPath: "systemd/system/other.service", Mode: 0o777, SymlinkTarget: "/usr/lib/systemd/system/other.service"},
		},
	})
	if err != nil || rep1.Installed != 2 {
		t.Fatalf("gen1 sync: rep=%+v err=%v", rep1, err)
	}

	// Admin modifies other.service locally, leaves display-manager.service unmodified.
	otherPath := filepath.Join(etcDir, "systemd/system/other.service")
	_ = os.Remove(otherPath)
	if err := os.Symlink("/usr/lib/systemd/system/admin-other.service", otherPath); err != nil {
		t.Fatal(err)
	}

	// Pre-create an untracked symlink that already matches a new factory entry -> converges cleanly.
	convPath := filepath.Join(etcDir, "systemd/system/converged.target")
	if err := os.Symlink("/usr/lib/systemd/system/multi-user.target", convPath); err != nil {
		t.Fatal(err)
	}

	// Gen 2: remove both tracked symlinks + untracked path; add converged.target.
	rep2, err := Sync(SyncOptions{
		EtcDir:    etcDir,
		VarLibDir: varLib,
		GenID:     "2",
		FactoryFiles: []FactoryFile{
			{RelPath: "systemd/system/converged.target", Mode: 0o777, SymlinkTarget: "/usr/lib/systemd/system/multi-user.target"},
		},
		RemoveTrackedPaths: []string{
			"systemd/system/display-manager.service",
			"systemd/system/other.service",
			"systemd/system/never-tracked.service",
		},
	})
	if err != nil {
		t.Fatalf("gen2 sync: %v", err)
	}
	if rep2.Removed != 1 || rep2.Conflicts != 0 || rep2.Unchanged != 1 {
		t.Fatalf("unexpected gen2 report: %+v", rep2)
	}
	if _, err := os.Lstat(filepath.Join(etcDir, "systemd/system/display-manager.service")); !os.IsNotExist(err) {
		t.Fatalf("expected unmodified display-manager.service removed, err=%v", err)
	}
	if tgt, err := os.Readlink(otherPath); err != nil || tgt != "/usr/lib/systemd/system/admin-other.service" {
		t.Fatalf("expected admin-modified other.service preserved, tgt=%q err=%v", tgt, err)
	}
}


