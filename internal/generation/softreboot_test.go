//go:build linux

package generation

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bomtree/bomtree-system/internal/store"
)

func TestParseMountInfoAndActiveCFSDetection(t *testing.T) {
	sample := `
24 1 8:2 / / rw,relatime shared:1 - ext4 /dev/vda2 rw
25 24 0:22 / /run rw,nosuid,nodev shared:2 - tmpfs tmpfs rw,mode=755
26 25 7:0 / /run/bomtree/cfs-111111111111 ro,relatime - erofs /dev/loop0 ro
27 25 7:1 / /run/bomtree/cfs-222222222222 ro,relatime - erofs /dev/loop1 ro
28 24 0:25 / /usr ro,relatime - overlay overlay ro,lowerdir=/run/bomtree/cfs-222222222222::/bomtree/objects,redirect_dir=on,metacopy=on
`
	entries := parseMountInfo([]byte(sample))
	if len(entries) != 5 {
		t.Fatalf("parsed %d entries, want 5", len(entries))
	}
	if !isMountedIn(entries, "/run/bomtree/cfs-111111111111") {
		t.Fatal("expected cfs-111111111111 to be reported mounted")
	}
	if isMountedIn(entries, "/run/nextroot") {
		t.Fatal("expected /run/nextroot to not be reported mounted")
	}
	keep := activeCFSMountsForUsr(entries, "/run/bomtree")
	if !keep["/run/bomtree/cfs-222222222222"] {
		t.Fatalf("expected active cfs-222222222222 to be kept, got %+v", keep)
	}
	if keep["/run/bomtree/cfs-111111111111"] {
		t.Fatalf("expected stale cfs-111111111111 not to be kept, got %+v", keep)
	}

	// Single-colon lowerdir fallback format.
	sampleSingle := `
28 24 0:25 / /usr ro,relatime - overlay overlay ro,lowerdir=/run/bomtree/cfs-abcdef012345:/bomtree/objects,redirect_dir=on
`
	keepSingle := activeCFSMountsForUsr(parseMountInfo([]byte(sampleSingle)), "/run/bomtree")
	if !keepSingle["/run/bomtree/cfs-abcdef012345"] {
		t.Fatalf("expected single-colon lowerdir cfs mount to be kept, got %+v", keepSingle)
	}
}

func TestPrepareSoftRebootDryRun(t *testing.T) {
	root := t.TempDir()
	st := store.New(filepath.Join(root, "bomtree"))
	m := buildTestManifest(t, st, "base", "1.0", map[string]string{
		"usr/lib/systemd/systemd": "fake-systemd",
	})
	mgr := NewManager(st, filepath.Join(root, "etc"), filepath.Join(root, "var-lib"), filepath.Join(root, "boot"))
	res, err := mgr.Apply(ApplyOptions{
		Profile:   "vm",
		Manifests: []*store.Manifest{m},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	sr, err := PrepareSoftReboot(SoftRebootOptions{
		StoreDir: st.Root,
		RunDir:   filepath.Join(root, "run/bomtree"),
		NextRoot: filepath.Join(root, "run/nextroot"),
		DryRun:   true,
	})
	if err != nil {
		t.Fatalf("PrepareSoftReboot DryRun: %v", err)
	}
	wantHex := store.TrimHashPrefix(res.Generation.ClosureHash)
	if sr.GenerationID != 1 || sr.ClosureHash != wantHex {
		t.Fatalf("unexpected result: %+v", sr)
	}
	if sr.CFSMount != filepath.Join(root, "run/bomtree", "cfs-"+wantHex[:12]) {
		t.Fatalf("unexpected CFSMount: %q", sr.CFSMount)
	}
	if _, err := os.Stat(sr.CFSPath); err != nil {
		t.Fatalf("expected CFSPath %s to exist: %v", sr.CFSPath, err)
	}
}
