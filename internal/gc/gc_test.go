//go:build linux || darwin

package gc

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestGCMarkSweepActiveMountsAndGracePeriod(t *testing.T) {
	storeDir := t.TempDir()
	runDir := t.TempDir()
	st := store.New(storeDir)

	// Create 3 blobs:
	// - keptBlob: referenced only via an active mount's .cfs redirect xattr
	// - deadBlob: unreferenced, backdated past grace period -> must be swept
	// - freshBlob: unreferenced, just written -> must be spared by GracePeriod
	keptHash, _, err := st.PutBlob(bytes.NewReader([]byte("keep-me")))
	if err != nil {
		t.Fatal(err)
	}
	deadHash, _, err := st.PutBlob(bytes.NewReader([]byte("sweep-me")))
	if err != nil {
		t.Fatal(err)
	}

	m := &store.Manifest{
		Kind:       "binary",
		Package:    "keptpkg",
		Version:    "1.0",
		Output:     "out",
		OutputHash: "sha256:" + keptHash,
		Entries: []store.Entry{
			{Path: "usr/bin/kept", Type: "reg", Mode: 0o755, Size: 7, SHA256: keptHash},
		},
	}
	cfsPath, tree, _, err := composefs.CompileOrGet(st, []*store.Manifest{m})
	if err != nil {
		t.Fatalf("CompileOrGet: %v", err)
	}
	closureHex := store.TrimHashPrefix(tree.ClosureHash)

	// Register live active-mount pointing to current PID.
	activePath, err := RegisterActiveMount(storeDir, runDir, RootRecord{
		Name:     "live-shell",
		PID:      os.Getpid(),
		Closures: []string{closureHex},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register a stale mount with a dead PID.
	if _, err := RegisterActiveMount(storeDir, runDir, RootRecord{
		Name:     "dead-shell",
		PID:      999999,
		Closures: []string{"0000000000000000000000000000000000000000000000000000000000000000"},
	}); err != nil {
		t.Fatal(err)
	}

	// DryRun with GracePeriod=0 must report deadBlob + stale mount without deleting anything.
	dryRep, err := Run(Options{StoreDir: storeDir, RunDir: runDir, GracePeriod: 0, DryRun: true})
	if err != nil {
		t.Fatalf("GC dry-run: %v", err)
	}
	if dryRep.StaleMountsRemoved != 1 || dryRep.RemovedBlobs != 1 || dryRep.KeptBlobs != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if !st.HasBlob(deadHash) {
		t.Fatal("dry-run deleted deadBlob!")
	}

	// Real run with GracePeriod=0 sweeps deadBlob and stale mount, keeps active .cfs + keptBlob.
	rep, err := Run(Options{StoreDir: storeDir, RunDir: runDir, GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC run: %v", err)
	}
	if rep.StaleMountsRemoved != 1 || rep.RemovedBlobs != 1 {
		t.Fatalf("unexpected GC report: %+v", rep)
	}
	if st.HasBlob(deadHash) {
		t.Fatal("expected deadBlob to be swept")
	}
	if !st.HasBlob(keptHash) {
		t.Fatal("expected keptBlob (referenced by active .cfs) to survive")
	}
	if _, err := os.Stat(cfsPath); err != nil {
		t.Fatalf("expected active .cfs to survive: %v", err)
	}

	// Grace period test: freshly created unreferenced blob is NOT swept.
	freshHash, _, err := st.PutBlob(bytes.NewReader([]byte("fresh-blob")))
	if err != nil {
		t.Fatal(err)
	}
	repFresh, err := Run(Options{StoreDir: storeDir, RunDir: runDir, GracePeriod: 60 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if repFresh.RemovedBlobs != 0 || !st.HasBlob(freshHash) {
		t.Fatalf("expected freshBlob to be spared by grace period, report=%+v", repFresh)
	}

	// Unregister active mount, then sweep with GracePeriod=0 -> .cfs and keptBlob reclaimed.
	if err := UnregisterActiveMount(activePath); err != nil {
		t.Fatal(err)
	}
	// Ensure dir is empty of active mounts.
	if ents, _ := os.ReadDir(filepath.Join(runDir, "active-mounts")); len(ents) != 0 {
		t.Fatalf("expected active-mounts empty, got %d", len(ents))
	}
	repFinal, err := Run(Options{StoreDir: storeDir, RunDir: runDir, GracePeriod: 0})
	if err != nil {
		t.Fatal(err)
	}
	if repFinal.RemovedEnvs != 1 || repFinal.RemovedBlobs != 2 {
		t.Fatalf("unexpected final GC report: %+v", repFinal)
	}
	if st.HasBlob(keptHash) || st.HasBlob(freshHash) {
		t.Fatal("expected all unreferenced blobs reclaimed after active mount exited")
	}
}

func TestGCGenerationDirectoryRoot(t *testing.T) {
	storeDir := t.TempDir()
	st := store.New(storeDir)
	keptHash, _, err := st.PutBlob(bytes.NewReader([]byte("gen-kept-blob")))
	if err != nil {
		t.Fatal(err)
	}
	deadHash, _, err := st.PutBlob(bytes.NewReader([]byte("gen-dead-blob")))
	if err != nil {
		t.Fatal(err)
	}

	m := &store.Manifest{
		Kind:       "binary",
		Package:    "base",
		Version:    "1.0",
		Output:     "out",
		OutputHash: "sha256:" + keptHash,
		Entries: []store.Entry{
			{Path: "usr/bin/init", Type: "reg", Mode: 0o755, Size: 13, SHA256: keptHash},
		},
	}
	if _, err := st.WritePkgManifest(m); err != nil {
		t.Fatal(err)
	}
	cfsPath, tree, _, err := composefs.CompileOrGet(st, []*store.Manifest{m})
	if err != nil {
		t.Fatal(err)
	}

	genDir := filepath.Join(storeDir, "generations", "1")
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := RootRecord{
		Name:      "gen-1",
		Kind:      "generation",
		Closures:  []string{tree.ClosureHash},
		PkgHashes: []string{m.OutputHash},
	}
	if err := writeJSONAtomic(filepath.Join(genDir, "generation.json"), rec); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(Options{StoreDir: storeDir, GracePeriod: 0})
	if err != nil {
		t.Fatalf("GC run: %v", err)
	}
	if rep.LiveRoots != 1 || rep.RemovedBlobs != 1 || rep.RemovedEnvs != 0 || rep.RemovedPkg != 0 {
		t.Fatalf("unexpected GC report: %+v", rep)
	}
	if !st.HasBlob(keptHash) || st.HasBlob(deadHash) {
		t.Fatalf("kept=%v dead=%v", st.HasBlob(keptHash), st.HasBlob(deadHash))
	}
	if _, err := os.Stat(cfsPath); err != nil {
		t.Fatalf("expected generation .cfs kept: %v", err)
	}
}

