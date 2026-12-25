//go:build linux

package daemon

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestDaemonPingMountReleaseAndGC(t *testing.T) {
	storeDir := t.TempDir()
	runDir := t.TempDir()
	sockPath := filepath.Join(runDir, "bomtreed.sock")

	st := store.New(storeDir)
	h, _, err := st.PutBlob(bytes.NewReader([]byte("daemon-test")))
	if err != nil {
		t.Fatal(err)
	}
	m := &store.Manifest{
		Kind:       "binary",
		Package:    "demo",
		Version:    "1.0",
		Output:     "out",
		OutputHash: "sha256:" + h,
		Entries: []store.Entry{
			{Path: "usr/bin/demo", Type: "reg", Mode: 0o755, Size: 11, SHA256: h},
		},
	}
	_, tree, _, err := composefs.CompileOrGet(st, []*store.Manifest{m})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewServer(storeDir, runDir, sockPath, "")
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(ctx) }()

	// Wait for socket to come up.
	client := NewClient(sockPath)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if Available(sockPath) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	ping, err := client.Ping()
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if ping.StoreDir != storeDir {
		t.Fatalf("Ping StoreDir = %q, want %q", ping.StoreDir, storeDir)
	}

	// Reject path traversal closure hash.
	if _, err := client.PrepareMount("../escape"); err == nil || !strings.Contains(err.Error(), "invalid closure hash") {
		t.Fatalf("expected invalid closure hash error, got: %v", err)
	}

	// Prepare mount -> verify active GC root keeps blob alive.
	prep, err := client.PrepareMount(tree.ClosureHash)
	if err != nil {
		t.Fatalf("PrepareMount: %v", err)
	}
	if prep.MountID == "" {
		t.Fatal("expected non-empty MountID")
	}

	repLive, err := client.GC(0, false)
	if err != nil {
		t.Fatalf("GC while mounted: %v", err)
	}
	if repLive.KeptBlobs != 1 || repLive.RemovedBlobs != 0 {
		t.Fatalf("expected kept=1 removed=0 while mounted, got %+v", repLive)
	}

	// Release mount -> GC reclaims blob and .cfs.
	if err := client.ReleaseMount(prep.MountID); err != nil {
		t.Fatalf("ReleaseMount: %v", err)
	}
	repAfter, err := client.GC(0, false)
	if err != nil {
		t.Fatalf("GC after release: %v", err)
	}
	if repAfter.RemovedBlobs != 1 || repAfter.RemovedEnvs != 1 {
		t.Fatalf("expected removed_blobs=1 removed_envs=1 after release, got %+v", repAfter)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("ListenAndServe shutdown error: %v", err)
	}
}
