//go:build linux

package store

import (
	"bytes"
	"errors"
	"testing"
)

func TestFSVerityGracefulOnTempDir(t *testing.T) {
	st := New(t.TempDir())
	h, _, err := st.PutBlob(bytes.NewReader([]byte("verity-test-payload")))
	if err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		Kind:       "binary",
		Package:    "vpkg",
		Version:    "1.0",
		Output:     "out",
		OutputHash: "sha256:" + h,
		Entries: []Entry{
			{Path: "usr/bin/v", Type: "reg", Mode: 0o755, Size: 19, SHA256: h},
		},
	}

	// Verify helper either enables fs-verity cleanly (ext4/f2fs with verity) or reports ErrVerityUnsupported (tmpfs/overlay).
	p := st.ObjectPath(h)
	err = EnableFSVerity(p)
	if err != nil && !errors.Is(err, ErrVerityUnsupported) {
		t.Fatalf("unexpected EnableFSVerity error: %v", err)
	}
	enabled, already, unsupported, err := EnableFSVerityForManifests(st, []*Manifest{m})
	if err != nil {
		t.Fatalf("EnableFSVerityForManifests: %v", err)
	}
	if enabled+already+unsupported != 1 {
		t.Fatalf("expected 1 total processed blob, got enabled=%d already=%d unsupported=%d", enabled, already, unsupported)
	}
}
