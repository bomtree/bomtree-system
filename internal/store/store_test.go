package store

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPutBlobAndDeduplication(t *testing.T) {
	st := New(t.TempDir())
	h1, n1, err := st.PutBlob(bytes.NewReader([]byte("hello bomtree\n")))
	if err != nil {
		t.Fatalf("PutBlob 1: %v", err)
	}
	h2, n2, err := st.PutBlob(bytes.NewReader([]byte("hello bomtree\n")))
	if err != nil {
		t.Fatalf("PutBlob 2: %v", err)
	}
	if h1 != h2 || n1 != n2 || n1 != 14 {
		t.Fatalf("unexpected dedup result: (%s,%d) vs (%s,%d)", h1, n1, h2, n2)
	}
	if !st.HasBlob(h1) {
		t.Fatalf("HasBlob(%s) = false, want true", h1)
	}
	info, err := os.Stat(st.ObjectPath(h1))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("object mode = %o, want 0444", info.Mode().Perm())
	}
}

func TestIngestDeterminismAndMaterialize(t *testing.T) {
	st := New(t.TempDir())

	makeTree := func(mtime time.Time) string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "usr/bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "usr/share"), 0o755); err != nil {
			t.Fatal(err)
		}
		exe := filepath.Join(dir, "usr/bin/hello")
		txt := filepath.Join(dir, "usr/share/msg.txt")
		if err := os.WriteFile(exe, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(txt, []byte("hello world\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("hello", filepath.Join(dir, "usr/bin/hi")); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(exe, mtime, mtime)
		_ = os.Chtimes(txt, mtime, mtime)
		return dir
	}

	d1 := makeTree(time.Unix(1000, 0))
	d2 := makeTree(time.Unix(2000000, 0))

	e1, h1, err := st.IngestDir(d1)
	if err != nil {
		t.Fatalf("IngestDir 1: %v", err)
	}
	_, h2, err := st.IngestDir(d2)
	if err != nil {
		t.Fatalf("IngestDir 2: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("IngestDir not mtime-independent: %s vs %s", h1, h2)
	}

	m := &Manifest{
		Kind:       "binary",
		Package:    "hello",
		Version:    "1.0.0",
		Output:     "out",
		TargetArch: "x86_64",
		Entries:    e1,
		OutputHash: h1,
	}
	if _, err := st.WritePkgManifest(m); err != nil {
		t.Fatalf("WritePkgManifest: %v", err)
	}
	got, err := st.ReadPkgManifestByHash(h1, "out")
	if err != nil {
		t.Fatalf("ReadPkgManifestByHash: %v", err)
	}
	if err := st.VerifyManifestBlobs(got); err != nil {
		t.Fatalf("VerifyManifestBlobs: %v", err)
	}

	// Materialize and verify executable bits, symlink, and immutable 0444 object store.
	dest := filepath.Join(t.TempDir(), "mat")
	if err := st.MaterializeManifest(got, dest); err != nil {
		t.Fatalf("MaterializeManifest: %v", err)
	}
	exeInfo, err := os.Stat(filepath.Join(dest, "usr/bin/hello"))
	if err != nil {
		t.Fatal(err)
	}
	if exeInfo.Mode().Perm()&0o111 == 0 {
		t.Fatalf("materialized executable lost exec bit: %o", exeInfo.Mode().Perm())
	}
	linkTarget, err := os.Readlink(filepath.Join(dest, "usr/bin/hi"))
	if err != nil || linkTarget != "hello" {
		t.Fatalf("symlink target = %q (err=%v), want hello", linkTarget, err)
	}

	// Backing object for the executable MUST remain 0444.
	for _, e := range got.Entries {
		if e.Path == "usr/bin/hello" {
			oi, err := os.Stat(st.ObjectPath(e.SHA256))
			if err != nil {
				t.Fatal(err)
			}
			if oi.Mode().Perm() != 0o444 {
				t.Fatalf("backing object mutated to mode %o, want 0444", oi.Mode().Perm())
			}
		}
	}
}

func TestRealisationSignAndVerifyQuorum(t *testing.T) {
	st := New(t.TempDir())
	pub1, priv1, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubKeys := map[string]ed25519.PublicKey{"k1": pub1, "k2": pub2}

	r := &Realisation{
		InputHash:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Package:    "hello",
		Version:    "1.0",
		TargetArch: "x86_64",
		Outputs:    map[string]string{"out": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}
	if err := SignRealisation(r, "ci-eu", "k1", priv1); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRealisation(r, pubKeys, 1); err != nil {
		t.Fatalf("quorum 1 failed: %v", err)
	}
	if err := VerifyRealisation(r, pubKeys, 2); err == nil {
		t.Fatal("expected quorum 2 to fail with 1 signature")
	}

	// Duplicate signature from same key must NOT satisfy quorum 2.
	if err := SignRealisation(r, "ci-eu-dup", "k1", priv1); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRealisation(r, pubKeys, 2); err == nil {
		t.Fatal("expected quorum 2 to fail with duplicate key")
	}

	if err := SignRealisation(r, "ci-us", "k2", priv2); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteRealisation(r.InputHash, r); err != nil {
		t.Fatal(err)
	}
	loaded, err := st.ReadRealisation(r.InputHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRealisation(loaded, pubKeys, 2); err != nil {
		t.Fatalf("quorum 2 failed after round-trip: %v", err)
	}
}
