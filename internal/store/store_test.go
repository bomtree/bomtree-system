package store

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestIngestAndMaterializeSetuid(t *testing.T) {
	st := New(t.TempDir())
	src := t.TempDir()
	binDir := filepath.Join(src, "usr/bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	suidPath := filepath.Join(binDir, "sudo")
	exePath := filepath.Join(binDir, "plain")
	txtPath := filepath.Join(binDir, "note.txt")
	if err := os.WriteFile(suidPath, []byte("fake-sudo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(suidPath, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exePath, []byte("fake-plain"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(txtPath, []byte("note"), 0o644); err != nil {
		t.Fatal(err)
	}

	entries, outHash, err := st.IngestDir(src)
	if err != nil {
		t.Fatalf("IngestDir: %v", err)
	}
	byPath := make(map[string]Entry, len(entries))
	for _, e := range entries {
		byPath[e.Path] = e
	}
	if got := byPath["usr/bin/sudo"].Mode; got != 0o4755 {
		t.Fatalf("sudo Entry.Mode = %o, want 4755", got)
	}
	if got := byPath["usr/bin/plain"].Mode; got != 0o755 {
		t.Fatalf("plain Entry.Mode = %o, want 755", got)
	}
	if got := byPath["usr/bin/note.txt"].Mode; got != 0o644 {
		t.Fatalf("note.txt Entry.Mode = %o, want 644", got)
	}

	m := &Manifest{
		Kind:       "binary",
		Package:    "sudo",
		Version:    "1.9.17p2",
		Output:     "out",
		Entries:    entries,
		OutputHash: outHash,
	}
	dest := filepath.Join(t.TempDir(), "mat")
	if err := st.MaterializeManifest(m, dest); err != nil {
		t.Fatalf("MaterializeManifest: %v", err)
	}
	suidInfo, err := os.Stat(filepath.Join(dest, "usr/bin/sudo"))
	if err != nil {
		t.Fatal(err)
	}
	if suidInfo.Mode()&os.ModeSetuid == 0 || suidInfo.Mode().Perm() != 0o755 {
		t.Fatalf("materialized sudo mode = %v (%o), want setuid 0755", suidInfo.Mode(), suidInfo.Mode().Perm())
	}
	// Backing object blob must stay 0444 with no setuid bit.
	objInfo, err := os.Stat(st.ObjectPath(byPath["usr/bin/sudo"].SHA256))
	if err != nil {
		t.Fatal(err)
	}
	if objInfo.Mode().Perm() != 0o444 || objInfo.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("backing object mode = %v, want 0444 without setuid", objInfo.Mode())
	}
}

func TestRealisationSignAndVerifyQuorum(t *testing.T) {
	st := New(t.TempDir())
	pub1, priv1, err := GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Verify ParsePublicKey / String round-trip with algorithm-prefixed keys.
	encoded1 := pub1.String()
	if !strings.HasPrefix(encoded1, AlgoHybrid+":") {
		t.Fatalf("unexpected encoded key prefix: %q", encoded1[:32])
	}
	parsedKeys, err := ParsePublicKeys(map[string]string{
		"k1": encoded1,
		"k2": pub2.String(),
	})
	if err != nil {
		t.Fatalf("ParsePublicKeys: %v", err)
	}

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
	if r.Signatures[0].Algorithm != AlgoHybrid {
		t.Fatalf("signature algorithm = %q, want %q", r.Signatures[0].Algorithm, AlgoHybrid)
	}
	if err := VerifyRealisation(r, parsedKeys, 1); err != nil {
		t.Fatalf("quorum 1 failed: %v", err)
	}
	if err := VerifyRealisation(r, parsedKeys, 2); err == nil {
		t.Fatal("expected quorum 2 to fail with 1 signature")
	}

	// Duplicate signature from same key must NOT satisfy quorum 2.
	if err := SignRealisation(r, "ci-eu-dup", "k1", priv1); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRealisation(r, parsedKeys, 2); err == nil {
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
	if err := VerifyRealisation(loaded, parsedKeys, 2); err != nil {
		t.Fatalf("quorum 2 failed after round-trip: %v", err)
	}
}

func TestHybridTamperDowngradeAndStandaloneAlgos(t *testing.T) {
	payload := []byte(`{"input_hash":"sha256:abc","outputs":{"out":"sha256:def"}}`)

	pub, priv, err := GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := priv.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(payload, sig) {
		t.Fatal("valid hybrid signature failed to verify")
	}

	// Split hybrid signature into Ed25519 and ML-DSA-65 halves and tamper each one.
	body := strings.TrimPrefix(sig, AlgoHybrid+":")
	edB64, mlB64, ok := strings.Cut(body, "+")
	if !ok {
		t.Fatalf("malformed hybrid signature")
	}
	flipFirst := func(b64 string) string {
		raw, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		raw[0] ^= 0xff
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	if pub.Verify(payload, AlgoHybrid+":"+flipFirst(edB64)+"+"+mlB64) {
		t.Fatal("expected tampered Ed25519 half to fail verification")
	}
	if pub.Verify(payload, AlgoHybrid+":"+edB64+"+"+flipFirst(mlB64)) {
		t.Fatal("expected tampered ML-DSA-65 half to fail verification")
	}

	// Downgrade attack: standalone Ed25519 signature must NOT verify against a hybrid verifier.
	if pub.Verify(payload, AlgoEd25519+":"+edB64) {
		t.Fatal("expected algorithm downgrade (ed25519 sig against hybrid key) to be rejected")
	}
	rDowngrade := &Realisation{
		InputHash: "sha256:abc",
		Outputs:   map[string]string{"out": "sha256:def"},
		Signatures: []Signature{
			{BuilderID: "evil", KeyID: "k", Algorithm: AlgoEd25519, Sig: AlgoEd25519 + ":" + edB64},
		},
	}
	if err := VerifyRealisation(rDowngrade, map[string]*Verifier{"k": pub}, 1); !errors.Is(err, ErrBrokenSignature) {
		t.Fatalf("expected VerifyRealisation to return ErrBrokenSignature on downgrade, got: %v", err)
	}

	// Standalone ML-DSA-65 and Ed25519 modes.
	for name, gen := range map[string]func() (*Verifier, *Signer, error){
		AlgoMLDSA65: func() (*Verifier, *Signer, error) { return GenerateMLDSA65KeyPair(nil) },
		AlgoEd25519: func() (*Verifier, *Signer, error) { return GenerateEd25519KeyPair(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			v, s, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParsePublicKey(v.String())
			if err != nil {
				t.Fatalf("ParsePublicKey(%s): %v", name, err)
			}
			sg, err := s.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Verify(payload, sg) {
				t.Fatalf("%s signature failed verification", name)
			}
			if parsed.Verify([]byte("other"), sg) {
				t.Fatalf("%s verified wrong payload", name)
			}
		})
	}
}

func TestPrivateKeySerializationRoundTrip(t *testing.T) {
	payload := []byte("bomtree-privkey-roundtrip")
	for name, gen := range map[string]func() (*Verifier, *Signer, error){
		AlgoHybrid:  func() (*Verifier, *Signer, error) { return GenerateHybridKeyPair(nil) },
		AlgoMLDSA65: func() (*Verifier, *Signer, error) { return GenerateMLDSA65KeyPair(nil) },
		AlgoEd25519: func() (*Verifier, *Signer, error) { return GenerateEd25519KeyPair(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			pub, priv, err := gen()
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			privPath := filepath.Join(dir, "builder.key")
			pubPath := filepath.Join(dir, "builder.pub")
			if err := WriteKeyPair(privPath, pubPath, pub, priv); err != nil {
				t.Fatalf("WriteKeyPair: %v", err)
			}
			info, err := os.Stat(privPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("private key mode = %o, want 0600", info.Mode().Perm())
			}
			loadedPriv, err := LoadPrivateKeyFile(privPath)
			if err != nil {
				t.Fatalf("LoadPrivateKeyFile: %v", err)
			}
			pubBytes, err := os.ReadFile(pubPath)
			if err != nil {
				t.Fatal(err)
			}
			loadedPub, err := ParsePublicKey(string(pubBytes))
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			sig, err := loadedPriv.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			if !loadedPub.Verify(payload, sig) {
				t.Fatalf("round-tripped %s key pair failed verification", name)
			}
		})
	}
}

