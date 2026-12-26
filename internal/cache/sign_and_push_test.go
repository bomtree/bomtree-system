package cache

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/store"
)

func seedUnsignedStage(t *testing.T) (string, string, *store.Realisation) {
	t.Helper()
	ctx := context.Background()
	stDir := t.TempDir()
	st := store.New(stDir)
	pkgDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkgDir, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "usr", "bin", "hello"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	entries, outHash, err := st.IngestDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	m := &store.Manifest{
		Kind:       "binary",
		Package:    "hello",
		Version:    "1.0.0",
		Output:     "out",
		TargetOS:   "linux",
		TargetArch: "x86_64",
		License:    "MIT",
		Entries:    entries,
		OutputHash: outHash,
	}
	if _, err := st.WritePkgManifest(m); err != nil {
		t.Fatal(err)
	}
	inHash := "sha256:" + strings.Repeat("a", 64)
	r := &store.Realisation{
		InputHash:          inHash,
		EffectiveInputHash: inHash,
		Package:            "hello",
		Version:            "1.0.0",
		TargetOS:           "linux",
		TargetArch:         "x86_64",
		Outputs:            map[string]string{"out": outHash},
		Signatures: []store.Signature{
			{BuilderID: "untrusted-build", KeyID: "fake", Sig: "forged"},
		},
	}
	if err := st.WriteRealisation(inHash, r); err != nil {
		t.Fatal(err)
	}

	stageDir := t.TempDir()
	stageClient, err := NewClient("file://" + stageDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stageClient.PushRealisation(ctx, st, inHash, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	return stageDir, inHash, r
}

func TestSignAndPushFromDir(t *testing.T) {
	ctx := context.Background()
	stageDir, inHash, _ := seedUnsignedStage(t)

	pub, signer, err := store.GenerateHybridKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dstDir := t.TempDir()
	dstClient, err := NewClient("file://" + dstDir)
	if err != nil {
		t.Fatal(err)
	}

	results, err := dstClient.SignAndPushFromDir(ctx, stageDir, signer, "ci-x86_64", "ci-key", map[string]bool{inHash: true})
	if err != nil {
		t.Fatalf("SignAndPushFromDir: %v", err)
	}
	if len(results) != 1 || results[0].InputHash != inHash {
		t.Fatalf("unexpected results: %+v", results)
	}

	pullStore := store.New(t.TempDir())
	policy := &TrustPolicy{
		Keys:   map[string]*store.Verifier{"ci-key": pub},
		Quorum: 1,
	}
	pulled, _, err := dstClient.PullRealisation(ctx, pullStore, inHash, policy)
	if err != nil {
		t.Fatalf("PullRealisation: %v", err)
	}
	if len(pulled.Signatures) != 1 || pulled.Signatures[0].KeyID != "ci-key" {
		t.Fatalf("expected untrusted signature stripped and replaced with ci-key, got %+v", pulled.Signatures)
	}
}

func TestSignAndPushFromDirRejectsInvalidInputs(t *testing.T) {
	ctx := context.Background()
	_, signer, err := store.GenerateHybridKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dstClient, err := NewClient("file://" + t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("disallowed_hash", func(t *testing.T) {
		stageDir, _, _ := seedUnsignedStage(t)
		_, err := dstClient.SignAndPushFromDir(ctx, stageDir, signer, "ci", "ci-key", map[string]bool{})
		if err == nil || !strings.Contains(err.Error(), "allow-hashes") {
			t.Fatalf("expected allow-hashes rejection, got %v", err)
		}
	})

	t.Run("symlinked_realisation", func(t *testing.T) {
		stageDir, inHash, r := seedUnsignedStage(t)
		target := filepath.Join(t.TempDir(), "real.json")
		raw, _ := json.Marshal(r)
		if err := os.WriteFile(target, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		realFile := filepath.Join(stageDir, "realisations", store.TrimHashPrefix(inHash)+".json")
		_ = os.Remove(realFile)
		if err := os.Symlink(target, realFile); err != nil {
			t.Fatal(err)
		}
		_, err := dstClient.SignAndPushFromDir(ctx, stageDir, signer, "ci", "ci-key", nil)
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink rejection, got %v", err)
		}
	})

	t.Run("symlinked_bundle", func(t *testing.T) {
		stageDir, _, r := seedUnsignedStage(t)
		relBundle := splitBundlePath(r.Outputs["out"], "out")
		fullBundle := filepath.Join(stageDir, filepath.FromSlash(relBundle))
		moved := filepath.Join(t.TempDir(), "bundle.tar.zst")
		data, err := os.ReadFile(fullBundle)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(moved, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(fullBundle)
		if err := os.Symlink(moved, fullBundle); err != nil {
			t.Fatal(err)
		}
		_, err = dstClient.SignAndPushFromDir(ctx, stageDir, signer, "ci", "ci-key", nil)
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink rejection, got %v", err)
		}
	})

	t.Run("tampered_bundle", func(t *testing.T) {
		stageDir, _, r := seedUnsignedStage(t)
		relBundle := splitBundlePath(r.Outputs["out"], "out")
		fullBundle := filepath.Join(stageDir, filepath.FromSlash(relBundle))
		if err := os.WriteFile(fullBundle, []byte("not-a-valid-zstd-bundle"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := dstClient.SignAndPushFromDir(ctx, stageDir, signer, "ci", "ci-key", nil)
		if err == nil {
			t.Fatal("expected error for tampered bundle")
		}
	})
}
