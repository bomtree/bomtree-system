//go:build linux

package bootstrap

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestMain(m *testing.M) {
	sandbox.MaybeRunInit()
	os.Exit(m.Run())
}

func TestLoadStagesConfig(t *testing.T) {
	stagesPath := filepath.Join("..", "..", "bootstrap", "stages.star")
	cfg, err := LoadStagesConfig(stagesPath)
	if err != nil {
		t.Fatalf("LoadStagesConfig(%s): %v", stagesPath, err)
	}
	for _, arch := range []string{"x86_64", "aarch64"} {
		ac, ok := cfg.Architectures[arch]
		if !ok {
			t.Fatalf("missing arch %q in stages.star", arch)
		}
		if len(ac.Stage0Packages) == 0 || len(ac.Stage2Packages) == 0 || len(ac.Stage3Packages) == 0 {
			t.Fatalf("empty stage packages for %q: %+v", arch, ac)
		}
	}
}

func TestMiniBootstrapBitIdenticalAndSigned(t *testing.T) {
	storeDir := t.TempDir()
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := RunMini(context.Background(), Options{
		StoreDir:   storeDir,
		Arch:       "x86_64",
		MaxStage:   Stage3Verify,
		SigningKey: priv,
		BuilderID:  "bootstrap-test",
		KeyID:      "boot-key",
	})
	if err != nil {
		t.Fatalf("RunMini: %v", err)
	}
	if !rep.Verified || !rep.Signed || len(rep.Stages) != 4 || len(rep.Mismatches) != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if len(rep.Committed) != 1 {
		t.Fatalf("expected 1 committed realisation, got %v", rep.Committed)
	}

	// Verify Stage 2 == Stage 3 output hash explicitly and signature verifies under PQ hybrid verifier.
	s2Hash := rep.Stages[2].Packages["mini-toolchain"].Outputs["out"]
	s3Hash := rep.Stages[3].Packages["mini-toolchain"].Outputs["out"]
	if s2Hash == "" || s2Hash != s3Hash {
		t.Fatalf("stage2 (%s) != stage3 (%s)", s2Hash, s3Hash)
	}

	st := store.New(storeDir)
	real, err := st.ReadRealisation(rep.Committed[0])
	if err != nil {
		t.Fatalf("ReadRealisation: %v", err)
	}
	if len(real.Signatures) != 1 || real.Signatures[0].Algorithm != store.AlgoHybrid {
		t.Fatalf("expected hybrid PQ signature, got %+v", real.Signatures)
	}
	if err := store.VerifyRealisation(real, map[string]*store.Verifier{"boot-key": pub}, 1); err != nil {
		t.Fatalf("hybrid PQ signature failed verification: %v", err)
	}
}

func TestMiniBootstrapDetectsNonDeterminism(t *testing.T) {
	storeDir := t.TempDir()
	rep, err := RunMini(context.Background(), Options{
		StoreDir:               storeDir,
		Arch:                   "x86_64",
		MaxStage:               Stage3Verify,
		NonDeterministicStage3: true,
	})
	if err == nil {
		t.Fatalf("expected verification error when stage3 drifts, got verified=%v", rep.Verified)
	}
	if rep.Verified || len(rep.Mismatches) != 1 {
		t.Fatalf("expected 1 mismatch, got %+v", rep)
	}
	if len(rep.Committed) != 0 {
		t.Fatalf("must NOT commit unverified artifacts on stage2/3 mismatch: %+v", rep.Committed)
	}
	foundApp := false
	for _, f := range rep.Mismatches[0].DifferingFiles {
		if f == "usr/bin/mini-app" {
			foundApp = true
		}
	}
	if !foundApp {
		t.Fatalf("expected usr/bin/mini-app in differing files, got %v", rep.Mismatches[0].DifferingFiles)
	}
}
