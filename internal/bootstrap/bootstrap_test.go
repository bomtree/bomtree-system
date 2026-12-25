//go:build linux

package bootstrap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/store"
)

func buildTestTarGz(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), "sha256:" + hex.EncodeToString(sum[:])
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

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

func TestRunGraphEndToEnd(t *testing.T) {
	// Serve a tiny source tarball over httptest for Phase 1 fetch.
	tarData, tarHash := buildTestTarGz(t, map[string]string{
		"tool.c": "int main(void){return 0;}\n",
		"data.txt": "bomtree-graph-seed\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	// Create a tiny local Git Starlark package repo with a deterministic tool package.
	repoDir := t.TempDir()
	files := map[string]string{
		"REPO.star": `repo_meta(name = "mini", schema_version = 1, platforms = ["x86_64", "aarch64"])` + "\n",
		"lib/fetch.star": `def https_tarball(url, hash):
    return source_spec(handler = "https_tarball", url = url, hash = hash)
`,
		"pkgs/m/minitool/BUILD.star": `load("//lib/fetch.star", "https_tarball")

package(
    name = "minitool",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
    src = https_tarball(
        url = "` + srv.URL + `/tool.tar.gz",
        hash = "` + tarHash + `",
    ),
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/bin" "$OUT/out/usr/share/minitool"
cp /src/main/data.txt "$OUT/out/usr/share/minitool/data.txt"
gcc -static -O2 -fno-ident -Wl,--build-id=none -x c - -o "$OUT/out/usr/bin/sh" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *out = getenv("OUT");
    if (!out) return 0;
    char dstdir[256], dst[300];
    snprintf(dstdir, sizeof(dstdir), "%s/out/usr/bin", out);
    mkdir(out, 0755);
    char o1[256], o2[256];
    snprintf(o1, sizeof(o1), "%s/out", out); mkdir(o1, 0755);
    snprintf(o2, sizeof(o2), "%s/out/usr", out); mkdir(o2, 0755);
    mkdir(dstdir, 0755);
    snprintf(dst, sizeof(dst), "%s/sh", dstdir);
    FILE *in = fopen("/bin/sh", "rb");
    if (!in) return 1;
    FILE *fp = fopen(dst, "wb");
    if (!fp) { fclose(in); return 1; }
    char buf[4096]; size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, fp);
    fclose(in); fclose(fp);
    chmod(dst, 0755);
    return 0;
}
EOF
""",
)
`,
		"pkgs/m/minitool-s1/BUILD.star": `load("//lib/fetch.star", "https_tarball")

package(
    name = "minitool-s1",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
    src = https_tarball(
        url = "` + srv.URL + `/tool.tar.gz",
        hash = "` + tarHash + `",
    ),
    outputs = ["out"],
    build_cmd = "self-copy",
)
`,
	}
	for rel, body := range files {
		p := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, repoDir, "init", "-b", "main")
	runGit(t, repoDir, "config", "user.email", "test@bomtree.local")
	runGit(t, repoDir, "config", "user.name", "Test")
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "seed")
	runGit(t, repoDir, "tag", "v1.0.0")

	storeDir := t.TempDir()
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := RunGraph(context.Background(), GraphOptions{
		StoreDir:  storeDir,
		RepoURL:   repoDir,
		RepoRev:   "v1.0.0",
		RepoAlias: "bomtree",
		Arch:      "x86_64",
		MaxStage:  Stage3Verify,
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#minitool-s1"},
			{"bomtree#minitool-s1"},
			{"bomtree#minitool-s1"},
		},
		SigningKey: priv,
		BuilderID:  "graph-boot",
		KeyID:      "graph-key",
	})
	if err != nil {
		t.Fatalf("RunGraph: %v", err)
	}
	if !rep.Verified || !rep.Signed || len(rep.Committed) != 1 {
		t.Fatalf("unexpected RunGraph report: %+v", rep)
	}
	st := store.New(storeDir)
	real, err := st.ReadRealisation(rep.Committed[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyRealisation(real, map[string]*store.Verifier{"graph-key": pub}, 1); err != nil {
		t.Fatalf("signature verify failed: %v", err)
	}
}

