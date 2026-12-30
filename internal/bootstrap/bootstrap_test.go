//go:build linux

package bootstrap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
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
	stagesPath := filepath.Join("..", "..", "bootstrap", "stages.bt")
	cfg, err := LoadStagesConfig(stagesPath)
	if err != nil {
		t.Fatalf("LoadStagesConfig(%s): %v", stagesPath, err)
	}
	for _, arch := range []string{"x86_64", "aarch64"} {
		ac, ok := cfg.Architectures[arch]
		if !ok {
			t.Fatalf("missing arch %q in stages.bt", arch)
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
		"REPO.bt": `repo_meta(name = "mini", schema_version = 1, platforms = ["x86_64", "aarch64"])` + "\n",
		"lib/fetch.bt": `def https_tarball(url, hash):
    return source_spec(handler = "https_tarball", url = url, hash = hash)
`,
		"pkgs/m/minitool/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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
		"pkgs/m/minitool-s1/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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

func TestRunGraphStage1CommitsBaseAndAutoLoadsInBuilder(t *testing.T) {
	tarData, tarHash := buildTestTarGz(t, map[string]string{
		"tool.c": "int main(void){return 0;}\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	repoDir := t.TempDir()
	files := map[string]string{
		"REPO.bt": `repo_meta(name = "mini", schema_version = 1, platforms = ["x86_64", "aarch64"])` + "\n",
		"lib/fetch.bt": `def https_tarball(url, hash):
    return source_spec(handler = "https_tarball", url = url, hash = hash)
`,
		"pkgs/m/minitool/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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
mkdir -p "$OUT/out/usr/bin"
gcc -static -O2 -fno-ident -Wl,--build-id=none -x c - -o "$OUT/out/usr/bin/sh" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
    const char *out = getenv("OUT");
    if (!out) return 0;
    char o1[256], o2[256], dstdir[256], dst[300];
    snprintf(o1, sizeof(o1), "%s/out", out);
    snprintf(o2, sizeof(o2), "%s/out/usr", out);
    snprintf(dstdir, sizeof(dstdir), "%s/out/usr/bin", out);
    mkdir(out, 0755); mkdir(o1, 0755); mkdir(o2, 0755); mkdir(dstdir, 0755);
    int is_downstream = 0;
    for (int i = 1; i < argc; i++) {
        if (strstr(argv[i], "downstream-marker") != NULL) is_downstream = 1;
    }
    if (is_downstream) {
        snprintf(dst, sizeof(dst), "%s/ok", dstdir);
        FILE *fp = fopen(dst, "wb");
        if (!fp) return 1;
        fputs("ok", fp);
        fclose(fp);
        chmod(dst, 0755);
        return 0;
    }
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
		"pkgs/m/minitool-s1/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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
		"pkgs/d/downstream/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

package(
    name = "downstream",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
    src = https_tarball(
        url = "` + srv.URL + `/tool.tar.gz",
        hash = "` + tarHash + `",
    ),
    outputs = ["out"],
    build_cmd = "downstream-marker",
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
	rep, err := RunGraph(context.Background(), GraphOptions{
		StoreDir:  storeDir,
		RepoURL:   repoDir,
		RepoRev:   "v1.0.0",
		RepoAlias: "bomtree",
		Arch:      "x86_64",
		MaxStage:  Stage1InitialNative,
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#minitool-s1"},
		},
	})
	if err != nil {
		t.Fatalf("RunGraph(stage1): %v", err)
	}
	if rep.Verified {
		t.Fatal("expected Verified=false for Stage 1 bootstrap")
	}
	if len(rep.Committed) != 1 {
		t.Fatalf("expected 1 committed realisation, got %d", len(rep.Committed))
	}

	st := store.New(storeDir)
	if _, err := os.Stat(filepath.Join(st.BootstrapUsrDir("x86_64"), "bin", "sh")); err != nil {
		t.Fatalf("expected persisted bootstrap usr/bin/sh: %v", err)
	}
	meta, err := st.ReadBootstrapBase("x86_64")
	if err != nil {
		t.Fatalf("ReadBootstrapBase: %v", err)
	}
	if meta.Stage != 1 || meta.Verified {
		t.Fatalf("unexpected BootstrapBaseMeta: %+v", meta)
	}
	pinPath := filepath.Join(storeDir, "gc-roots", "bootstrap-x86_64.json")
	if _, err := os.Stat(pinPath); err != nil {
		t.Fatalf("expected GC pin at %s: %v", pinPath, err)
	}

	// Build downstream with zero build_deps, AllowHostUsr=false, and empty ExtraUsrDir.
	// Builder must auto-load <store>/bootstrap/x86_64/usr.
	host, _ := eval.ParseArch("x86_64")
	mgr := repo.NewManager(storeDir, map[string]string{"bomtree": repoDir})
	rr, err := mgr.ResolveAndFetch(context.Background(), "bomtree", "v1.0.0", "")
	if err != nil {
		t.Fatal(err)
	}
	ev := eval.NewEvaluator(mgr, host, host, nil, map[string]repo.ResolvedRepo{"bomtree": rr})
	g, err := ev.EvalRefs(context.Background(), []string{"bomtree#downstream"})
	if err != nil {
		t.Fatalf("EvalRefs(downstream): %v", err)
	}
	b := builder.New(st, builder.Options{AllowHostUsr: false})
	bres, err := b.BuildGraph(context.Background(), g)
	if err != nil {
		t.Fatalf("BuildGraph(downstream) failed without explicit ExtraUsrDir: %v", err)
	}
	if len(bres.Order) != 1 || bres.Nodes[bres.Order[0]].Status != builder.StatusBuilt {
		t.Fatalf("unexpected downstream build result: %+v", bres)
	}
}

func TestRunGraphPullsFromSignedCache(t *testing.T) {
	ctx := context.Background()
	tarData, tarHash := buildTestTarGz(t, map[string]string{
		"tool.c": "int main(void){return 0;}\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	repoDir := t.TempDir()
	files := map[string]string{
		"REPO.bt": `repo_meta(name = "mini", schema_version = 1, platforms = ["x86_64", "aarch64"])` + "\n",
		"lib/fetch.bt": `def https_tarball(url, hash):
    return source_spec(handler = "https_tarball", url = url, hash = hash)
`,
		"pkgs/m/minitool/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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
mkdir -p "$OUT/out/usr/bin"
gcc -static -O2 -fno-ident -Wl,--build-id=none -x c - -o "$OUT/out/usr/bin/sh" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
int main(void) {
    const char *out = getenv("OUT");
    if (!out) return 0;
    char o1[256], o2[256], dstdir[256], dst[300];
    snprintf(o1, sizeof(o1), "%s/out", out);
    snprintf(o2, sizeof(o2), "%s/out/usr", out);
    snprintf(dstdir, sizeof(dstdir), "%s/out/usr/bin", out);
    mkdir(out, 0755); mkdir(o1, 0755); mkdir(o2, 0755); mkdir(dstdir, 0755);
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
		"pkgs/m/minitool-s1/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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

	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	builderStoreDir := t.TempDir()
	buildRep, err := RunGraph(ctx, GraphOptions{
		StoreDir:   builderStoreDir,
		RepoURL:    repoDir,
		RepoRev:    "v1.0.0",
		RepoAlias:  "bomtree",
		Arch:       "x86_64",
		MaxStage:   Stage1InitialNative,
		SigningKey: priv,
		BuilderID:  "cache-builder",
		KeyID:      "bootstrap",
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#minitool-s1"},
		},
	})
	if err != nil {
		t.Fatalf("builder RunGraph: %v", err)
	}

	cacheDir := t.TempDir()
	remote, err := cache.NewClient("file://" + cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	builderStore := store.New(builderStoreDir)
	for _, h := range buildRep.Committed {
		if _, err := remote.PushRealisation(ctx, builderStore, h, nil, "", ""); err != nil {
			t.Fatalf("PushRealisation(%s): %v", h, err)
		}
	}

	// 1. Trusted key pulls signed base straight from cache without rebuilding.
	consumerStoreDir := t.TempDir()
	policy := &cache.TrustPolicy{
		Keys:   map[string]*store.Verifier{"bootstrap": pub},
		Quorum: 1,
	}
	pullRep, err := RunGraph(ctx, GraphOptions{
		StoreDir:    consumerStoreDir,
		RepoURL:     repoDir,
		RepoRev:     "v1.0.0",
		RepoAlias:   "bomtree",
		Arch:        "x86_64",
		MaxStage:    Stage1InitialNative,
		RemoteCache: remote,
		TrustPolicy: policy,
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#minitool-s1"},
		},
	})
	if err != nil {
		t.Fatalf("consumer RunGraph pull: %v", err)
	}
	if !pullRep.FromCache || !pullRep.Signed || len(pullRep.Committed) != 1 || len(pullRep.Built) != 0 {
		t.Fatalf("unexpected pull report: %+v", pullRep)
	}
	consumerStore := store.New(consumerStoreDir)
	if _, err := os.Stat(filepath.Join(consumerStore.BootstrapUsrDir("x86_64"), "bin", "sh")); err != nil {
		t.Fatalf("expected persisted usr/bin/sh after cache pull: %v", err)
	}
	meta, err := consumerStore.ReadBootstrapBase("x86_64")
	if err != nil {
		t.Fatalf("ReadBootstrapBase: %v", err)
	}
	if !meta.FromCache || meta.Stage != 1 {
		t.Fatalf("unexpected BootstrapBaseMeta after cache pull: %+v", meta)
	}
	if _, err := os.Stat(filepath.Join(consumerStoreDir, "gc-roots", "bootstrap-x86_64.json")); err != nil {
		t.Fatalf("expected GC pin after cache pull: %v", err)
	}

	// 2. Unknown signer key ID skips download and falls back cleanly to local build.
	otherPub, _, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	unknownPolicy := &cache.TrustPolicy{
		Keys:   map[string]*store.Verifier{"other-builder": otherPub},
		Quorum: 1,
	}
	fallbackRep, err := RunGraph(ctx, GraphOptions{
		StoreDir:    t.TempDir(),
		RepoURL:     repoDir,
		RepoRev:     "v1.0.0",
		RepoAlias:   "bomtree",
		Arch:        "x86_64",
		MaxStage:    Stage1InitialNative,
		RemoteCache: remote,
		TrustPolicy: unknownPolicy,
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#minitool-s1"},
		},
	})
	if err != nil {
		t.Fatalf("expected unknown signer to fall back cleanly to local build, got: %v", err)
	}
	if fallbackRep.FromCache {
		t.Fatalf("expected FromCache=false for unknown signer, got: %+v", fallbackRep)
	}

	// 3. Broken signature (known key ID with mismatched key / failed verification) MUST fail loudly.
	wrongPub, _, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	badPolicy := &cache.TrustPolicy{
		Keys:   map[string]*store.Verifier{"bootstrap": wrongPub},
		Quorum: 1,
	}
	_, err = RunGraph(ctx, GraphOptions{
		StoreDir:    t.TempDir(),
		RepoURL:     repoDir,
		RepoRev:     "v1.0.0",
		RepoAlias:   "bomtree",
		Arch:        "x86_64",
		MaxStage:    Stage1InitialNative,
		RemoteCache: remote,
		TrustPolicy: badPolicy,
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#minitool-s1"},
		},
	})
	if !errors.Is(err, store.ErrBrokenSignature) {
		t.Fatalf("expected store.ErrBrokenSignature, got: %v", err)
	}
}

func TestRunGraphPartialCacheSubstitution(t *testing.T) {
	ctx := context.Background()
	tarData, tarHash := buildTestTarGz(t, map[string]string{
		"tool.c": "int main(void){return 0;}\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	repoDir := t.TempDir()
	files := map[string]string{
		"REPO.bt": `repo_meta(name = "mini", schema_version = 1, platforms = ["x86_64", "aarch64"])` + "\n",
		"lib/fetch.bt": `def https_tarball(url, hash):
    return source_spec(handler = "https_tarball", url = url, hash = hash)
`,
		"pkgs/m/minitool/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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
mkdir -p "$OUT/out/usr/bin"
gcc -static -O2 -fno-ident -Wl,--build-id=none -x c - -o "$OUT/out/usr/bin/sh" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
static void write_file(const char *path, const char *body, mode_t mode) {
    FILE *fp = fopen(path, "wb");
    if (!fp) exit(1);
    fputs(body, fp);
    fclose(fp);
    chmod(path, mode);
}
int main(int argc, char **argv) {
    const char *out = getenv("OUT");
    if (!out) return 0;
    const char *pkg = "unknown";
    for (int i = 1; i < argc; i++) {
        if (strstr(argv[i], "pkg-a-marker") != NULL) pkg = "pkg-a";
        else if (strstr(argv[i], "pkg-b-marker") != NULL) pkg = "pkg-b";
    }
    char p[512];
    snprintf(p, sizeof(p), "%s", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/out", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/out/usr", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/out/usr/bin", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/out/usr/bin/%s", out, pkg); write_file(p, pkg, 0755);

    snprintf(p, sizeof(p), "%s/dev", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/dev/usr", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/dev/usr/include", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/dev/usr/include/%s.h", out, pkg); write_file(p, pkg, 0644);

    snprintf(p, sizeof(p), "%s/doc", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/doc/usr", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/doc/usr/share", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/doc/usr/share/doc", out); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/doc/usr/share/doc/%s.txt", out, pkg); write_file(p, pkg, 0644);
    return 0;
}
EOF
""",
)
`,
		"pkgs/p/pkg-a/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

package(
    name = "pkg-a",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
    src = https_tarball(
        url = "` + srv.URL + `/tool.tar.gz",
        hash = "` + tarHash + `",
    ),
    outputs = ["out", "dev", "doc"],
    build_cmd = "pkg-a-marker",
)
`,
		"pkgs/p/pkg-b/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

package(
    name = "pkg-b",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
    src = https_tarball(
        url = "` + srv.URL + `/tool.tar.gz",
        hash = "` + tarHash + `",
    ),
    outputs = ["out", "dev", "doc"],
    build_cmd = "pkg-b-marker",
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

	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	seedStoreDir := t.TempDir()
	seedRep, err := RunGraph(ctx, GraphOptions{
		StoreDir:   seedStoreDir,
		RepoURL:    repoDir,
		RepoRev:    "v1.0.0",
		RepoAlias:  "bomtree",
		Arch:       "x86_64",
		MaxStage:   Stage1InitialNative,
		SigningKey: priv,
		BuilderID:  "seed-builder",
		KeyID:      "bootstrap",
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#pkg-a"},
		},
	})
	if err != nil {
		t.Fatalf("seed RunGraph: %v", err)
	}
	if len(seedRep.Committed) != 1 || len(seedRep.Built) != 1 {
		t.Fatalf("expected 1 committed and 1 built in seed, got %+v", seedRep)
	}

	cacheDir := t.TempDir()
	remote, err := cache.NewClient("file://" + cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	seedStore := store.New(seedStoreDir)
	for _, h := range seedRep.Built {
		if _, err := remote.PushRealisation(ctx, seedStore, h, nil, "", ""); err != nil {
			t.Fatalf("seed PushRealisation(%s): %v", h, err)
		}
	}

	// Build Stage 1 with both pkg-a (already cached with out/dev/doc) and pkg-b (new).
	// pkg-a must be substituted with only out/dev pulled (no failure on missing doc),
	// preserve its original signature, and be omitted from rep.Built.
	consumerStoreDir := t.TempDir()
	policy := &cache.TrustPolicy{
		Keys:   map[string]*store.Verifier{"bootstrap": pub},
		Quorum: 1,
	}
	rep, err := RunGraph(ctx, GraphOptions{
		StoreDir:    consumerStoreDir,
		RepoURL:     repoDir,
		RepoRev:     "v1.0.0",
		RepoAlias:   "bomtree",
		Arch:        "x86_64",
		MaxStage:    Stage1InitialNative,
		SigningKey:  priv,
		BuilderID:   "incremental-builder",
		KeyID:       "bootstrap",
		RemoteCache: remote,
		TrustPolicy: policy,
		StagePackages: [4][]string{
			{"bomtree#minitool"},
			{"bomtree#pkg-a", "bomtree#pkg-b"},
		},
	})
	if err != nil {
		t.Fatalf("incremental RunGraph: %v", err)
	}
	if rep.FromCache {
		t.Fatalf("expected FromCache=false for partial cache hit, got: %+v", rep)
	}
	s1 := rep.Stages[1]
	pkgA, ok := s1.Packages["pkg-a"]
	if !ok || !pkgA.Substituted {
		t.Fatalf("expected pkg-a to be substituted, got: %+v", pkgA)
	}
	pkgB, ok := s1.Packages["pkg-b"]
	if !ok || pkgB.Substituted {
		t.Fatalf("expected pkg-b to be newly built, got: %+v", pkgB)
	}
	if len(rep.Committed) != 2 {
		t.Fatalf("expected 2 committed realisations, got %d: %v", len(rep.Committed), rep.Committed)
	}
	if len(rep.Built) != 1 || rep.Built[0] != pkgB.InputHash {
		t.Fatalf("expected Built=[%s], got %v", pkgB.InputHash, rep.Built)
	}

	consumerStore := store.New(consumerStoreDir)
	realA, err := consumerStore.ReadRealisation(pkgA.InputHash)
	if err != nil {
		t.Fatalf("ReadRealisation(pkg-a): %v", err)
	}
	if len(realA.Signatures) != 1 || realA.Signatures[0].BuilderID != "seed-builder" {
		t.Fatalf("expected pkg-a to preserve original seed-builder signature, got: %+v", realA.Signatures)
	}
	if err := store.VerifyRealisation(realA, map[string]*store.Verifier{"bootstrap": pub}, 1); err != nil {
		t.Fatalf("pkg-a signature failed verification: %v", err)
	}

	// Pushing rep.Built must succeed without hitting the "partial pull" guard.
	for _, h := range rep.Built {
		if _, err := remote.PushRealisation(ctx, consumerStore, h, nil, "", ""); err != nil {
			t.Fatalf("PushRealisation(built=%s) failed: %v", h, err)
		}
	}
}

func TestRunGraphStage0DoesNotSubstituteRemoteCache(t *testing.T) {
	ctx := context.Background()
	tarData, tarHash := buildTestTarGz(t, map[string]string{
		"tool.c": "int main(void){return 0;}\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	repoDir := t.TempDir()
	files := map[string]string{
		"REPO.bt": `repo_meta(name = "mini", schema_version = 1, platforms = ["x86_64", "aarch64"])` + "\n",
		"lib/fetch.bt": `def https_tarball(url, hash):
    return source_spec(handler = "https_tarball", url = url, hash = hash)
`,
		"pkgs/m/minitool/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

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
mkdir -p "$OUT/out/usr/bin"
gcc -static -O2 -fno-ident -Wl,--build-id=none -x c - -o "$OUT/out/usr/bin/sh" <<'EOF'
#include <stdlib.h>
#include <sys/stat.h>
int main(void) {
    return 0;
}
EOF
""",
)
`,
		"pkgs/s/seedtool/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

package(
    name = "seedtool",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
    src = https_tarball(
        url = "` + srv.URL + `/tool.tar.gz",
        hash = "` + tarHash + `",
    ),
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/bin"
echo ok > "$OUT/out/usr/bin/seedtool"
""",
)
`,
		"pkgs/o/other/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")

package(
    name = "other",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
    src = https_tarball(
        url = "` + srv.URL + `/tool.tar.gz",
        hash = "` + tarHash + `",
    ),
    outputs = ["out"],
    build_cmd = "true",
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

	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	seedStoreDir := t.TempDir()
	seedRep, err := RunGraph(ctx, GraphOptions{
		StoreDir:   seedStoreDir,
		RepoURL:    repoDir,
		RepoRev:    "v1.0.0",
		RepoAlias:  "bomtree",
		Arch:       "x86_64",
		MaxStage:   Stage1InitialNative,
		SigningKey: priv,
		BuilderID:  "seed-builder",
		KeyID:      "bootstrap",
		StagePackages: [4][]string{
			{"bomtree#minitool", "bomtree#seedtool"},
			{"bomtree#seedtool"},
		},
	})
	if err != nil {
		t.Fatalf("seed RunGraph: %v", err)
	}

	cacheDir := t.TempDir()
	remote, err := cache.NewClient("file://" + cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	seedStore := store.New(seedStoreDir)
	for _, h := range seedRep.Built {
		if _, err := remote.PushRealisation(ctx, seedStore, h, nil, "", ""); err != nil {
			t.Fatalf("PushRealisation(%s): %v", h, err)
		}
	}

	policy := &cache.TrustPolicy{
		Keys:   map[string]*store.Verifier{"bootstrap": pub},
		Quorum: 1,
	}
	rep, err := RunGraph(ctx, GraphOptions{
		StoreDir:    t.TempDir(),
		RepoURL:     repoDir,
		RepoRev:     "v1.0.0",
		RepoAlias:   "bomtree",
		Arch:        "x86_64",
		MaxStage:    Stage1InitialNative,
		RemoteCache: remote,
		TrustPolicy: policy,
		StagePackages: [4][]string{
			{"bomtree#minitool", "bomtree#seedtool"},
			{"bomtree#seedtool", "bomtree#other"},
		},
	})
	if err != nil {
		t.Fatalf("RunGraph with remote cache: %v", err)
	}
	if s0Seed, ok := rep.Stages[0].Packages["seedtool"]; !ok || s0Seed.Substituted {
		t.Fatalf("expected Stage0HostSeed to build seedtool locally without remote substitution, got: %+v", s0Seed)
	}
	if s1Seed, ok := rep.Stages[1].Packages["seedtool"]; !ok || !s1Seed.Substituted {
		t.Fatalf("expected Stage1InitialNative to substitute seedtool from remote cache, got: %+v", s1Seed)
	}
	if s1Other, ok := rep.Stages[1].Packages["other"]; !ok || s1Other.Substituted {
		t.Fatalf("expected Stage1InitialNative to build uncached other locally, got: %+v", s1Other)
	}
}
