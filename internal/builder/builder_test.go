//go:build linux

package builder

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestMain(m *testing.M) {
	sandbox.MaybeRunInit()
	os.Exit(m.Run())
}

func makeTarGz(t *testing.T, files map[string]string) ([]byte, string) {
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

func commitFiles(t *testing.T, files map[string]string, tag string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	run("add", ".")
	run("commit", "-m", "seed")
	run("tag", "-a", tag, "-m", tag)
	return dir
}

func TestEndToEndBuildCacheEarlyCutoffAndRpathCoexistence(t *testing.T) {
	ctx := context.Background()

	libTar, libHash := makeTarGz(t, map[string]string{
		"math_helper.h": "int helper_val(void);\n",
		"math_helper.c": "#include \"math_helper.h\"\nint helper_val(void) {\n#ifdef USE_V2\n  return 20;\n#else\n  return 10;\n#endif\n}\n",
	})
	calcTar, calcHash := makeTarGz(t, map[string]string{
		"main.c": "#include <stdio.h>\n#include \"math_helper.h\"\nint main(void){ printf(\"%d\\n\", helper_val()); return 0; }\n",
	})
	bannerData := []byte("banner-v1\n")
	bannerSum := sha256.Sum256(bannerData)
	bannerHash := "sha256:" + hex.EncodeToString(bannerSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/libmath.tar.gz":
			_, _ = w.Write(libTar)
		case "/calc.tar.gz":
			_, _ = w.Write(calcTar)
		case "/banner.txt":
			_, _ = w.Write(bannerData)
		default:
			http.NotFound(w, r)
		}
	}))

	makeRepo := func(comment string) string {
		files := map[string]string{
			"sources/data/banner.bt": `package(
    name = "data/banner",
    version = "1.0.0",
    kind = "source",
    license = "MIT",
    src = source_spec(handler = "https", url = "` + srv.URL + `/banner.txt", hash = "` + bannerHash + `"),
)
`,
			"pkgs/l/libmath/BUILD.bt": `def _cmd(ctx):
    flag = "-DUSE_V2" if ctx.features.v2 else ""
    return "\n".join([
        "` + comment + `",
        'mkdir -p "$OUT/out/usr/lib" "$OUT/out/usr/include"',
        'gcc -shared -fPIC ' + flag + ' -Wl,-soname,libmath.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libmath.so.1" math_helper.c',
        'ln -s libmath.so.1 "$OUT/out/usr/lib/libmath.so"',
        'install -m 0644 math_helper.h "$OUT/out/usr/include/math_helper.h"',
    ])

package(
    name = "libmath",
    version = "1.0.0",
    default = True,
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/libmath.tar.gz", hash = "` + libHash + `"),
    features = {
        "v2": feature(default = False, doc = "Return 20 instead of 10"),
    },
    outputs = ["out", "dev"],
    build_cmd = _cmd,
)
`,
			"pkgs/c/calc-a/BUILD.bt": `package(
    name = "calc-a",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/calc.tar.gz", hash = "` + calcHash + `"),
    runtime_deps = ["//pkgs/l/libmath"],
    source_deps = ["//sources/data/banner:1.0.0"],
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/bin"
test -f /src/deps/data/banner@1.0.0/banner.txt
gcc -c main.c -o main.o
gcc main.o -Wl,--build-id=none -o "$OUT/out/usr/bin/calc-a" -lmath
""",
)
`,
			"pkgs/c/calc-b/BUILD.bt": `package(
    name = "calc-b",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/calc.tar.gz", hash = "` + calcHash + `"),
    runtime_deps = ["//pkgs/l/libmath[v2]"],
    source_deps = ["//sources/data/banner:1.0.0"],
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/bin"
test -f /src/deps/data/banner@1.0.0/banner.txt
gcc -c main.c -o main.o
gcc main.o -Wl,--build-id=none -o "$OUT/out/usr/bin/calc-b" -lmath
""",
)
`,
		}
		return commitFiles(t, files, "v1")
	}

	repoV1 := makeRepo("# build pass 1")
	st := store.New(t.TempDir())
	pub, priv, err := store.GenerateHybridKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubKeys := map[string]*store.Verifier{"test-key": pub}

	mgr := repo.NewManager(st.Root, map[string]string{"r1": repoV1})
	host, _ := eval.ParseArch("x86_64")

	// 1. First build: builds both libmath variants and calc-a / calc-b.
	ev1 := eval.NewEvaluator(mgr, host, host, nil, nil)
	g1, err := ev1.EvalRefs(ctx, []string{"r1@v1#calc-a", "r1@v1#calc-b"})
	if err != nil {
		t.Fatalf("eval v1: %v", err)
	}
	b := New(st, Options{
		AllowHostUsr: true,
		BuilderID:    "test-builder",
		KeyID:        "test-key",
		SigningKey:   priv,
	})
	res1, err := b.BuildGraph(ctx, g1)
	if err != nil {
		t.Fatalf("BuildGraph v1: %v", err)
	}

	calcARes := res1.Nodes[g1.Roots[0]]
	calcBRes := res1.Nodes[g1.Roots[1]]
	if calcARes.Status != StatusBuilt || calcBRes.Status != StatusBuilt {
		t.Fatalf("expected built status, got calc-a=%s calc-b=%s", calcARes.Status, calcBRes.Status)
	}

	// Verify hybrid PQ (ed25519+ml-dsa-65) signature on stored realisation.
	realA, err := st.ReadRealisation(calcARes.InputHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(realA.Signatures) != 1 || realA.Signatures[0].Algorithm != store.AlgoHybrid {
		t.Fatalf("unexpected realisation signatures: %+v", realA.Signatures)
	}
	if err := store.VerifyRealisation(realA, pubKeys, 1); err != nil {
		t.Fatalf("realisation signature verify failed: %v", err)
	}

	// Verify proactive private RPATH coexistence (two distinct libmath dirs!).
	libARes := res1.Nodes[g1.Nodes[g1.Roots[0]].RuntimeDeps[0]]
	libBRes := res1.Nodes[g1.Nodes[g1.Roots[1]].RuntimeDeps[0]]
	if libARes.LibDir == "" || libBRes.LibDir == "" || libARes.LibDir == libBRes.LibDir {
		t.Fatalf("expected distinct libDirs for libmath vs libmath[v2], got %q and %q", libARes.LibDir, libBRes.LibDir)
	}
	verifyRunpath(t, st, calcARes.Outputs["out"], "usr/bin/calc-a", libARes.LibDir)
	verifyRunpath(t, st, calcBRes.Outputs["out"], "usr/bin/calc-b", libBRes.LibDir)

	// 2. Second build with HTTP server CLOSED -> must hit cache_hit everywhere.
	srv.Close()
	res2, err := b.BuildGraph(ctx, g1)
	if err != nil {
		t.Fatalf("BuildGraph cached: %v", err)
	}
	if res2.Nodes[g1.Roots[0]].Status != StatusCacheHit || res2.Nodes[g1.Roots[1]].Status != StatusCacheHit {
		t.Fatalf("expected cache_hit, got calc-a=%s calc-b=%s",
			res2.Nodes[g1.Roots[0]].Status, res2.Nodes[g1.Roots[1]].Status)
	}

	// 3. Early cutoff test: change a harmless comment in libmath build_cmd.
	repoV2 := makeRepo("# harmless comment change for early cutoff")
	mgr2 := repo.NewManager(st.Root, map[string]string{"r2": repoV2})
	ev2 := eval.NewEvaluator(mgr2, host, host, nil, nil)
	g2, err := ev2.EvalRefs(ctx, []string{"r2@v1#calc-a"})
	if err != nil {
		t.Fatalf("eval v2: %v", err)
	}
	res3, err := b.BuildGraph(ctx, g2)
	if err != nil {
		t.Fatalf("BuildGraph early cutoff: %v", err)
	}
	libA2 := res3.Nodes[g2.Nodes[g2.Roots[0]].RuntimeDeps[0]]
	calcA2 := res3.Nodes[g2.Roots[0]]
	if libA2.Status != StatusBuilt {
		t.Fatalf("expected libmath rebuilt, got %s", libA2.Status)
	}
	if libA2.Outputs["out"] != libARes.Outputs["out"] {
		t.Fatalf("expected identical libmath output hash for early cutoff: %s vs %s", libA2.Outputs["out"], libARes.Outputs["out"])
	}
	if calcA2.Status != StatusEarlyCutoff {
		t.Fatalf("expected calc-a early_cutoff, got %s", calcA2.Status)
	}
}

func verifyRunpath(t *testing.T, st *store.Store, outHash, binRel, wantLibDir string) {
	t.Helper()
	m, err := st.ReadPkgManifestByHash(outHash, "out")
	if err != nil {
		t.Fatalf("ReadPkgManifestByHash: %v", err)
	}
	dest := t.TempDir()
	if err := st.MaterializeManifest(m, dest); err != nil {
		t.Fatalf("MaterializeManifest: %v", err)
	}
	ef, err := elf.Open(filepath.Join(dest, filepath.FromSlash(binRel)))
	if err != nil {
		t.Fatalf("elf.Open: %v", err)
	}
	defer ef.Close()
	rps, err := ef.DynString(elf.DT_RUNPATH)
	if err != nil {
		t.Fatalf("DynString(DT_RUNPATH): %v", err)
	}
	for _, rp := range rps {
		if strings.Contains(rp, wantLibDir) {
			return
		}
	}
	t.Fatalf("%s DT_RUNPATH %v missing %q", binRel, rps, wantLibDir)
}

func TestHostProvidedSkipsNonRootOnly(t *testing.T) {
	tarData, tarHash := makeTarGz(t, map[string]string{"x.txt": "ok\n"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	dep := &eval.Node{
		ID:         "dep-glibc",
		Kind:       "binary",
		Package:    "glibc",
		Version:    "2.40",
		TargetArch: "x86_64",
		Outputs:    []string{"out"},
		Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/a.tar.gz", Hash: tarHash},
		BuildCmd:   `mkdir -p "$OUT/out/usr/bin" && echo built > "$OUT/out/usr/bin/marker"`,
		InputHash:  "sha256:" + strings.Repeat("1", 64),
	}
	app := &eval.Node{
		ID:          "root-app",
		Kind:        "binary",
		Package:     "demo-app",
		Version:     "1.0",
		TargetArch:  "x86_64",
		Outputs:     []string{"out"},
		RuntimeDeps: []string{"dep-glibc"},
		Source:      eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/a.tar.gz", Hash: tarHash},
		BuildCmd:    `mkdir -p "$OUT/out/usr/bin" && cp /src/main/x.txt "$OUT/out/usr/bin/x.txt"`,
		InputHash:   "sha256:" + strings.Repeat("2", 64),
	}

	b := New(store.New(t.TempDir()), Options{
		AllowHostUsr:     true,
		HostProvidedPkgs: map[string]bool{"glibc": true},
	})

	// Non-root glibc is skipped as host_provided.
	res1, err := b.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"root-app"},
		Nodes: map[string]*eval.Node{"dep-glibc": dep, "root-app": app},
	})
	if err != nil {
		t.Fatalf("BuildGraph non-root host_provided: %v", err)
	}
	if res1.Nodes["dep-glibc"].Status != StatusHostProvided || res1.Nodes["root-app"].Status != StatusBuilt {
		t.Fatalf("unexpected statuses: dep=%s app=%s", res1.Nodes["dep-glibc"].Status, res1.Nodes["root-app"].Status)
	}

	// Explicit root glibc MUST still build even when listed in HostProvidedPkgs.
	res2, err := b.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"dep-glibc"},
		Nodes: map[string]*eval.Node{"dep-glibc": dep},
	})
	if err != nil {
		t.Fatalf("BuildGraph explicit root glibc: %v", err)
	}
	if res2.Nodes["dep-glibc"].Status != StatusBuilt {
		t.Fatalf("expected explicit root glibc built, got %s", res2.Nodes["dep-glibc"].Status)
	}
}

func TestTransitiveRuntimeDepStagingForBuildTool(t *testing.T) {
	tarData, tarHash := makeTarGz(t, map[string]string{
		"util.c": "int util_val(void) { return 7; }\n",
		"main.c": "#include <stdio.h>\nextern int util_val(void);\nint main(void){ printf(\"%d\\n\", util_val()); return 0; }\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	// libmyutil -> relocated /usr/lib/bomtree/libmyutil-<hash> (avoid glibc's libutil.so)
	libNode := &eval.Node{
		ID:         "libmyutil",
		Kind:       "binary",
		Package:    "libmyutil",
		Version:    "1.0",
		TargetArch: "x86_64",
		Outputs:    []string{"out", "dev"},
		Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/s.tar.gz", Hash: tarHash},
		BuildCmd: `
mkdir -p "$OUT/out/usr/lib"
gcc -shared -fPIC -Wl,-soname,libmyutil.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libmyutil.so.1" util.c
ln -s libmyutil.so.1 "$OUT/out/usr/lib/libmyutil.so"
`,
		InputHash: "sha256:" + strings.Repeat("a", 64),
	}
	// tool runtime-depends on libmyutil
	toolNode := &eval.Node{
		ID:          "mytool",
		Kind:        "binary",
		Package:     "mytool",
		Version:     "1.0",
		TargetArch:  "x86_64",
		Outputs:     []string{"out"},
		RuntimeDeps: []string{"libmyutil"},
		Source:      eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/s.tar.gz", Hash: tarHash},
		BuildCmd: `
mkdir -p "$OUT/out/usr/bin"
gcc -c main.c -o main.o
gcc main.o -Wl,--build-id=none -o "$OUT/out/usr/bin/mytool" -lmyutil
`,
		InputHash: "sha256:" + strings.Repeat("b", 64),
	}
	// consumer build-depends on mytool (NOT libmyutil directly!) and invokes mytool
	appNode := &eval.Node{
		ID:         "consumer",
		Kind:       "binary",
		Package:    "consumer",
		Version:    "1.0",
		TargetArch: "x86_64",
		Outputs:    []string{"out"},
		BuildDeps:  []string{"mytool"},
		Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/s.tar.gz", Hash: tarHash},
		BuildCmd: `
mkdir -p "$OUT/out/usr/share"
/usr/bin/mytool > "$OUT/out/usr/share/result.txt"
`,
		InputHash: "sha256:" + strings.Repeat("c", 64),
	}

	b := New(store.New(t.TempDir()), Options{AllowHostUsr: true})
	res, err := b.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"consumer"},
		Nodes: map[string]*eval.Node{"libmyutil": libNode, "mytool": toolNode, "consumer": appNode},
	})
	if err != nil {
		t.Fatalf("BuildGraph transitive build tool dep: %v", err)
	}
	if res.Nodes["consumer"].Status != StatusBuilt {
		t.Fatalf("expected consumer built, got %s", res.Nodes["consumer"].Status)
	}
}

func TestPostBuildTestCmdPassAndFail(t *testing.T) {
	tarData, tarHash := makeTarGz(t, map[string]string{
		"lib.c":  "int answer(void) { return 42; }\n",
		"main.c": "#include <stdio.h>\nextern int answer(void);\nint main(void){ printf(\"mytool 1.2.3 %d\\n\", answer()); return 0; }\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	makeLib := func(id, ih string) *eval.Node {
		return &eval.Node{
			ID:         id,
			Kind:       "binary",
			Package:    "libtestver",
			Version:    "1.0",
			HostOS:     "linux",
			HostArch:   "x86_64",
			TargetOS:   "linux",
			TargetArch: "x86_64",
			Outputs:    []string{"out", "dev"},
			Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/s.tar.gz", Hash: tarHash},
			BuildCmd: `
mkdir -p "$OUT/out/usr/lib"
gcc -shared -fPIC -Wl,-soname,libtestver.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libtestver.so.1" lib.c
ln -s libtestver.so.1 "$OUT/out/usr/lib/libtestver.so"
`,
			InputHash: ih,
		}
	}

	makeTool := func(id, ih, testCmd string) *eval.Node {
		return &eval.Node{
			ID:          id,
			Kind:        "binary",
			Package:     "mytool",
			Version:     "1.2.3",
			HostOS:      "linux",
			HostArch:    "x86_64",
			TargetOS:    "linux",
			TargetArch:  "x86_64",
			Outputs:     []string{"out"},
			RuntimeDeps: []string{"libtestver"},
			Source:      eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/s.tar.gz", Hash: tarHash},
			BuildCmd: `
mkdir -p "$OUT/out/usr/bin"
gcc -c main.c -o main.o
gcc main.o -Wl,--build-id=none -o "$OUT/out/usr/bin/mytool" -ltestver
`,
			TestCmd:   testCmd,
			InputHash: ih,
		}
	}

	// 1. Passing test_cmd (verifies binary runs against relocated shared lib AND PKG_NAME/PKG_VERSION env vars).
	st1 := store.New(t.TempDir())
	b1 := New(st1, Options{AllowHostUsr: true})
	passHash := "sha256:" + strings.Repeat("1", 64)
	libPass := makeLib("libtestver", "sha256:"+strings.Repeat("0", 64))
	toolPass := makeTool("mytool-pass", passHash, `test "$PKG_NAME" = "mytool" && test "$PKG_VERSION" = "1.2.3" && /usr/bin/mytool | grep -qx "mytool 1.2.3 42"`)
	res, err := b1.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"mytool-pass"},
		Nodes: map[string]*eval.Node{"libtestver": libPass, "mytool-pass": toolPass},
	})
	if err != nil {
		t.Fatalf("expected passing test_cmd build to succeed: %v", err)
	}
	if res.Nodes["mytool-pass"].Status != StatusBuilt {
		t.Fatalf("expected StatusBuilt, got %s", res.Nodes["mytool-pass"].Status)
	}
	if _, err := st1.ReadRealisation(passHash); err != nil {
		t.Fatalf("expected realisation to be written on pass: %v", err)
	}

	// 2. Failing test_cmd aborts build and does NOT commit a realisation to the store.
	st2 := store.New(t.TempDir())
	b2 := New(st2, Options{AllowHostUsr: true})
	failHash := "sha256:" + strings.Repeat("2", 64)
	libFail := makeLib("libtestver", "sha256:"+strings.Repeat("0", 64))
	toolFail := makeTool("mytool-fail", failHash, `/usr/bin/mytool | grep -qx "mytool 9.9.9 42"`)
	_, err = b2.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"mytool-fail"},
		Nodes: map[string]*eval.Node{"libtestver": libFail, "mytool-fail": toolFail},
	})
	if err == nil || !strings.Contains(err.Error(), "post-build test failed") {
		t.Fatalf("expected post-build test failed error, got: %v", err)
	}
	if _, rErr := st2.ReadRealisation(failHash); rErr == nil {
		t.Fatalf("expected NO realisation to be written when test_cmd fails")
	}

	// 3. SkipTests: true skips the failing test_cmd and succeeds.
	b3 := New(st2, Options{AllowHostUsr: true, SkipTests: true})
	res3, err := b3.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"mytool-fail"},
		Nodes: map[string]*eval.Node{"libtestver": libFail, "mytool-fail": toolFail},
	})
	if err != nil {
		t.Fatalf("expected SkipTests=true to succeed: %v", err)
	}
	if res3.Nodes["mytool-fail"].Status != StatusBuilt {
		t.Fatalf("expected StatusBuilt with SkipTests=true, got %s", res3.Nodes["mytool-fail"].Status)
	}
}

func TestBuildWithExtraSrcs(t *testing.T) {
	mainData, mainHash := makeTarGz(t, map[string]string{
		"main.txt": "hello",
	})
	helperData, helperHash := makeTarGz(t, map[string]string{
		"helper.txt": "world",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/main.tar.gz":
			_, _ = w.Write(mainData)
		case "/helper.tar.gz":
			_, _ = w.Write(helperData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	st := store.New(t.TempDir())
	b := New(st, Options{AllowHostUsr: true})
	node := &eval.Node{
		ID:         "combo",
		Kind:       "binary",
		Package:    "combo",
		Version:    "1.0.0",
		License:    "MIT",
		TargetOS:   "linux",
		TargetArch: "x86_64",
		Outputs:    []string{"out"},
		Source: eval.SourceSpec{
			Handler: "https_tarball",
			URL:     srv.URL + "/main.tar.gz",
			Hash:    mainHash,
		},
		ExtraSources: map[string]eval.SourceSpec{
			"helper": {
				Handler: "https_tarball",
				URL:     srv.URL + "/helper.tar.gz",
				Hash:    helperHash,
			},
		},
		BuildCmd: `
set -eu
test "$SRC_EXTRA" = "/src/extra"
test -f /src/extra/helper/helper.txt
if (echo nope > /src/extra/helper/write-test) 2>/dev/null; then
  echo "expected /src/extra/helper to be read-only" >&2
  exit 1
fi
mkdir -p "$OUT/out/usr/share/combo"
printf "%s %s\n" "$(cat /src/main/main.txt)" "$(cat "$SRC_EXTRA/helper/helper.txt")" > "$OUT/out/usr/share/combo/out.txt"
`,
		InputHash: "sha256:" + strings.Repeat("e", 64),
	}

	res, err := b.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"combo"},
		Nodes: map[string]*eval.Node{"combo": node},
	})
	if err != nil {
		t.Fatalf("BuildGraph with extra_srcs failed: %v", err)
	}
	nr := res.Nodes["combo"]
	if nr.Status != StatusBuilt {
		t.Fatalf("expected StatusBuilt, got %s", nr.Status)
	}
	m, err := st.ReadPkgManifestByHash(nr.Outputs["out"], "out")
	if err != nil {
		t.Fatalf("ReadPkgManifestByHash: %v", err)
	}
	dst := t.TempDir()
	if err := st.MaterializeManifest(m, dst); err != nil {
		t.Fatalf("MaterializeManifest: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "usr/share/combo/out.txt"))
	if err != nil {
		t.Fatalf("reading output file: %v", err)
	}
	if string(got) != "hello world\n" {
		t.Fatalf("got %q, want %q", string(got), "hello world\n")
	}
}

func TestSelfLinkedPackageTestCmdAndCoexistence(t *testing.T) {
	tarData, tarHash := makeTarGz(t, map[string]string{
		"libvipsmock.c": "const char *vipsmock_ver(void) { return \"vipsmock 1.0\"; }\n",
		"vipsmock.c":    "#include <stdio.h>\nextern const char *vipsmock_ver(void);\nint main(void) { puts(vipsmock_ver()); return 0; }\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarData)
	}))
	defer srv.Close()

	st := store.New(t.TempDir())
	b := New(st, Options{AllowHostUsr: true})
	node := &eval.Node{
		ID:         "vipsmock",
		Kind:       "binary",
		Package:    "vipsmock",
		Version:    "1.0",
		HostOS:     "linux",
		HostArch:   "x86_64",
		TargetOS:   "linux",
		TargetArch: "x86_64",
		Outputs:    []string{"out", "dev"},
		Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/s.tar.gz", Hash: tarHash},
		BuildCmd: `
mkdir -p "$OUT/out/usr/lib" "$OUT/out/usr/bin"
gcc -shared -fPIC -Wl,-soname,libvipsmock.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libvipsmock.so.1" libvipsmock.c
ln -s libvipsmock.so.1 "$OUT/out/usr/lib/libvipsmock.so"
gcc -Wl,--build-id=none -o "$OUT/out/usr/bin/vipsmock" vipsmock.c -L"$OUT/out/usr/lib" -lvipsmock
`,
		TestCmd:   `/usr/bin/vipsmock | grep -qx "vipsmock 1.0"`,
		InputHash: "sha256:" + strings.Repeat("9", 64),
	}

	res, err := b.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"vipsmock"},
		Nodes: map[string]*eval.Node{"vipsmock": node},
	})
	if err != nil {
		t.Fatalf("self-linked package BuildGraph failed (test_cmd should pass without LD_LIBRARY_PATH): %v", err)
	}
	nr := res.Nodes["vipsmock"]
	if nr.Status != StatusBuilt {
		t.Fatalf("expected StatusBuilt, got %s", nr.Status)
	}
	if nr.LibDir == "" {
		t.Fatal("expected non-empty LibDir for vipsmock")
	}

	m, err := st.ReadPkgManifestByHash(nr.Outputs["out"], "out")
	if err != nil {
		t.Fatalf("ReadPkgManifestByHash: %v", err)
	}
	dst := t.TempDir()
	if err := st.MaterializeManifest(m, dst); err != nil {
		t.Fatalf("MaterializeManifest: %v", err)
	}
	binPath := filepath.Join(dst, "usr/bin/vipsmock")
	ef, err := elf.Open(binPath)
	if err != nil {
		t.Fatalf("elf.Open(%s): %v", binPath, err)
	}
	defer ef.Close()
	rps, err := ef.DynString(elf.DT_RUNPATH)
	if err != nil {
		t.Fatalf("DynString(DT_RUNPATH): %v", err)
	}
	joined := strings.Join(rps, ":")
	if strings.Contains(joined, sandbox.SelfLibDirHashPlaceholder) {
		t.Fatalf("DT_RUNPATH still contains placeholder: %q", joined)
	}
	if !strings.Contains(joined, nr.LibDir) {
		t.Fatalf("DT_RUNPATH %q does not contain own LibDir %q", joined, nr.LibDir)
	}
}

func TestSynthesizeBomtreeLibSymlinks(t *testing.T) {
	usrDir := t.TempDir()
	writeReg := func(rel string) {
		t.Helper()
		p := filepath.Join(usrDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Unconflicted soname -> should synthesize symlink.
	writeReg("lib/bomtree/foo-abc/libfoo.so.1")
	// Conflicted soname across two variants -> should skip.
	writeReg("lib/bomtree/dup-111/libdup.so.1")
	writeReg("lib/bomtree/dup-222/libdup.so.1")
	// Existing file/symlink at lib/libbar.so.1 -> should preserve.
	writeReg("lib/bomtree/bar-abc/libbar.so.1")
	writeReg("lib/libbar.so.1")

	if err := synthesizeBomtreeLibSymlinks(usrDir); err != nil {
		t.Fatalf("synthesizeBomtreeLibSymlinks: %v", err)
	}

	tgt, err := os.Readlink(filepath.Join(usrDir, "lib/libfoo.so.1"))
	if err != nil || tgt != "bomtree/foo-abc/libfoo.so.1" {
		t.Fatalf("libfoo.so.1 symlink = %q (err=%v), want bomtree/foo-abc/libfoo.so.1", tgt, err)
	}
	if _, err := os.Lstat(filepath.Join(usrDir, "lib/libdup.so.1")); !os.IsNotExist(err) {
		t.Fatalf("expected conflicted libdup.so.1 not to be symlinked, err=%v", err)
	}
	if info, err := os.Lstat(filepath.Join(usrDir, "lib/libbar.so.1")); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected existing regular libbar.so.1 to be preserved, info=%v err=%v", info, err)
	}
}

func TestBuildWarnsOnMissingDT_RUNPATHCoexistence(t *testing.T) {
	depTar, depHash := makeTarGz(t, map[string]string{
		"libcoex.c": "int coex_val(void) { return 42; }\n",
	})
	appTar, appHash := makeTarGz(t, map[string]string{
		"main.c": "#include <stdio.h>\nextern int coex_val(void);\nint main(void) { printf(\"coex=%d\\n\", coex_val()); return 0; }\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dep.tar.gz":
			_, _ = w.Write(depTar)
		case "/app.tar.gz":
			_, _ = w.Write(appTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var warnBuf bytes.Buffer
	st := store.New(t.TempDir())
	b := New(st, Options{
		AllowHostUsr:  true,
		WarningWriter: &warnBuf,
	})

	depNode := &eval.Node{
		ID:         "libcoex",
		Kind:       "binary",
		Package:    "libcoex",
		Version:    "1.0",
		HostOS:     "linux",
		HostArch:   "x86_64",
		TargetOS:   "linux",
		TargetArch: "x86_64",
		Outputs:    []string{"out", "dev"},
		Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/dep.tar.gz", Hash: depHash},
		BuildCmd: `
mkdir -p "$OUT/out/usr/lib"
gcc -shared -fPIC -Wl,-soname,libcoex.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libcoex.so.1" libcoex.c
ln -s libcoex.so.1 "$OUT/out/usr/lib/libcoex.so"
`,
		InputHash: "sha256:" + strings.Repeat("a", 64),
	}
	// Bypass wrappers by invoking /usr/bin/gcc directly so DT_RUNPATH lacks libcoex's bomtree dir.
	appNode := &eval.Node{
		ID:          "coexapp",
		Kind:        "binary",
		Package:     "coexapp",
		Version:     "1.0",
		HostOS:      "linux",
		HostArch:    "x86_64",
		TargetOS:    "linux",
		TargetArch:  "x86_64",
		RuntimeDeps: []string{"libcoex"},
		BuildDeps:   []string{"libcoex"},
		Outputs:     []string{"out"},
		Source:      eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/app.tar.gz", Hash: appHash},
		BuildCmd: `
mkdir -p "$OUT/out/usr/bin"
PATH=/usr/bin:/bin /usr/bin/gcc -Wl,--build-id=none -o "$OUT/out/usr/bin/coexapp" main.c -L/usr/lib -lcoex
`,
		TestCmd:   `/usr/bin/coexapp | grep -qx "coex=42"`,
		InputHash: "sha256:" + strings.Repeat("b", 64),
	}

	res, err := b.BuildGraph(context.Background(), &eval.Graph{
		Roots: []string{"coexapp"},
		Nodes: map[string]*eval.Node{
			"libcoex": depNode,
			"coexapp": appNode,
		},
	})
	if err != nil {
		t.Fatalf("expected warn-only audit and synthesized /usr/lib symlink test_cmd to succeed, got: %v", err)
	}
	depLibDir := res.Nodes["libcoex"].LibDir
	if depLibDir == "" {
		t.Fatal("expected non-empty LibDir for libcoex")
	}
	warnings := warnBuf.String()
	for _, want := range []string{"warning:", "coexapp:1.0", "usr/bin/coexapp", "libcoex.so.1", depLibDir} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("expected warning to contain %q, got:\n%s", want, warnings)
		}
	}
}

func TestRuntimeOnlySkipsUncachedBuildDeps(t *testing.T) {
	st := store.New(t.TempDir())
	if err := st.EnsureDirs(); err != nil {
		t.Fatal(err)
	}

	writeCached := func(pkg, ver, relPath, content, inputHash string) {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		entries, outHash, err := st.IngestDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       pkg,
			Version:       ver,
			Output:        "out",
			TargetOS:      "linux",
			TargetArch:    "x86_64",
			Entries:       entries,
			OutputHash:    outHash,
		}
		if _, err := st.WritePkgManifest(m); err != nil {
			t.Fatal(err)
		}
		outputs := map[string]string{"out": outHash}
		if pkg == "libfoo" {
			outputs["dev"] = "sha256:" + strings.Repeat("d", 64)
		}
		r := &store.Realisation{
			FormatVersion: store.FormatVersion,
			InputHash:     inputHash,
			Package:       pkg,
			Version:       ver,
			TargetOS:      "linux",
			TargetArch:    "x86_64",
			Outputs:       outputs,
		}
		if err := st.WriteRealisation(inputHash, r); err != nil {
			t.Fatal(err)
		}
	}

	libHash := "sha256:" + strings.Repeat("1", 64)
	appHash := "sha256:" + strings.Repeat("2", 64)
	writeCached("libfoo", "1.0", "usr/lib/libfoo.so", "lib", libHash)
	writeCached("app", "1.0", "usr/bin/app", "bin", appHash)

	g := &eval.Graph{
		Roots: []string{"app"},
		Nodes: map[string]*eval.Node{
			"compiler": {
				ID:        "compiler",
				Kind:      "binary",
				Package:   "compiler",
				Version:   "9.9",
				InputHash: "sha256:" + strings.Repeat("9", 64),
				Source:    eval.SourceSpec{Handler: "https_tarball", URL: "http://127.0.0.1:1/missing.tar.gz", Hash: "sha256:" + strings.Repeat("0", 64)},
			},
			"libfoo": {
				ID:        "libfoo",
				Kind:      "binary",
				Package:   "libfoo",
				Version:   "1.0",
				InputHash: libHash,
			},
			"app": {
				ID:          "app",
				Kind:        "binary",
				Package:     "app",
				Version:     "1.0",
				BuildDeps:   []string{"compiler", "libfoo"},
				RuntimeDeps: []string{"libfoo"},
				InputHash:   appHash,
			},
		},
	}

	b := New(st, Options{RuntimeOnly: true})
	res, err := b.BuildGraph(context.Background(), g)
	if err != nil {
		t.Fatalf("expected RuntimeOnly cached closure to succeed without compiler, got: %v", err)
	}
	if _, touched := res.Nodes["compiler"]; touched {
		t.Fatalf("expected compiler BuildDep to be skipped")
	}
	for _, id := range []string{"libfoo", "app"} {
		nr, ok := res.Nodes[id]
		if !ok || nr.Status != StatusCacheHit {
			t.Fatalf("expected %s to be StatusCacheHit, got %+v", id, nr)
		}
	}
}

func TestPerDepOutputSelectionAndEarlyCutoff(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}

	ctx := context.Background()
	libTar, libHash := makeTarGz(t, map[string]string{
		"hello.h": "int hello_val(void);\n",
		"hello.c": "#include \"hello.h\"\nint hello_val(void) { return 42; }\n",
		"cli.c":   "#include <stdio.h>\n#include \"hello.h\"\nint main(void) { printf(\"cli=%d\\n\", hello_val()); return 0; }\n",
	})
	extraTar, extraHash := makeTarGz(t, map[string]string{
		"extra.txt": "extra-daemon-dep\n",
	})
	consumerTar, consumerHash := makeTarGz(t, map[string]string{
		"main.c": "#include <stdio.h>\n#include \"hello.h\"\nint main(void) { printf(\"consumer=%d\\n\", hello_val()); return 0; }\n",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/libpkg.tar.gz":
			_, _ = w.Write(libTar)
		case "/extra.tar.gz":
			_, _ = w.Write(extraTar)
		case "/consumer.tar.gz":
			_, _ = w.Write(consumerTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	makeRepo := func(cliMsg string) string {
		files := map[string]string{
			"REPO.bt": "name = \"test\"\n",
			"pkgs/e/extra/BUILD.bt": `package(
    name = "extra",
    version = "1.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/extra.tar.gz", hash = "` + extraHash + `"),
    outputs = ["out"],
    build_cmd = "mkdir -p \"$OUT/out/usr/share\" && cp extra.txt \"$OUT/out/usr/share/extra.txt\"",
)
`,
			"pkgs/l/libpkg/BUILD.bt": `package(
    name = "libpkg",
    version = "1.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/libpkg.tar.gz", hash = "` + libHash + `"),
    outputs = ["out", "libs", "dev"],
    output_deps = {
        "libs": [],
        "out": ["^libs", "//pkgs/e/extra"],
    },
    build_cmd = """
mkdir -p "$OUT/libs/usr/lib" "$OUT/out/usr/bin" "$OUT/out/usr/include" "$OUT/out/usr/lib/pkgconfig"
gcc -shared -fPIC -Wl,-soname,libhello.so.1 -Wl,--build-id=none hello.c -o "$OUT/libs/usr/lib/libhello.so.1"
ln -sf libhello.so.1 "$OUT/libs/usr/lib/libhello.so"
cp hello.h "$OUT/out/usr/include/hello.h"
printf 'prefix=/usr\\nlibdir=/usr/lib\\nincludedir=/usr/include\\nName: hello\\nVersion: 1.0\\nLibs: -L${libdir} -lhello\\n' > "$OUT/out/usr/lib/pkgconfig/hello.pc"
gcc -I. -L"$OUT/libs/usr/lib" -Wl,--build-id=none cli.c -o "$OUT/out/usr/bin/hello-cli" -lhello
echo "` + cliMsg + `" > "$OUT/out/usr/share-marker"
""",
    test_cmd = "hello-cli | grep -qx cli=42",
)
`,
			"pkgs/c/consumer/BUILD.bt": `package(
    name = "consumer",
    version = "1.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/consumer.tar.gz", hash = "` + consumerHash + `"),
    runtime_deps = ["//pkgs/l/libpkg^libs"],
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/bin"
gcc -Wl,--build-id=none main.c -o "$OUT/out/usr/bin/consumer" -lhello
""",
    test_cmd = "consumer | grep -qx consumer=42",
)
`,
		}
		return commitFiles(t, files, "v1")
	}

	st := store.New(t.TempDir())
	host, _ := eval.ParseArch("x86_64")
	b := New(st, Options{AllowHostUsr: true})

	// 1. Build libpkg (out + libs + dev) and consumer (depends on libpkg^libs).
	repoV1 := makeRepo("cli-v1")
	mgr1 := repo.NewManager(st.Root, map[string]string{"r1": repoV1})
	ev1 := eval.NewEvaluator(mgr1, host, host, nil, nil)
	g1, err := ev1.EvalRefs(ctx, []string{"r1@v1#libpkg", "r1@v1#consumer"})
	if err != nil {
		t.Fatalf("eval v1: %v", err)
	}
	res1, err := b.BuildGraph(ctx, g1)
	if err != nil {
		t.Fatalf("BuildGraph v1: %v", err)
	}

	libRes := res1.Nodes[g1.Roots[0]]
	consRes := res1.Nodes[g1.Roots[1]]
	if libRes.Status != StatusBuilt || consRes.Status != StatusBuilt {
		t.Fatalf("expected built, got libpkg=%s consumer=%s", libRes.Status, consRes.Status)
	}

	// Verify libpkg:libs manifest has relocated LibDir under /usr/lib/bomtree/libpkg-libs-...
	libsManifest, err := st.ReadPkgManifestByHash(libRes.Outputs["libs"], "libs")
	if err != nil {
		t.Fatalf("ReadPkgManifestByHash(libs): %v", err)
	}
	if !strings.HasPrefix(libsManifest.LibDir, "/usr/lib/bomtree/libpkg-libs-") {
		t.Fatalf("unexpected libpkg:libs LibDir %q", libsManifest.LibDir)
	}
	verifyRunpath(t, st, libRes.Outputs["out"], "usr/bin/hello-cli", libsManifest.LibDir)
	verifyRunpath(t, st, consRes.Outputs["out"], "usr/bin/consumer", libsManifest.LibDir)

	// Verify CollectRuntimeClosure for consumer contains libpkg:libs and excludes libpkg:out & extra:out.
	gCons1, err := eval.NewEvaluator(mgr1, host, host, nil, nil).EvalRefs(ctx, []string{"r1@v1#consumer"})
	if err != nil {
		t.Fatalf("eval consumer: %v", err)
	}
	rcCons, err := CollectRuntimeClosure(gCons1, res1, st, RuntimeClosureOptions{})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure(consumer): %v", err)
	}
	if len(rcCons.Manifests) != 2 {
		t.Fatalf("expected 2 manifests (libpkg:libs + consumer:out), got %d", len(rcCons.Manifests))
	}
	for _, m := range rcCons.Manifests {
		if m.Package == "extra" || (m.Package == "libpkg" && m.Output != "libs") {
			t.Fatalf("unexpected manifest in consumer runtime closure: %s:%s", m.Package, m.Output)
		}
	}

	// 2. Delete libpkg:out manifest from store; RuntimeOnly BuildGraph for consumer must still cache-hit!
	outHex := store.TrimHashPrefix(libRes.Outputs["out"])
	if matches, _ := filepath.Glob(filepath.Join(st.Root, "pkg", outHex+"-*-out.manifest")); len(matches) == 1 {
		if err := os.Remove(matches[0]); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatalf("expected 1 manifest matching %s, got %v", outHex, matches)
	}
	bRuntime := New(st, Options{RuntimeOnly: true})
	resRuntime, err := bRuntime.BuildGraph(ctx, gCons1)
	if err != nil {
		t.Fatalf("RuntimeOnly BuildGraph(consumer) failed without libpkg:out: %v", err)
	}
	if resRuntime.Nodes[gCons1.Roots[0]].Status != StatusCacheHit {
		t.Fatalf("expected consumer cache_hit, got %s", resRuntime.Nodes[gCons1.Roots[0]].Status)
	}

	// 3. Modify libpkg:out only (keep libs and dev byte-identical) -> consumer must hit early_cutoff!
	repoV2 := makeRepo("cli-v2")
	mgr2 := repo.NewManager(st.Root, map[string]string{"r2": repoV2})
	g2, err := eval.NewEvaluator(mgr2, host, host, nil, nil).EvalRefs(ctx, []string{"r2@v1#consumer"})
	if err != nil {
		t.Fatalf("eval v2: %v", err)
	}
	res2, err := b.BuildGraph(ctx, g2)
	if err != nil {
		t.Fatalf("BuildGraph v2: %v", err)
	}
	libNodeID := g2.Nodes[g2.Roots[0]].RuntimeDeps[0]
	libRes2 := res2.Nodes[libNodeID]
	consRes2 := res2.Nodes[g2.Roots[0]]
	if libRes2.Status != StatusBuilt {
		t.Fatalf("expected libpkg rebuilt, got %s", libRes2.Status)
	}
	if libRes2.Outputs["libs"] != libRes.Outputs["libs"] {
		t.Fatalf("expected identical libpkg:libs hash: %s vs %s", libRes2.Outputs["libs"], libRes.Outputs["libs"])
	}
	if libRes2.Outputs["out"] == libRes.Outputs["out"] {
		t.Fatalf("expected libpkg:out hash to change")
	}
	if consRes2.Status != StatusEarlyCutoff {
		t.Fatalf("expected consumer early_cutoff when only libpkg:out changed, got %s", consRes2.Status)
	}
}

func TestSiblingSplitRuntimeDepPropagatesLibDir(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}

	ctx := context.Background()
	provTar, provHash := makeTarGz(t, map[string]string{
		"prov_nss.c":    "int prov_nss_val(void) { return 7; }\n",
		"prov_client.h": "int prov_client_val(void);\n",
		"prov_client.c": "#include \"prov_client.h\"\nint prov_client_val(void) { return 99; }\n",
	})
	consTar, consHash := makeTarGz(t, map[string]string{
		"cons.h": "int cons_val(void);\n",
		"cons.c": "#include \"cons.h\"\n#include \"prov_client.h\"\nint cons_val(void) { return prov_client_val(); }\n",
		"tool.c": "#include <stdio.h>\n#include \"cons.h\"\nint main(void) { printf(\"cons=%d\\n\", cons_val()); return 0; }\n",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/prov.tar.gz":
			_, _ = w.Write(provTar)
		case "/cons.tar.gz":
			_, _ = w.Write(consTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	files := map[string]string{
		"REPO.bt": "name = \"test\"\n",
		"pkgs/p/prov/BUILD.bt": `package(
    name = "prov",
    version = "1.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/prov.tar.gz", hash = "` + provHash + `"),
    outputs = ["out", "libs", "dev"],
    output_deps = {
        "libs": [],
        "out": ["^libs"],
    },
    build_cmd = """
mkdir -p "$OUT/out/usr/lib" "$OUT/libs/usr/lib" "$OUT/libs/usr/include"
gcc -shared -fPIC -Wl,-soname,libprov_nss.so.1 -Wl,--build-id=none prov_nss.c -o "$OUT/out/usr/lib/libprov_nss.so.1"
gcc -shared -fPIC -Wl,-soname,libprov_client.so.1 -Wl,--build-id=none prov_client.c -o "$OUT/libs/usr/lib/libprov_client.so.1"
ln -sf libprov_client.so.1 "$OUT/libs/usr/lib/libprov_client.so"
cp prov_client.h "$OUT/libs/usr/include/prov_client.h"
""",
)
`,
		"pkgs/c/cons/BUILD.bt": `package(
    name = "cons",
    version = "1.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/cons.tar.gz", hash = "` + consHash + `"),
    build_deps = ["//pkgs/p/prov"],
    runtime_deps = ["//pkgs/p/prov"],
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/lib" "$OUT/out/usr/bin"
gcc -shared -fPIC -Wl,-soname,libcons.so.1 -Wl,--build-id=none cons.c -o "$OUT/out/usr/lib/libcons.so.1" -lprov_client
ln -sf libcons.so.1 "$OUT/out/usr/lib/libcons.so"
# Link executable against libcons.so without manual -rpath-link, reproducing dbus linking against libdbus-1.so -> libsystemd.so.0.
gcc -I. -L"$OUT/out/usr/lib" -Wl,--build-id=none tool.c -o "$OUT/out/usr/bin/cons-tool" -lcons
""",
    test_cmd = "cons-tool | grep -qx cons=99",
)
`,
	}

	repoURL := commitFiles(t, files, "v1")
	st := store.New(t.TempDir())
	host, _ := eval.ParseArch("x86_64")
	mgr := repo.NewManager(st.Root, map[string]string{"r": repoURL})
	g, err := eval.NewEvaluator(mgr, host, host, nil, nil).EvalRefs(ctx, []string{"r@v1#cons"})
	if err != nil {
		t.Fatalf("eval cons: %v", err)
	}

	b := New(st, Options{AllowHostUsr: true})
	res, err := b.BuildGraph(ctx, g)
	if err != nil {
		t.Fatalf("BuildGraph(cons): %v", err)
	}
	consNode := g.Nodes[g.Roots[0]]
	provID := consNode.RuntimeDeps[0]
	provRes := res.Nodes[provID]
	consRes := res.Nodes[g.Roots[0]]
	if provRes.Status != StatusBuilt || consRes.Status != StatusBuilt {
		t.Fatalf("expected built, got prov=%s cons=%s", provRes.Status, consRes.Status)
	}

	libsManifest, err := st.ReadPkgManifestByHash(provRes.Outputs["libs"], "libs")
	if err != nil {
		t.Fatalf("ReadPkgManifestByHash(prov:libs): %v", err)
	}
	if !strings.HasPrefix(libsManifest.LibDir, "/usr/lib/bomtree/prov-libs-") {
		t.Fatalf("unexpected prov:libs LibDir %q", libsManifest.LibDir)
	}
	verifyRunpath(t, st, consRes.Outputs["out"], "usr/bin/cons-tool", libsManifest.LibDir)

	rc, err := CollectRuntimeClosure(g, res, st, RuntimeClosureOptions{})
	if err != nil {
		t.Fatalf("CollectRuntimeClosure(cons): %v", err)
	}
	if len(rc.Manifests) != 3 {
		t.Fatalf("expected 3 manifests (prov:out, prov:libs, cons:out), got %d", len(rc.Manifests))
	}
	seen := make(map[string]bool, len(rc.Manifests))
	for _, m := range rc.Manifests {
		seen[m.Package+":"+m.Output] = true
	}
	for _, want := range []string{"prov:out", "prov:libs", "cons:out"} {
		if !seen[want] {
			t.Fatalf("missing %s in runtime closure: %v", want, seen)
		}
	}

	// Verify AuditELFRPATH reports zero issues on cons:out when prov:out and prov:libs are staged.
	auditRoot := t.TempDir()
	for _, m := range rc.Manifests {
		if err := st.MaterializeManifest(m, auditRoot); err != nil {
			t.Fatalf("MaterializeManifest(%s:%s): %v", m.Package, m.Output, err)
		}
	}
	consOutDir := t.TempDir()
	consManifest, err := st.ReadPkgManifestByHash(consRes.Outputs["out"], "out")
	if err != nil {
		t.Fatalf("ReadPkgManifestByHash(cons:out): %v", err)
	}
	if err := st.MaterializeManifest(consManifest, consOutDir); err != nil {
		t.Fatalf("MaterializeManifest(cons:out): %v", err)
	}
	issues, err := sandbox.AuditELFRPATH(consOutDir, filepath.Join(auditRoot, "usr"))
	if err != nil {
		t.Fatalf("AuditELFRPATH: %v", err)
	}
	if len(issues) != 0 {
		t.Fatalf("expected zero RPATH audit issues on cons:out, got %+v", issues)
	}
}

