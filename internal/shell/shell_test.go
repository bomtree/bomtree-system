//go:build linux

package shell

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
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestMain(m *testing.M) {
	sandbox.MaybeRunInit()
	MaybeRunInit()
	os.Exit(m.Run())
}

func TestShellHygieneAndActiveMountCleanup(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()
	runDir := t.TempDir()
	workDir := t.TempDir()
	usrOverlay := t.TempDir()

	var stdout, stderr bytes.Buffer
	code, err := Launch(ctx, LaunchConfig{
		StoreDir:     storeDir,
		RunDir:       runDir,
		ClosureHash:  "sha256:testclosure",
		UsrDir:       usrOverlay,
		AllowHostUsr: true,
		WorkDir:      workDir,
		Command: []string{"/bin/sh", "-eu", "-c", `
echo "BOMTREE_SHELL=$BOMTREE_SHELL"
echo "LDSO_SIZE=$(wc -c < /etc/ld.so.cache)"
test -f /etc/resolv.conf && echo "RESOLV_OK"
echo "ok" > "$PWD/written.txt"
`},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("Launch failed: code=%d err=%v stderr=%s", code, err, stderr.String())
	}
	for _, want := range []string{"BOMTREE_SHELL=1", "LDSO_SIZE=0", "RESOLV_OK"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("shell stdout missing %q:\n%s", want, stdout.String())
		}
	}
	if _, err := os.Stat(filepath.Join(workDir, "written.txt")); err != nil {
		t.Fatalf("expected PWD write to persist on host: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(runDir, "active-mounts")); len(ents) != 0 {
		t.Fatalf("expected active-mount GC root cleaned up, got %d files", len(ents))
	}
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

func TestEndToEndMergedRpathCoexistenceInShell(t *testing.T) {
	ctx := context.Background()

	libTar, libHash := makeTarGz(t, map[string]string{
		"math_helper.h": "int helper_val(void);\n",
		"math_helper.c": "#include \"math_helper.h\"\nint helper_val(void) {\n#ifdef USE_V2\n  return 20;\n#else\n  return 10;\n#endif\n}\n",
	})
	greetTar, greetHash := makeTarGz(t, map[string]string{
		"greet.h": "int greet_val(void);\n",
		"greet.c": "#include \"greet.h\"\nint greet_val(void) { return 7; }\n",
	})
	calcTar, calcHash := makeTarGz(t, map[string]string{
		"main.c": "#include <stdio.h>\n#include \"math_helper.h\"\nint main(void){ printf(\"%d\\n\", helper_val()); return 0; }\n",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/libmath.tar.gz":
			_, _ = w.Write(libTar)
		case "/libgreet.tar.gz":
			_, _ = w.Write(greetTar)
		case "/calc.tar.gz":
			_, _ = w.Write(calcTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	repoDir := t.TempDir()
	files := map[string]string{
		"pkgs/l/libgreet/BUILD.bt": `package(
    name = "libgreet",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "` + srv.URL + `/libgreet.tar.gz", hash = "` + greetHash + `"),
    outputs = ["out", "dev"],
    build_cmd = """
mkdir -p "$OUT/out/usr/lib" "$OUT/out/usr/include"
gcc -shared -fPIC -Wl,-soname,libgreet.so.1 -Wl,--build-id=none -o "$OUT/out/usr/lib/libgreet.so.1" greet.c
ln -s libgreet.so.1 "$OUT/out/usr/lib/libgreet.so"
install -m 0644 greet.h "$OUT/out/usr/include/greet.h"
""",
)
`,
		"pkgs/l/libmath/BUILD.bt": `def _cmd(ctx):
    flag = "-DUSE_V2" if ctx.features.v2 else ""
    return "\n".join([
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
    features = {"v2": feature(default = False)},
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
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/bin"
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
    outputs = ["out"],
    build_cmd = """
mkdir -p "$OUT/out/usr/bin"
gcc -c main.c -o main.o
gcc main.o -Wl,--build-id=none -o "$OUT/out/usr/bin/calc-b" -lmath
""",
)
`,
	}
	for rel, body := range files {
		p := filepath.Join(repoDir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("add", ".")
	runGit("commit", "-m", "seed")
	runGit("tag", "-a", "v1", "-m", "v1")

	st := store.New(t.TempDir())
	mgr := repo.NewManager(st.Root, map[string]string{"r": repoDir})
	host, _ := eval.ParseArch("x86_64")
	ev := eval.NewEvaluator(mgr, host, host, nil, nil)
	g, err := ev.EvalRefs(ctx, []string{"r@v1#calc-a", "r@v1#calc-b", "r@v1#libgreet"})
	if err != nil {
		t.Fatalf("EvalRefs: %v", err)
	}
	b := builder.New(st, builder.Options{AllowHostUsr: true})
	bres, err := b.BuildGraph(ctx, g)
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}

	var manifests []*store.Manifest
	for _, id := range bres.Order {
		nr := bres.Nodes[id]
		if outHash, ok := nr.Outputs["out"]; ok {
			m, err := st.ReadPkgManifestByHash(outHash, "out")
			if err != nil {
				t.Fatal(err)
			}
			manifests = append(manifests, m)
		}
	}

	// Compile .cfs AND materialize fallback /usr tree.
	_, tree, _, err := composefs.CompileOrGet(st, manifests)
	if err != nil {
		t.Fatalf("CompileOrGet: %v", err)
	}
	usrDir, _, _, err := composefs.MaterializeUsrTree(st, manifests)
	if err != nil {
		t.Fatalf("MaterializeUsrTree: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code, err := Launch(ctx, LaunchConfig{
		StoreDir:     st.Root,
		RunDir:       t.TempDir(),
		ClosureHash:  tree.ClosureHash,
		UsrDir:       usrDir,
		AllowHostUsr: true,
		WorkDir:      t.TempDir(),
		Command: []string{"/bin/sh", "-eu", "-c", `
echo "A=$(/usr/bin/calc-a)"
echo "B=$(/usr/bin/calc-b)"
test -L /usr/lib/libgreet.so.1 && echo "GREET_LINK_OK"
test ! -e /usr/lib/libmath.so.1 && echo "MATH_ISOLATED_OK"
`},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("Launch coexistence test failed: code=%d err=%v stderr=%s", code, err, stderr.String())
	}
	for _, want := range []string{"A=10", "B=20", "GREET_LINK_OK", "MATH_ISOLATED_OK"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout.String())
		}
	}

	// Verify bare command lookup (no leading slash) searches the shell's PATH.
	var bareOut, bareErr bytes.Buffer
	code, err = Launch(ctx, LaunchConfig{
		StoreDir:     st.Root,
		RunDir:       t.TempDir(),
		ClosureHash:  tree.ClosureHash,
		UsrDir:       usrDir,
		AllowHostUsr: true,
		WorkDir:      "/",
		Command:      []string{"calc-a"},
		Stdout:       &bareOut,
		Stderr:       &bareErr,
	})
	if err != nil || code != 0 || strings.TrimSpace(bareOut.String()) != "10" {
		t.Fatalf("bare command Launch from / failed: code=%d err=%v stdout=%q stderr=%q", code, err, bareOut.String(), bareErr.String())
	}
}

func TestShouldBindWorkDir(t *testing.T) {
	cases := []struct {
		workDir string
		homeDir string
		want    bool
	}{
		{"/", "/root", false},
		{"/.", "/root", false},
		{"", "/root", false},
		{"/etc", "/root", false},
		{"/usr", "/root", false},
		{"/usr/bin", "/root", false},
		{"/tmp/foo", "/root", false},
		{"/proc/1", "/root", false},
		{"/root/demo", "/root", false},
		{"/srv/work", "/root", true},
		{"/srv/work", "/", true},
		{"/home/alice/proj", "/home/bob", true},
	}
	for _, tc := range cases {
		if got := shouldBindWorkDir(tc.workDir, tc.homeDir); got != tc.want {
			t.Errorf("shouldBindWorkDir(%q, %q) = %v, want %v", tc.workDir, tc.homeDir, got, tc.want)
		}
	}
}
