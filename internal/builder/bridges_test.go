//go:build linux

package builder

import (
	"archive/zip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/store"
)

func TestCargoBridgeLayout(t *testing.T) {
	srcDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(srcDir, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(srcDir, "Cargo.toml"), []byte("[package]\nname = \"demo\"\nversion = \"1.0.0\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "src", "lib.rs"), []byte("pub fn answer() -> u32 { 42 }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "build.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755)
	_ = os.WriteFile(filepath.Join(srcDir, ".cargo-checksum.json"), []byte("{\"files\":{}}\n"), 0o644)

	noHashDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(noHashDir, "Cargo.toml"), []byte("[package]\nname = \"nohash\"\nversion = \"0.1.0\"\n"), 0o644)

	wantPkgHash := strings.Repeat("a", 64)
	bridgesDir := t.TempDir()
	env, has, err := PrepareLanguageBridges(bridgesDir, map[string]string{
		"cargo/demo@1.0.0":   srcDir,
		"cargo/nohash@0.1.0": noHashDir,
	}, map[string]string{
		"cargo/demo@1.0.0": "sha256:" + strings.ToUpper(wantPkgHash),
	})
	if err != nil {
		t.Fatalf("PrepareLanguageBridges: %v", err)
	}
	if !has || env["CARGO_NET_OFFLINE"] != "true" || env["CARGO_HOME"] != "/src/bridges/cargo-home" {
		t.Fatalf("unexpected cargo bridge env: has=%v env=%+v", has, env)
	}
	cfg, err := os.ReadFile(filepath.Join(bridgesDir, "cargo-home", "config.toml"))
	if err != nil || !strings.Contains(string(cfg), "/src/bridges/cargo-vendor") {
		t.Fatalf("bad cargo config.toml: %q err=%v", string(cfg), err)
	}
	chkBytes, err := os.ReadFile(filepath.Join(bridgesDir, "cargo-vendor", "demo-1.0.0", ".cargo-checksum.json"))
	if err != nil {
		t.Fatalf("missing .cargo-checksum.json: %v", err)
	}
	var chk struct {
		Files   map[string]string `json:"files"`
		Package *string           `json:"package"`
	}
	if err := json.Unmarshal(chkBytes, &chk); err != nil {
		t.Fatal(err)
	}
	if chk.Files["Cargo.toml"] == "" || chk.Files["src/lib.rs"] == "" {
		t.Fatalf("expected file checksums, got %+v", chk.Files)
	}
	if _, exists := chk.Files[".cargo-checksum.json"]; exists {
		t.Fatalf("expected .cargo-checksum.json not to be listed in files map: %+v", chk.Files)
	}
	if chk.Package == nil || *chk.Package != wantPkgHash {
		t.Fatalf("expected package checksum %q, got %v", wantPkgHash, chk.Package)
	}
	info, err := os.Stat(filepath.Join(bridgesDir, "cargo-vendor", "demo-1.0.0", "build.sh"))
	if err != nil {
		t.Fatalf("stat build.sh: %v", err)
	}
	if info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("expected executable bit preserved on build.sh, got mode %o", info.Mode().Perm())
	}

	noHashChkBytes, err := os.ReadFile(filepath.Join(bridgesDir, "cargo-vendor", "nohash-0.1.0", ".cargo-checksum.json"))
	if err != nil {
		t.Fatalf("missing nohash .cargo-checksum.json: %v", err)
	}
	if !strings.Contains(string(noHashChkBytes), `"package":null`) {
		t.Fatalf("expected explicit \"package\":null when hash absent, got %s", string(noHashChkBytes))
	}
	var noHashChk struct {
		Package *string `json:"package"`
	}
	if err := json.Unmarshal(noHashChkBytes, &noHashChk); err != nil {
		t.Fatal(err)
	}
	if noHashChk.Package != nil {
		t.Fatalf("expected nil package checksum when hash absent, got %q", *noHashChk.Package)
	}
}

func TestOfflineGoBridgeBuildInSandbox(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed on host")
	}
	// Resolve real go binary path (e.g. /usr/local/go/bin/go vs /usr/bin/go).
	goDir := filepath.Dir(goBin)

	// Serve a tiny Go module and main app tarballs via httptest for Phase 1 fetch.
	depFiles := map[string]string{
		"go.mod":   "module example.com/GreetMod\n\ngo 1.22\n",
		"greet.go": "package greet\n\nfunc Hello() string { return \"hello-from-offline-goproxy\" }\n",
	}
	appFiles := map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.22\n\nrequire example.com/GreetMod v1.0.0\n",
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\tgreet \"example.com/GreetMod\"\n)\n\nfunc main() { fmt.Println(greet.Hello()) }\n",
	}

	depTar, depHash := makeTarGz(t, depFiles)
	appTar, appHash := makeTarGz(t, appFiles)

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

	depNode := &eval.Node{
		ID:         "dep-id",
		Kind:       "source",
		Package:    "go-mod/example.com/GreetMod",
		Version:    "1.0.0",
		License:    "MIT",
		TargetArch: "x86_64",
		Source: eval.SourceSpec{
			Handler: "https_tarball",
			URL:     srv.URL + "/dep.tar.gz",
			Hash:    depHash,
		},
		InputHash: "sha256:" + strings.Repeat("a", 64),
	}
	appNode := &eval.Node{
		ID:         "app-id",
		Kind:       "binary",
		Package:    "hello-app",
		Version:    "1.0.0",
		License:    "MIT",
		TargetArch: "x86_64",
		Outputs:    []string{"out"},
		Source: eval.SourceSpec{
			Handler: "https_tarball",
			URL:     srv.URL + "/app.tar.gz",
			Hash:    appHash,
		},
		SourceDeps: []string{"dep-id"},
		Env: map[string]string{
			"CGO_ENABLED":  "0",
			"GOTOOLCHAIN":  "local",
			"GOROOT":       "/usr/local/go",
			"PATH":         goDir + ":/usr/local/go/bin:/usr/bin:/bin",
		},
		BuildCmd: `mkdir -p "$OUT/out/usr/bin" && /usr/local/go/bin/go build -o "$OUT/out/usr/bin/hello" .`,
		InputHash: "sha256:" + strings.Repeat("b", 64),
	}

	g := &eval.Graph{
		Roots: []string{"app-id"},
		Nodes: map[string]*eval.Node{
			"dep-id": depNode,
			"app-id": appNode,
		},
	}

	st := store.New(t.TempDir())
	// AllowHostUsr=true provides host `go` toolchain while CLONE_NEWNET enforces zero network.
	b := New(st, Options{AllowHostUsr: true})
	res, err := b.BuildGraph(context.Background(), g)
	if err != nil {
		t.Fatalf("BuildGraph with offline go bridge: %v", err)
	}
	outHash := res.Nodes["app-id"].Outputs["out"]
	m, err := st.ReadPkgManifestByHash(outHash, "out")
	if err != nil {
		t.Fatal(err)
	}
	matDir := t.TempDir()
	if err := st.MaterializeManifest(m, matDir); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(filepath.Join(matDir, "usr", "bin", "hello")).CombinedOutput()
	if err != nil {
		t.Fatalf("running built hello binary: %v (%s)", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "hello-from-offline-goproxy" {
		t.Fatalf("unexpected output: %q", string(out))
	}
}

func TestGoBridgePrebuiltModuleZip(t *testing.T) {
	srcDir := t.TempDir()
	zipPath := filepath.Join(srcDir, "v1.2.3.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	wantMod := "module example.com/MyMod\n\ngo 1.22\n"
	entries := map[string]string{
		"example.com/MyMod@v1.2.3/go.mod": wantMod,
		"example.com/MyMod@v1.2.3/mod.go": "package mymod\n\nfunc Answer() int { return 42 }\n",
	}
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zf.Close(); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}

	bridgesDir := t.TempDir()
	env, has, err := PrepareLanguageBridges(bridgesDir, map[string]string{
		"go-mod/example.com/MyMod@1.2.3": srcDir,
	}, nil)
	if err != nil {
		t.Fatalf("PrepareLanguageBridges: %v", err)
	}
	if !has {
		t.Fatalf("expected hasBridges=true")
	}
	if env["GOTOOLCHAIN"] != "local" {
		t.Fatalf("expected GOTOOLCHAIN=local, got %q", env["GOTOOLCHAIN"])
	}

	vDir := filepath.Join(bridgesDir, "goproxy", "example.com", "!my!mod", "@v")
	gotZip, err := os.ReadFile(filepath.Join(vDir, "v1.2.3.zip"))
	if err != nil {
		t.Fatalf("reading proxy zip: %v", err)
	}
	if string(gotZip) != string(origBytes) {
		t.Fatalf("expected prebuilt zip to be copied byte-for-byte without double-zipping")
	}
	gotMod, err := os.ReadFile(filepath.Join(vDir, "v1.2.3.mod"))
	if err != nil {
		t.Fatalf("reading proxy mod: %v", err)
	}
	if string(gotMod) != wantMod {
		t.Fatalf("got go.mod %q, want %q", string(gotMod), wantMod)
	}
	if _, err := os.ReadFile(filepath.Join(vDir, "v1.2.3.info")); err != nil {
		t.Fatalf("missing v1.2.3.info: %v", err)
	}
	listBytes, err := os.ReadFile(filepath.Join(vDir, "list"))
	if err != nil || strings.TrimSpace(string(listBytes)) != "v1.2.3" {
		t.Fatalf("unexpected list file: %q err=%v", string(listBytes), err)
	}
}

func TestOfflineCargoBridgeBuildWithLockfile(t *testing.T) {
	cargoBin, err := exec.LookPath("cargo")
	if err != nil {
		t.Skip("cargo not installed on host")
	}

	depDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(depDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "Cargo.toml"), []byte("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "src", "lib.rs"), []byte("pub fn answer() -> u32 { 42 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	wantPkgHash := strings.Repeat("a", 64)
	bridgesDir := t.TempDir()
	if _, has, err := PrepareLanguageBridges(bridgesDir, map[string]string{
		"cargo/demo@1.0.0": depDir,
	}, map[string]string{
		"cargo/demo@1.0.0": "sha256:" + wantPkgHash,
	}); err != nil {
		t.Fatalf("PrepareLanguageBridges: %v", err)
	} else if !has {
		t.Fatalf("expected hasBridges=true")
	}

	vendorRoot := filepath.Join(bridgesDir, "cargo-vendor")
	cargoHome := filepath.Join(bridgesDir, "cargo-home")
	cfgPath := filepath.Join(cargoHome, "config.toml")
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	rewritten := strings.ReplaceAll(string(cfgBytes), "/src/bridges/cargo-vendor", vendorRoot)
	if err := os.WriteFile(cfgPath, []byte(rewritten), 0o644); err != nil {
		t.Fatalf("rewrite config.toml: %v", err)
	}
	if err := os.Chmod(cargoHome, 0o555); err != nil {
		t.Fatalf("chmod cargo-home read-only: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(cargoHome, 0o755)
	})

	appDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(appDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "Cargo.toml"), []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndemo = \"1.0.0\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "src", "main.rs"), []byte("fn main() { println!(\"{}\", demo::answer()); }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cargoLock := `version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "demo",
]

[[package]]
name = "demo"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "` + wantPkgHash + `"
`
	if err := os.WriteFile(filepath.Join(appDir, "Cargo.lock"), []byte(cargoLock), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(cargoBin, "build", "--locked", "--offline")
	cmd.Dir = appDir
	cmd.Env = append(os.Environ(),
		"CARGO_HOME="+cargoHome,
		"CARGO_NET_OFFLINE=true",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cargo build --locked --offline failed: %v\n%s", err, string(out))
	}
}

