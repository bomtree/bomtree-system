//go:build linux

package builder

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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

func makeGoModZipBytes(t *testing.T, modPath, ver string, files map[string]string) (zipBytes []byte, sha256Hash, zipH1, modH1 string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := modPath + "@" + ver + "/"
	for name, body := range files {
		w, err := zw.Create(prefix + name)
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
	zipBytes = buf.Bytes()
	sum := sha256.Sum256(zipBytes)
	sha256Hash = "sha256:" + hex.EncodeToString(sum[:])

	tmpZip := filepath.Join(t.TempDir(), ver+".zip")
	if err := os.WriteFile(tmpZip, zipBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	var err error
	zipH1, err = hashGoModZip(tmpZip)
	if err != nil {
		t.Fatal(err)
	}
	modH1 = hashGoModFile([]byte(files["go.mod"]))
	return zipBytes, sha256Hash, zipH1, modH1
}

func TestGoPatchedZipModuleReadonlyBuild(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	goDir := filepath.Dir(goBin)

	const modPath = "example.com/SecMod"
	const ver = "v1.0.0"
	modFiles := map[string]string{
		"go.mod": "module " + modPath + "\n\ngo 1.22\n",
		"sec.go": "package secmod\n\nfunc Status() string { return \"vulnerable\" }\n",
	}
	depZip, depHash, origZipH1, origModH1 := makeGoModZipBytes(t, modPath, ver, modFiles)

	appFiles := map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.22\n\nrequire " + modPath + " " + ver + "\n",
		"go.sum":  fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", modPath, ver, origZipH1, modPath, ver, origModH1),
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\tsecmod \"" + modPath + "\"\n)\n\nfunc main() { fmt.Println(secmod.Status()) }\n",
	}
	appTar, appHash := makeTarGz(t, appFiles)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0.0.zip":
			_, _ = w.Write(depZip)
		case "/app.tar.gz":
			_, _ = w.Write(appTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	patchText := `--- a/sec.go
+++ b/sec.go
@@ -1,3 +1,3 @@
 package secmod
 
-func Status() string { return "vulnerable" }
+func Status() string { return "patched-ok" }
`
	patchSum := sha256.Sum256([]byte(patchText))

	depNode := &eval.Node{
		ID:         "dep-id",
		Kind:       "source",
		Package:    "go-mod/" + modPath,
		Version:    "1.0.0",
		License:    "MIT",
		TargetArch: "x86_64",
		Source: eval.SourceSpec{
			Handler: "https",
			URL:     srv.URL + "/v1.0.0.zip",
			Hash:    depHash,
		},
		Patches: []eval.PatchSpec{{
			Name:    "cve-2026-0001.patch",
			SHA256:  "sha256:" + hex.EncodeToString(patchSum[:]),
			Fixes:   []string{"CVE-2026-0001"},
			Content: patchText,
		}},
		InputHash: "sha256:" + strings.Repeat("1", 64),
	}
	appNode := &eval.Node{
		ID:         "app-id",
		Kind:       "binary",
		Package:    "sec-app",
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
			"CGO_ENABLED": "0",
			"GOTOOLCHAIN": "local",
			"GOFLAGS":     "-mod=readonly -modcacherw",
			"GOROOT":      "/usr/local/go",
			"PATH":        goDir + ":/usr/local/go/bin:/usr/bin:/bin",
		},
		BuildCmd:  `mkdir -p "$OUT/out/usr/bin" && /usr/local/go/bin/go build -mod=readonly -o "$OUT/out/usr/bin/sec-app" .`,
		InputHash: "sha256:" + strings.Repeat("2", 64),
	}

	g := &eval.Graph{
		Roots: []string{"app-id"},
		Nodes: map[string]*eval.Node{"dep-id": depNode, "app-id": appNode},
	}

	st := store.New(t.TempDir())
	b := New(st, Options{AllowHostUsr: true})
	res, err := b.BuildGraph(context.Background(), g)
	if err != nil {
		t.Fatalf("BuildGraph with patched Go zip module (-mod=readonly): %v", err)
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
	out, err := exec.Command(filepath.Join(matDir, "usr", "bin", "sec-app")).CombinedOutput()
	if err != nil {
		t.Fatalf("running sec-app: %v (%s)", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "patched-ok" {
		t.Fatalf("got %q, want %q", strings.TrimSpace(string(out)), "patched-ok")
	}
}

func TestGoOneToOneVersionBumpReadonlyBuild(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	goDir := filepath.Dir(goBin)

	const modPath = "example.com/libver"
	_, _, oldZipH1, oldModH1 := makeGoModZipBytes(t, modPath, "v1.0.0", map[string]string{
		"go.mod": "module " + modPath + "\n\ngo 1.22\n",
		"lib.go": "package libver\n\nfunc Version() string { return \"v1.0.0\" }\n",
	})
	newZip, newHash, _, _ := makeGoModZipBytes(t, modPath, "v1.0.1", map[string]string{
		"go.mod": "module " + modPath + "\n\ngo 1.22\n",
		"lib.go": "package libver\n\nfunc Version() string { return \"v1.0.1\" }\n",
	})

	appTar, appHash := makeTarGz(t, map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.22\n\nrequire " + modPath + " v1.0.0\n",
		"go.sum":  fmt.Sprintf("%s v1.0.0 %s\n%s v1.0.0/go.mod %s\n", modPath, oldZipH1, modPath, oldModH1),
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\t\"" + modPath + "\"\n)\n\nfunc main() { fmt.Println(libver.Version()) }\n",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0.1.zip":
			_, _ = w.Write(newZip)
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
		Package:    "go-mod/" + modPath,
		Version:    "1.0.1",
		License:    "MIT",
		TargetArch: "x86_64",
		Source:     eval.SourceSpec{Handler: "https", URL: srv.URL + "/v1.0.1.zip", Hash: newHash},
		InputHash:  "sha256:" + strings.Repeat("3", 64),
	}
	appNode := &eval.Node{
		ID:         "app-id",
		Kind:       "binary",
		Package:    "bump-app",
		Version:    "1.0.0",
		License:    "MIT",
		TargetArch: "x86_64",
		Outputs:    []string{"out"},
		Source:     eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/app.tar.gz", Hash: appHash},
		SourceDeps: []string{"dep-id"},
		Env: map[string]string{
			"CGO_ENABLED": "0",
			"GOTOOLCHAIN": "local",
			"GOFLAGS":     "-mod=readonly -modcacherw",
			"GOROOT":      "/usr/local/go",
			"PATH":        goDir + ":/usr/local/go/bin:/usr/bin:/bin",
		},
		BuildCmd:  `mkdir -p "$OUT/out/usr/bin" && /usr/local/go/bin/go build -mod=readonly -o "$OUT/out/usr/bin/bump-app" .`,
		InputHash: "sha256:" + strings.Repeat("4", 64),
	}
	g := &eval.Graph{
		Roots: []string{"app-id"},
		Nodes: map[string]*eval.Node{"dep-id": depNode, "app-id": appNode},
	}

	st := store.New(t.TempDir())
	b := New(st, Options{AllowHostUsr: true})
	res, err := b.BuildGraph(context.Background(), g)
	if err != nil {
		t.Fatalf("BuildGraph with 1-to-1 Go bump: %v", err)
	}
	m, err := st.ReadPkgManifestByHash(res.Nodes["app-id"].Outputs["out"], "out")
	if err != nil {
		t.Fatal(err)
	}
	matDir := t.TempDir()
	if err := st.MaterializeManifest(m, matDir); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(filepath.Join(matDir, "usr", "bin", "bump-app")).CombinedOutput()
	if err != nil {
		t.Fatalf("running bump-app: %v (%s)", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "v1.0.1" {
		t.Fatalf("got %q, want %q", strings.TrimSpace(string(out)), "v1.0.1")
	}
}

func TestCargoPatchedCrateAndOneToOneVersionBump(t *testing.T) {
	cargoBin, err := exec.LookPath("cargo")
	if err != nil {
		t.Skip("cargo not installed")
	}

	// --- Subtest 1: same-version patched crate with untouched Cargo.lock ---
	t.Run("patched_same_version", func(t *testing.T) {
		crateTar, crateHash := makeTarGz(t, map[string]string{
			"Cargo.toml": "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
			"src/lib.rs": "pub fn status() -> &'static str { \"vulnerable\" }\n",
		})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/demo-1.0.0.tar.gz" {
				_, _ = w.Write(crateTar)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		patchText := `--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-pub fn status() -> &'static str { "vulnerable" }
+pub fn status() -> &'static str { "patched-rust" }
`
		patchSum := sha256.Sum256([]byte(patchText))
		st := store.New(t.TempDir())
		b := New(st, Options{})
		depNode := &eval.Node{
			ID:      "dep",
			Kind:    "source",
			Package: "cargo/demo",
			Version: "1.0.0",
			License: "MIT",
			Source:  eval.SourceSpec{Handler: "https_tarball", URL: srv.URL + "/demo-1.0.0.tar.gz", Hash: crateHash},
			Patches: []eval.PatchSpec{{
				Name:    "fix.patch",
				SHA256:  "sha256:" + hex.EncodeToString(patchSum[:]),
				Fixes:   []string{"CVE-2026-0002"},
				Content: patchText,
			}},
		}
		depRes, err := b.buildSourceNode(context.Background(), depNode)
		if err != nil {
			t.Fatalf("buildSourceNode: %v", err)
		}
		sm, err := st.FindSrcManifest(depRes.Outputs["src"], depNode.Package, depNode.Version)
		if err != nil {
			t.Fatal(err)
		}
		depDir := t.TempDir()
		if err := st.MaterializeManifest(sm, depDir); err != nil {
			t.Fatal(err)
		}

		bridgesDir := t.TempDir()
		srcDeps := map[string]string{"cargo/demo@1.0.0": depDir}
		srcHashes := map[string]string{"cargo/demo@1.0.0": crateHash}
		if _, _, err := PrepareLanguageBridges(bridgesDir, srcDeps, srcHashes); err != nil {
			t.Fatalf("PrepareLanguageBridges: %v", err)
		}

		appDir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(appDir, "src"), 0o755)
		_ = os.WriteFile(filepath.Join(appDir, "Cargo.toml"), []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndemo = \"1.0.0\"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(appDir, "src", "main.rs"), []byte("fn main() { println!(\"{}\", demo::status()); }\n"), 0o644)
		origLock := "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"demo\",\n]\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"" + strings.TrimPrefix(crateHash, "sha256:") + "\"\n"
		lockPath := filepath.Join(appDir, "Cargo.lock")
		_ = os.WriteFile(lockPath, []byte(origLock), 0o644)

		if err := SyncBuildLockfiles(appDir, bridgesDir, srcDeps, srcHashes); err != nil {
			t.Fatalf("SyncBuildLockfiles: %v", err)
		}
		gotLock, _ := os.ReadFile(lockPath)
		if string(gotLock) != origLock {
			t.Fatalf("expected Cargo.lock to remain untouched for same-version patch")
		}

		cfgPath := filepath.Join(bridgesDir, "cargo-home", "config.toml")
		cfgBytes, _ := os.ReadFile(cfgPath)
		_ = os.WriteFile(cfgPath, []byte(strings.ReplaceAll(string(cfgBytes), "/src/bridges/cargo-vendor", filepath.Join(bridgesDir, "cargo-vendor"))), 0o644)

		cmd := exec.Command(cargoBin, "run", "--locked", "--offline", "--quiet")
		cmd.Dir = appDir
		cmd.Env = append(os.Environ(), "CARGO_HOME="+filepath.Join(bridgesDir, "cargo-home"), "CARGO_NET_OFFLINE=true")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cargo run failed: %v\n%s", err, string(out))
		}
		if strings.TrimSpace(string(out)) != "patched-rust" {
			t.Fatalf("got %q, want %q", strings.TrimSpace(string(out)), "patched-rust")
		}
	})

	// --- Subtest 2: 1-to-1 version bump rewriting Cargo.lock ---
	t.Run("one_to_one_version_bump", func(t *testing.T) {
		depDir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(depDir, "src"), 0o755)
		_ = os.WriteFile(filepath.Join(depDir, "Cargo.toml"), []byte("[package]\nname = \"demo\"\nversion = \"1.0.1\"\nedition = \"2021\"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(depDir, "src", "lib.rs"), []byte("pub fn ver() -> &'static str { \"1.0.1\" }\n"), 0o644)

		oldHash := strings.Repeat("a", 64)
		newHash := strings.Repeat("b", 64)
		bridgesDir := t.TempDir()
		srcDeps := map[string]string{"cargo/demo@1.0.1": depDir}
		srcHashes := map[string]string{"cargo/demo@1.0.1": "sha256:" + newHash}
		if _, _, err := PrepareLanguageBridges(bridgesDir, srcDeps, srcHashes); err != nil {
			t.Fatalf("PrepareLanguageBridges: %v", err)
		}

		appDir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(appDir, "src"), 0o755)
		_ = os.WriteFile(filepath.Join(appDir, "Cargo.toml"), []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndemo = \"1.0\"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(appDir, "src", "main.rs"), []byte("fn main() { println!(\"{}\", demo::ver()); }\n"), 0o644)
		origLock := `version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "demo 1.0.0",
]

[[package]]
name = "demo"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "` + oldHash + `"
`
		lockPath := filepath.Join(appDir, "Cargo.lock")
		_ = os.WriteFile(lockPath, []byte(origLock), 0o644)

		if err := SyncBuildLockfiles(appDir, bridgesDir, srcDeps, srcHashes); err != nil {
			t.Fatalf("SyncBuildLockfiles: %v", err)
		}
		gotLockBytes, _ := os.ReadFile(lockPath)
		gotLock := string(gotLockBytes)
		if !strings.Contains(gotLock, `"demo 1.0.1"`) || !strings.Contains(gotLock, `version = "1.0.1"`) || !strings.Contains(gotLock, `checksum = "`+newHash+`"`) {
			t.Fatalf("unexpected rewritten Cargo.lock:\n%s", gotLock)
		}

		cfgPath := filepath.Join(bridgesDir, "cargo-home", "config.toml")
		cfgBytes, _ := os.ReadFile(cfgPath)
		_ = os.WriteFile(cfgPath, []byte(strings.ReplaceAll(string(cfgBytes), "/src/bridges/cargo-vendor", filepath.Join(bridgesDir, "cargo-vendor"))), 0o644)

		cmd := exec.Command(cargoBin, "run", "--locked", "--offline", "--quiet")
		cmd.Dir = appDir
		cmd.Env = append(os.Environ(), "CARGO_HOME="+filepath.Join(bridgesDir, "cargo-home"), "CARGO_NET_OFFLINE=true")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cargo run failed: %v\n%s", err, string(out))
		}
		if strings.TrimSpace(string(out)) != "1.0.1" {
			t.Fatalf("got %q, want %q", strings.TrimSpace(string(out)), "1.0.1")
		}
	})
}

func TestSyncLockfilesNoOpAndLocalReplace(t *testing.T) {
	dir := t.TempDir()
	origMod := `module example.com/app

go 1.22

require (
	example.com/local v0.0.0
	example.com/exact v1.0.0
)

replace example.com/local => ./local
`
	_, _, zH1, mH1 := makeGoModZipBytes(t, "example.com/exact", "v1.0.0", map[string]string{
		"go.mod": "module example.com/exact\n\ngo 1.22\n",
	})
	origSum := fmt.Sprintf("example.com/exact v1.0.0 %s\nexample.com/exact v1.0.0/go.mod %s\n", zH1, mH1)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte(origMod), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "go.sum"), []byte(origSum), 0o644)

	exactDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(exactDir, "go.mod"), []byte("module example.com/exact\n\ngo 1.22\n"), 0o644)
	localDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(localDir, "go.mod"), []byte("module example.com/local\n\ngo 1.22\n"), 0o644)

	bridgesDir := t.TempDir()
	srcDeps := map[string]string{
		"go-mod/example.com/exact@1.0.0": exactDir,
		"go-mod/example.com/local@0.1.0": localDir,
	}
	if _, _, err := PrepareLanguageBridges(bridgesDir, srcDeps, nil); err != nil {
		t.Fatalf("PrepareLanguageBridges: %v", err)
	}
	if err := SyncBuildLockfiles(dir, bridgesDir, srcDeps, nil); err != nil {
		t.Fatalf("SyncBuildLockfiles: %v", err)
	}

	gotMod, _ := os.ReadFile(filepath.Join(dir, "go.mod"))
	if string(gotMod) != origMod {
		t.Fatalf("expected go.mod unchanged:\ngot:\n%s\nwant:\n%s", string(gotMod), origMod)
	}
	gotSum, _ := os.ReadFile(filepath.Join(dir, "go.sum"))
	if string(gotSum) != origSum {
		t.Fatalf("expected go.sum unchanged:\ngot:\n%s\nwant:\n%s", string(gotSum), origSum)
	}
}
