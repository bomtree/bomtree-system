package builder

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PrepareLanguageBridges scans srcDeps (keyed "<name>@<ver>") and builds offline
// toolchain registries under bridgesDir (mounted read-only at /src/bridges in Phase 2):
//   - Go modules ("go-mod/<module>@<ver>") -> file:///src/bridges/goproxy (bomtree-go-proxy)
//   - Rust crates ("cargo/<crate>@<ver>")  -> /src/bridges/cargo-vendor + cargo-home/config.toml (bomtree-cargo-vendor)
//
// srcHashes optionally maps "<name>@<ver>" to the source archive hash string
// (e.g. "sha256:<hex>") so Cargo vendored crates include the matching "package"
// checksum required by Cargo.lock verification.
//
// Returns extra environment variables to merge underneath the package's explicit env.
func PrepareLanguageBridges(bridgesDir string, srcDeps map[string]string, srcHashes map[string]string) (extraEnv map[string]string, hasBridges bool, err error) {
	extraEnv = make(map[string]string)
	var goKeys, cargoKeys []string
	for k := range srcDeps {
		switch {
		case strings.HasPrefix(k, "go-mod/"):
			goKeys = append(goKeys, k)
		case strings.HasPrefix(k, "cargo/"):
			cargoKeys = append(cargoKeys, k)
		}
	}
	sort.Strings(goKeys)
	sort.Strings(cargoKeys)

	if len(goKeys) > 0 {
		proxyRoot := filepath.Join(bridgesDir, "goproxy")
		for _, k := range goKeys {
			mod, ver, ok := splitDepKey(strings.TrimPrefix(k, "go-mod/"))
			if !ok {
				continue
			}
			if err := addGoModuleToProxy(proxyRoot, mod, ver, srcDeps[k]); err != nil {
				return nil, false, fmt.Errorf("go bridge for %s: %w", k, err)
			}
		}
		extraEnv["GOPROXY"] = "file:///src/bridges/goproxy"
		extraEnv["GOSUMDB"] = "off"
		extraEnv["GOTOOLCHAIN"] = "local"
		extraEnv["GOFLAGS"] = "-mod=mod"
		extraEnv["GOCACHE"] = "/tmp/gocache"
		extraEnv["GOMODCACHE"] = "/tmp/gomodcache"
		hasBridges = true
	}

	if len(cargoKeys) > 0 {
		vendorRoot := filepath.Join(bridgesDir, "cargo-vendor")
		cargoHome := filepath.Join(bridgesDir, "cargo-home")
		if err := os.MkdirAll(vendorRoot, 0o755); err != nil {
			return nil, false, err
		}
		if err := os.MkdirAll(cargoHome, 0o755); err != nil {
			return nil, false, err
		}
		for _, k := range cargoKeys {
			crate, ver, ok := splitDepKey(strings.TrimPrefix(k, "cargo/"))
			if !ok {
				continue
			}
			pkgChecksum := extractSHA256Hex(srcHashes[k])
			if err := addCrateToVendor(vendorRoot, crate, ver, srcDeps[k], pkgChecksum); err != nil {
				return nil, false, fmt.Errorf("cargo bridge for %s: %w", k, err)
			}
		}
		configTOML := `[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/src/bridges/cargo-vendor"
`
		if err := os.WriteFile(filepath.Join(cargoHome, "config.toml"), []byte(configTOML), 0o644); err != nil {
			return nil, false, err
		}
		extraEnv["CARGO_HOME"] = "/src/bridges/cargo-home"
		extraEnv["CARGO_NET_OFFLINE"] = "true"
		hasBridges = true
	}

	if !hasBridges {
		return nil, false, nil
	}
	return extraEnv, true, nil
}

func splitDepKey(s string) (name, ver string, ok bool) {
	idx := strings.LastIndex(s, "@")
	if idx <= 0 || idx == len(s)-1 {
		return "", "", false
	}
	return s[:idx], s[idx+1:], true
}

// escapeGoModulePath encodes uppercase ASCII letters as !<lowercase> per GOPROXY spec.
func escapeGoModulePath(p string) string {
	var sb strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c >= 'A' && c <= 'Z' {
			sb.WriteByte('!')
			sb.WriteByte(c + ('a' - 'A'))
		} else {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func addGoModuleToProxy(proxyRoot, modPath, rawVer, srcDir string) error {
	ver := rawVer
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	escapedMod := escapeGoModulePath(modPath)
	escapedVer := escapeGoModulePath(ver)
	vDir := filepath.Join(proxyRoot, filepath.FromSlash(escapedMod), "@v")
	if err := os.MkdirAll(vDir, 0o755); err != nil {
		return err
	}

	// Update @v/list deterministically.
	listPath := filepath.Join(vDir, "list")
	var versions []string
	if existing, err := os.ReadFile(listPath); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(existing)), "\n") {
			if line != "" && line != ver {
				versions = append(versions, line)
			}
		}
	}
	versions = append(versions, ver)
	sort.Strings(versions)
	if err := os.WriteFile(listPath, []byte(strings.Join(versions, "\n")+"\n"), 0o644); err != nil {
		return err
	}

	// Write <escapedVer>.info.
	infoBytes, _ := json.Marshal(struct {
		Version string `json:"Version"`
		Time    string `json:"Time"`
	}{Version: ver, Time: "1970-01-01T00:00:00Z"})
	if err := os.WriteFile(filepath.Join(vDir, escapedVer+".info"), append(infoBytes, '\n'), 0o644); err != nil {
		return err
	}

	zipPath := filepath.Join(vDir, escapedVer+".zip")
	modPathDst := filepath.Join(vDir, escapedVer+".mod")

	// If srcDir contains a single regular .zip file (as materialized by https() from proxy.golang.org),
	// copy it directly instead of double-zipping and extract its go.mod into <escapedVer>.mod.
	if prebuiltZip, ok := findSingleZipFile(srcDir); ok {
		if err := copyFileExact(prebuiltZip, zipPath); err != nil {
			return err
		}
		modBytes, err := readGoModFromZip(prebuiltZip, modPath, ver)
		if err != nil {
			return err
		}
		return os.WriteFile(modPathDst, modBytes, 0o644)
	}

	// Write <escapedVer>.mod (copy from source tree or synthesize minimal go.mod).
	modFileSrc := filepath.Join(srcDir, "go.mod")
	modBytes, err := os.ReadFile(modFileSrc)
	if err != nil {
		modBytes = []byte(fmt.Sprintf("module %s\n\ngo 1.22\n", modPath))
	}
	if err := os.WriteFile(modPathDst, modBytes, 0o644); err != nil {
		return err
	}

	// Write deterministic <escapedVer>.zip with prefix "<mod>@<ver>/" and fixed epoch.
	zf, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(zf)
	prefix := modPath + "@" + ver + "/"
	var relFiles []string
	err = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		relFiles = append(relFiles, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		_ = zw.Close()
		_ = zf.Close()
		return err
	}
	sort.Strings(relFiles)

	epoch := time.Unix(0, 0).UTC()
	for _, rel := range relFiles {
		srcPath := filepath.Join(srcDir, filepath.FromSlash(rel))
		info, err := os.Stat(srcPath)
		if err != nil {
			_ = zw.Close()
			_ = zf.Close()
			return err
		}
		hdr := &zip.FileHeader{
			Name:     prefix + rel,
			Method:   zip.Deflate,
			Modified: epoch,
		}
		hdr.SetMode(info.Mode().Perm())
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			_ = zf.Close()
			return err
		}
		in, err := os.Open(srcPath)
		if err != nil {
			_ = zw.Close()
			_ = zf.Close()
			return err
		}
		_, copyErr := io.Copy(w, in)
		_ = in.Close()
		if copyErr != nil {
			_ = zw.Close()
			_ = zf.Close()
			return copyErr
		}
	}
	if err := zw.Close(); err != nil {
		_ = zf.Close()
		return err
	}
	return zf.Close()
}

func findSingleZipFile(srcDir string) (string, bool) {
	entries, err := os.ReadDir(srcDir)
	if err != nil || len(entries) != 1 {
		return "", false
	}
	entry := entries[0]
	if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".zip") {
		return "", false
	}
	return filepath.Join(srcDir, entry.Name()), true
}

func copyFileExact(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func readGoModFromZip(zipPath, modPath, ver string) ([]byte, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	exact := modPath + "@" + ver + "/go.mod"
	var fallback *zip.File
	for _, f := range zr.File {
		if f.Name == exact {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			data, readErr := io.ReadAll(rc)
			_ = rc.Close()
			return data, readErr
		}
		if fallback == nil && strings.HasSuffix(f.Name, "/go.mod") && strings.Count(f.Name, "/") == 1 {
			fallback = f
		}
	}
	if fallback != nil {
		rc, err := fallback.Open()
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(rc)
		_ = rc.Close()
		return data, readErr
	}
	return []byte(fmt.Sprintf("module %s\n", modPath)), nil
}

func extractSHA256Hex(h string) string {
	s := strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(s, "sha256:") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "sha256:"))
	}
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}

func addCrateToVendor(vendorRoot, crateName, ver, srcDir, pkgChecksum string) error {
	dstDir := filepath.Join(vendorRoot, fmt.Sprintf("%s-%s", crateName, ver))
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	fileHashes := make(map[string]string)
	err := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		if rel == "." || rel == ".cargo-checksum.json" {
			return nil
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if info, infoErr := d.Info(); infoErr == nil {
			mode = info.Mode().Perm() | 0o400
		}
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fileHashes[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		return err
	}
	var pkgPtr *string
	if pkgChecksum != "" {
		pkgPtr = &pkgChecksum
	}
	checksumBytes, err := json.Marshal(struct {
		Files   map[string]string `json:"files"`
		Package *string           `json:"package"`
	}{
		Files:   fileHashes,
		Package: pkgPtr,
	})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dstDir, ".cargo-checksum.json"), append(checksumBytes, '\n'), 0o644)
}
