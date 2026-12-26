package cache

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/store"
)

func TestEvalCacheConfigSource(t *testing.T) {
	cfg, err := EvalCacheConfigSource("cache.bt", []byte(`
cache(
    url = "https://cache.bomtree.org",
    keys = "/etc/bomtree/keys.bt",
)
`))
	if err != nil {
		t.Fatalf("EvalCacheConfigSource: %v", err)
	}
	if cfg.URL != "https://cache.bomtree.org" || cfg.Keys != "/etc/bomtree/keys.bt" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	if _, err := EvalCacheConfigSource("empty.bt", []byte(`cache(url = "")`)); err == nil {
		t.Fatal("expected error for empty url")
	}
	if _, err := EvalCacheConfigSource("dup.bt", []byte("cache(url = \"https://a\")\ncache(url = \"https://b\")\n")); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("expected duplicate error, got: %v", err)
	}
	if _, err := EvalCacheConfigSource("load.bt", []byte(`load("//foo.bt", "x")`)); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("expected load error, got: %v", err)
	}
}

func TestLoadCacheConfigFromPaths(t *testing.T) {
	dir := t.TempDir()
	userCfg := filepath.Join(dir, "user-cache.bt")
	sysCfg := filepath.Join(dir, "sys-cache.bt")

	if err := os.WriteFile(sysCfg, []byte(`cache(url = "https://sys.example", keys = "/etc/bomtree/keys.bt")`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Missing user config falls back to system config.
	cfg, path, err := loadCacheConfigFromPaths([]string{userCfg, sysCfg})
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil || path != sysCfg || cfg.URL != "https://sys.example" {
		t.Fatalf("expected sys config, got cfg=%+v path=%q", cfg, path)
	}

	// Existing user config takes precedence over system config.
	if err := os.WriteFile(userCfg, []byte(`cache(url = "https://user.example", keys = "/home/alice/.config/bomtree/keys.bt")`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, path, err = loadCacheConfigFromPaths([]string{userCfg, sysCfg})
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil || path != userCfg || cfg.URL != "https://user.example" {
		t.Fatalf("expected user config, got cfg=%+v path=%q", cfg, path)
	}

	// No existing config returns (nil, "", nil).
	cfg, path, err = loadCacheConfigFromPaths([]string{filepath.Join(dir, "missing.bt")})
	if err != nil || cfg != nil || path != "" {
		t.Fatalf("expected (nil, \"\", nil), got (%+v, %q, %v)", cfg, path, err)
	}
}

func TestInstallKeysBTValid(t *testing.T) {
	policy, err := EvalTrustPolicy(filepath.Join("..", "..", "install", "keys.bt"))
	if err != nil {
		t.Fatalf("EvalTrustPolicy(install/keys.bt): %v", err)
	}
	if policy.Quorum != 1 {
		t.Fatalf("expected quorum 1, got %d", policy.Quorum)
	}
	verifier, ok := policy.Keys["bootstrap-ci"]
	if !ok || verifier == nil {
		t.Fatalf("expected bootstrap-ci key in install/keys.bt, got %v", policy.Keys)
	}
	if verifier.Algorithm() != store.AlgoHybrid {
		t.Fatalf("expected algorithm %s, got %s", store.AlgoHybrid, verifier.Algorithm())
	}
}

func TestInstallUserCacheConfig(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("install-user.sh test only runs on linux/darwin, got %s", runtime.GOOS)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found in PATH")
	}
	if runtime.GOOS == "darwin" {
		if err := exec.Command("/usr/bin/xcode-select", "-p").Run(); err != nil {
			t.Skip("Xcode Command Line Tools not available")
		}
	}

	checkoutScript := filepath.Join("..", "..", "install", "install-user.sh")
	scriptData, err := os.ReadFile(checkoutScript)
	if err != nil {
		t.Fatalf("reading %s: %v", checkoutScript, err)
	}
	checkoutKeys := filepath.Join("..", "..", "install", "keys.bt")

	// Prepare a fake dist directory containing a dummy executable bomtree binary.
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "bomtree"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Copy the script outside the checkout to simulate standalone (curl | sh) execution.
	standaloneDir := t.TempDir()
	standaloneScript := filepath.Join(standaloneDir, "install-user.sh")
	if err := os.WriteFile(standaloneScript, scriptData, 0o755); err != nil {
		t.Fatal(err)
	}

	runInstaller := func(t *testing.T, script, home, xdg string, extraEnv []string, extraArgs ...string) {
		t.Helper()
		binDir := filepath.Join(home, ".local", "bin")
		storeDir := filepath.Join(home, ".local", "share", "bomtree")
		args := []string{script, "--from-dir", distDir, "--bin-dir", binDir, "--store", storeDir, "--skip-bootstrap"}
		args = append(args, extraArgs...)
		cmd := exec.Command("sh", args...)
		env := make([]string, 0, len(os.Environ())+4)
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "BOMTREE_CACHE=") || strings.HasPrefix(kv, "BOMTREE_KEYS=") ||
				strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_CONFIG_HOME=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "HOME="+home, "XDG_CONFIG_HOME="+xdg)
		env = append(env, extraEnv...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install-user.sh %v failed: %v\n%s", extraArgs, err, out)
		}
	}

	assertDefaultCache := func(t *testing.T, xdg string) {
		t.Helper()
		cfgPath := filepath.Join(xdg, "bomtree", "cache.bt")
		wantKeys := filepath.Join(xdg, "bomtree", "keys.bt")
		cfg, err := EvalCacheConfig(cfgPath)
		if err != nil {
			t.Fatalf("EvalCacheConfig(%s): %v", cfgPath, err)
		}
		if cfg.URL != DefaultCacheURL {
			t.Fatalf("expected URL %q, got %q", DefaultCacheURL, cfg.URL)
		}
		if cfg.Keys != wantKeys {
			t.Fatalf("expected keys %q, got %q", wantKeys, cfg.Keys)
		}
		policy, err := EvalTrustPolicy(cfg.Keys)
		if err != nil {
			t.Fatalf("EvalTrustPolicy(%s): %v", cfg.Keys, err)
		}
		if _, ok := policy.Keys["bootstrap-ci"]; !ok {
			t.Fatalf("expected bootstrap-ci key in %s, got %v", cfg.Keys, policy.Keys)
		}
	}

	t.Run("default fresh install from checkout", func(t *testing.T) {
		home := t.TempDir()
		xdg := filepath.Join(home, "xdg-config")
		runInstaller(t, checkoutScript, home, xdg, nil)
		assertDefaultCache(t, xdg)
	})

	t.Run("default fresh install standalone", func(t *testing.T) {
		home := t.TempDir()
		xdg := filepath.Join(home, "xdg-config")
		runInstaller(t, standaloneScript, home, xdg, nil)
		assertDefaultCache(t, xdg)
	})

	t.Run("no-cache fresh install", func(t *testing.T) {
		home := t.TempDir()
		xdg := filepath.Join(home, "xdg-config")
		runInstaller(t, checkoutScript, home, xdg, nil, "--no-cache")
		for _, name := range []string{"cache.bt", "keys.bt"} {
			p := filepath.Join(xdg, "bomtree", name)
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("expected %s not to exist with --no-cache, err=%v", p, err)
			}
		}
	})

	t.Run("re-run default preserves existing cache.bt", func(t *testing.T) {
		home := t.TempDir()
		xdg := filepath.Join(home, "xdg-config")
		cfgDir := filepath.Join(xdg, "bomtree")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "cache.bt")
		custom := `cache(url = "https://existing.example", keys = "/custom/keys.bt")` + "\n"
		if err := os.WriteFile(cfgPath, []byte(custom), 0o644); err != nil {
			t.Fatal(err)
		}
		runInstaller(t, checkoutScript, home, xdg, nil)
		got, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != custom {
			t.Fatalf("expected existing cache.bt to be preserved, got:\n%s", got)
		}
	})

	t.Run("re-run explicit --cache overwrites existing cache.bt", func(t *testing.T) {
		home := t.TempDir()
		xdg := filepath.Join(home, "xdg-config")
		cfgDir := filepath.Join(xdg, "bomtree")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "cache.bt")
		if err := os.WriteFile(cfgPath, []byte(`cache(url = "https://existing.example", keys = "/custom/keys.bt")`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runInstaller(t, checkoutScript, home, xdg, nil, "--cache", "https://custom.example", "--keys", checkoutKeys)
		cfg, err := EvalCacheConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		wantKeys := filepath.Join(cfgDir, "keys.bt")
		if cfg.URL != "https://custom.example" || cfg.Keys != wantKeys {
			t.Fatalf("expected overwritten cache config, got %+v", cfg)
		}

		// Also verify bare --cache overwrites back to DefaultCacheURL.
		runInstaller(t, checkoutScript, home, xdg, nil, "--cache")
		assertDefaultCache(t, xdg)
	})

	t.Run("BOMTREE_CACHE env persists configured URL", func(t *testing.T) {
		home := t.TempDir()
		xdg := filepath.Join(home, "xdg-config")
		runInstaller(t, checkoutScript, home, xdg, []string{"BOMTREE_CACHE=https://env.example"}, "--keys", checkoutKeys)
		cfgPath := filepath.Join(xdg, "bomtree", "cache.bt")
		cfg, err := EvalCacheConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		wantKeys := filepath.Join(xdg, "bomtree", "keys.bt")
		if cfg.URL != "https://env.example" || cfg.Keys != wantKeys {
			t.Fatalf("expected env cache config, got %+v", cfg)
		}
	})
}
