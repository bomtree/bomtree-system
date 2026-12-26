package cache

import (
	"os"
	"path/filepath"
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
