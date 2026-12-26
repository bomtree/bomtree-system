package cache

import (
	"fmt"
	"os"
	"path/filepath"

	"go.starlark.net/starlark"
)

// DefaultCacheURL is the default Bomtree binary cache used during installer bootstrap
// when neither --cache nor --no-cache is specified.
const DefaultCacheURL = "https://cache.bomtree.org"

// Config holds persisted binary cache settings loaded from cache.bt
// (~/.config/bomtree/cache.bt or /etc/bomtree/cache.bt).
type Config struct {
	URL  string
	Keys string
}

// EvalCacheConfig reads and evaluates a cache.bt Starlark config file.
func EvalCacheConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return EvalCacheConfigSource(path, data)
}

// EvalCacheConfigSource evaluates cache.bt Starlark source bytes via pure starlark-go.
func EvalCacheConfigSource(filename string, src []byte) (*Config, error) {
	var cfg *Config

	cacheBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if cfg != nil {
			return nil, fmt.Errorf("cache(): declared more than once")
		}
		var (
			url  string
			keys string
		)
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"url", &url,
			"keys?", &keys,
		); err != nil {
			return nil, err
		}
		if url == "" {
			return nil, fmt.Errorf("cache(): url must not be empty")
		}
		cfg = &Config{
			URL:  url,
			Keys: keys,
		}
		return starlark.None, nil
	}

	predeclared := starlark.StringDict{
		"cache": starlark.NewBuiltin("cache", cacheBuiltin),
	}
	thread := &starlark.Thread{
		Name: "cache:" + filename,
		Load: func(_ *starlark.Thread, module string) (starlark.StringDict, error) {
			return nil, fmt.Errorf("load(%q) is not permitted in cache config files", module)
		},
	}

	if _, err := starlark.ExecFileOptions(pureFileOptions, thread, filename, src, predeclared); err != nil {
		return nil, fmt.Errorf("evaluating cache config %s: %w", filename, err)
	}
	if cfg == nil {
		return nil, fmt.Errorf("cache config %s did not call cache()", filename)
	}
	return cfg, nil
}

// DefaultCacheConfigPaths returns the ordered search paths for cache.bt:
// user XDG config ($XDG_CONFIG_HOME/bomtree/cache.bt or ~/.config/bomtree/cache.bt)
// takes precedence over /etc/bomtree/cache.bt.
// Explicit XDG resolution is used instead of os.UserConfigDir() so macOS matches Linux.
func DefaultCacheConfigPaths() []string {
	var paths []string
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		paths = append(paths, filepath.Join(xdg, "bomtree", "cache.bt"))
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".config", "bomtree", "cache.bt"))
	}
	paths = append(paths, "/etc/bomtree/cache.bt")
	return paths
}

// LoadDefaultCacheConfig loads the first existing cache.bt from DefaultCacheConfigPaths.
// Returns (nil, "", nil) if no cache.bt file exists.
func LoadDefaultCacheConfig() (*Config, string, error) {
	return loadCacheConfigFromPaths(DefaultCacheConfigPaths())
}

func loadCacheConfigFromPaths(paths []string) (*Config, string, error) {
	for _, p := range paths {
		cfg, err := EvalCacheConfig(p)
		if err == nil {
			return cfg, p, nil
		}
		if os.IsNotExist(err) {
			continue
		}
		return nil, p, err
	}
	return nil, "", nil
}
