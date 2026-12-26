//go:build darwin

package sandbox

import (
	"context"
	"fmt"
)

// Config configures a Phase 2 build sandbox invocation.
type Config struct {
	WorkDir        string            `json:"work_dir"`
	UsrDir         string            `json:"usr_dir,omitempty"`
	WrappersUsrDir string            `json:"wrappers_usr_dir,omitempty"`
	AllowHostUsr   bool              `json:"allow_host_usr,omitempty"`
	SrcMainDir     string            `json:"src_main_dir,omitempty"`
	SrcDeps        map[string]string `json:"src_deps,omitempty"`
	BridgesDir     string            `json:"bridges_dir,omitempty"`
	OutDir         string            `json:"out_dir"`
	BuildCmd       string            `json:"build_cmd"`
	Env            map[string]string `json:"env,omitempty"`
	Package        string            `json:"package,omitempty"`
	Version        string            `json:"version,omitempty"`
	DisableSeccomp bool              `json:"disable_seccomp,omitempty"`
}

// Result holds captured output from a Phase 2 build.
type Result struct {
	Stdout string
	Stderr string
}

// MaybeRunInit is a no-op on macOS (no Linux namespace re-exec helper).
func MaybeRunInit() {}

// UsernsRestrictionHint returns an empty string on macOS.
func UsernsRestrictionHint(error) string { return "" }

// Run is not yet implemented on macOS (Phase 3 will add native Darwin sandbox execution).
func Run(_ context.Context, _ Config) (*Result, error) {
	return nil, fmt.Errorf("bomtree sandbox: native macOS Phase 2 build execution is not implemented yet (Phase 3)")
}
