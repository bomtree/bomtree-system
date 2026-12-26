package bootstrap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/store"
)

// DarwinStage0Meta records the verified Xcode Command Line Tools Stage 0 anchor
// for native macOS arm64 builds at <store>/bootstrap/darwin-aarch64/base.json.
type DarwinStage0Meta struct {
	FormatVersion    int               `json:"format_version"`
	OS               string            `json:"os"`
	Arch             string            `json:"arch"`
	Stage            int               `json:"stage"`
	DeveloperDir     string            `json:"developer_dir"`
	SDKRoot          string            `json:"sdk_root"`
	SDKVersion       string            `json:"sdk_version,omitempty"`
	DeploymentTarget string            `json:"deployment_target"`
	Tools            map[string]string `json:"tools"`
	RecordedAt       string            `json:"recorded_at"`
}

var darwinRequiredTools = []string{"clang", "ld", "codesign", "install_name_tool"}

// RunDarwinStage0 validates Xcode Command Line Tools (xcode-select -p, SDKROOT,
// clang, ld, codesign, install_name_tool) and writes <store>/bootstrap/darwin-aarch64/base.json.
func RunDarwinStage0(ctx context.Context, storeDir string, progress io.Writer) (*DarwinStage0Meta, error) {
	if storeDir == "" {
		return nil, fmt.Errorf("bootstrap.RunDarwinStage0: storeDir is required")
	}
	logf := func(format string, args ...any) {
		if progress != nil {
			_, _ = fmt.Fprintf(progress, "[bootstrap-darwin] "+format+"\n", args...)
		}
	}

	devDirOut, err := exec.CommandContext(ctx, "/usr/bin/xcode-select", "-p").Output()
	if err != nil {
		return nil, fmt.Errorf("Xcode Command Line Tools not found (run 'xcode-select --install'): %w", err)
	}
	devDir := strings.TrimSpace(string(devDirOut))

	sdkOut, err := exec.CommandContext(ctx, "/usr/bin/xcrun", "--show-sdk-path").Output()
	if err != nil {
		return nil, fmt.Errorf("macOS SDK not found via xcrun (run 'xcode-select --install'): %w", err)
	}
	sdkRoot := strings.TrimSpace(string(sdkOut))

	sdkVer := ""
	if verOut, err := exec.CommandContext(ctx, "/usr/bin/xcrun", "--show-sdk-version").Output(); err == nil {
		sdkVer = strings.TrimSpace(string(verOut))
	}

	tools := make(map[string]string, len(darwinRequiredTools))
	for _, tool := range darwinRequiredTools {
		out, err := exec.CommandContext(ctx, "/usr/bin/xcrun", "-f", tool).Output()
		if err != nil {
			return nil, fmt.Errorf("required Xcode CLT tool %q not found (run 'xcode-select --install'): %w", tool, err)
		}
		tools[tool] = strings.TrimSpace(string(out))
	}

	meta := &DarwinStage0Meta{
		FormatVersion:    store.FormatVersion,
		OS:               "darwin",
		Arch:             "aarch64",
		Stage:            0,
		DeveloperDir:     devDir,
		SDKRoot:          sdkRoot,
		SDKVersion:       sdkVer,
		DeploymentTarget: "14.0",
		Tools:            tools,
		RecordedAt:       time.Now().UTC().Format(time.RFC3339),
	}

	if err := WriteDarwinStage0Meta(storeDir, meta); err != nil {
		return nil, err
	}
	logf("recorded Stage 0 anchor (SDK %s, MACOSX_DEPLOYMENT_TARGET=%s) in %s",
		meta.SDKVersion, meta.DeploymentTarget, DarwinStage0MetaPath(storeDir))
	return meta, nil
}

// DarwinStage0MetaPath returns <store>/bootstrap/darwin-aarch64/base.json.
func DarwinStage0MetaPath(storeDir string) string {
	return filepath.Join(storeDir, "bootstrap", "darwin-aarch64", "base.json")
}

// WriteDarwinStage0Meta atomically writes Darwin Stage 0 metadata to base.json.
func WriteDarwinStage0Meta(storeDir string, meta *DarwinStage0Meta) error {
	p := DarwinStage0MetaPath(storeDir)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ReadDarwinStage0Meta reads <store>/bootstrap/darwin-aarch64/base.json.
func ReadDarwinStage0Meta(storeDir string) (*DarwinStage0Meta, error) {
	raw, err := os.ReadFile(DarwinStage0MetaPath(storeDir))
	if err != nil {
		return nil, err
	}
	var meta DarwinStage0Meta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}
