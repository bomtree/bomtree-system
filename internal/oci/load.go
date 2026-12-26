package oci

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// DetectRuntime selects the container runtime CLI binary (explicit flag,
// $BOMTREE_CONTAINER_RUNTIME, docker, or podman).
func DetectRuntime(explicit string) (string, error) {
	if bin := strings.TrimSpace(explicit); bin != "" {
		return bin, nil
	}
	if bin := strings.TrimSpace(os.Getenv("BOMTREE_CONTAINER_RUNTIME")); bin != "" {
		return bin, nil
	}
	for _, candidate := range []string{"docker", "podman"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no container runtime found (install docker or podman, pass --runtime, or use -o to export an archive)")
}

// LoadIntoDaemon streams an OCI/Docker archive into `<runtime> load` on stdin.
func LoadIntoDaemon(ctx context.Context, runtimeBin string, archive io.Reader, isMultiArch bool) (output string, resolvedRuntime string, err error) {
	bin, err := DetectRuntime(runtimeBin)
	if err != nil {
		return "", "", err
	}
	cmd := exec.CommandContext(ctx, bin, "load")
	cmd.Stdin = archive
	out, runErr := cmd.CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if runErr != nil {
		msg := fmt.Sprintf("%s load failed: %v", bin, runErr)
		if trimmed != "" {
			msg += ": " + trimmed
		}
		if isMultiArch {
			msg += " (hint: loading a multi-arch OCI index requires a containerd-backed Docker image store or Podman; otherwise export with -o <file>.tar or pass a single --target)"
		}
		return trimmed, bin, fmt.Errorf("%s", msg)
	}
	return trimmed, bin, nil
}
