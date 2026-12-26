package shell

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestBuildDarwinShellEnvAndCommand(t *testing.T) {
	usrDir := t.TempDir()
	certDir := filepath.Join(usrDir, "etc", "ssl", "certs")
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "ca-certificates.crt")
	if err := os.WriteFile(certPath, []byte("CA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := findClosureCACert(usrDir); got != certPath {
		t.Fatalf("findClosureCACert = %q, want %q", got, certPath)
	}

	cfg := LaunchConfig{
		UsrDir:  usrDir,
		HomeDir: "/Users/alice",
		User:    "alice",
		Term:    "xterm-256color",
		Env:     map[string]string{"MY_VAR": "1"},
	}
	envList := buildDarwinShellEnv(cfg, certPath)
	env := make(map[string]string, len(envList))
	for _, kv := range envList {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}

	wantPath := filepath.Join(usrDir, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin"
	if env["PATH"] != wantPath {
		t.Fatalf("PATH = %q, want %q", env["PATH"], wantPath)
	}
	if strings.Contains(env["PATH"], "homebrew") || strings.Contains(env["PATH"], "/usr/local") {
		t.Fatalf("PATH must hide /opt/homebrew and /usr/local: %q", env["PATH"])
	}
	if env["BOMTREE_ENV"] != usrDir || env["HOME"] != "/Users/alice" || env["SSL_CERT_FILE"] != certPath || env["MY_VAR"] != "1" {
		t.Fatalf("unexpected shell env: %v", env)
	}

	if got := resolveDarwinShellCommand(cfg, "/bin/bash"); !reflect.DeepEqual(got, []string{"/bin/bash"}) {
		t.Fatalf("resolveDarwinShellCommand host = %v", got)
	}
	if got := resolveDarwinShellCommand(cfg, ""); !reflect.DeepEqual(got, []string{"/bin/zsh"}) {
		t.Fatalf("resolveDarwinShellCommand default = %v", got)
	}
	cfg.Command = []string{"curl", "--version"}
	if got := resolveDarwinShellCommand(cfg, "/bin/bash"); !reflect.DeepEqual(got, []string{"curl", "--version"}) {
		t.Fatalf("resolveDarwinShellCommand explicit = %v", got)
	}
}
