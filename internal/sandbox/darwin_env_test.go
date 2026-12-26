package sandbox

import (
	"reflect"
	"strings"
	"testing"
)

func TestBuildDarwinEnvAndExecCommand(t *testing.T) {
	cfg := Config{
		WorkDir:        "/tmp/bt/work",
		UsrDir:         "/tmp/bt/usr",
		WrappersUsrDir: "/tmp/bt/wrappers",
		SrcMainDir:     "/tmp/bt/src",
		OutDir:         "/tmp/bt/out",
		Env:            map[string]string{"FOO": "bar"},
	}
	envList := buildDarwinEnv(cfg, "/tmp/bt/tmp", "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk")
	env := make(map[string]string, len(envList))
	for _, kv := range envList {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", kv)
		}
		env[k] = v
	}

	if env["MACOSX_DEPLOYMENT_TARGET"] != "14.0" {
		t.Fatalf("MACOSX_DEPLOYMENT_TARGET = %q, want 14.0", env["MACOSX_DEPLOYMENT_TARGET"])
	}
	if env["SOURCE_DATE_EPOCH"] != "0" || env["ZERO_AR_DATE"] != "1" || env["TZ"] != "UTC" || env["LC_ALL"] != "C.UTF-8" {
		t.Fatalf("missing determinism env vars: %v", env)
	}
	if env["SDKROOT"] != "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk" {
		t.Fatalf("SDKROOT = %q", env["SDKROOT"])
	}
	if env["HOME"] != "/tmp/bt/work" || env["TMPDIR"] != "/tmp/bt/tmp" || env["FOO"] != "bar" {
		t.Fatalf("unexpected build dirs/extra env: %v", env)
	}
	if env["SRC_EXTRA"] != "/tmp/bt/tmp/src_extra" {
		t.Fatalf("SRC_EXTRA = %q, want /tmp/bt/tmp/src_extra", env["SRC_EXTRA"])
	}
	if strings.Contains(env["PATH"], "homebrew") || strings.Contains(env["PATH"], "/usr/local") {
		t.Fatalf("Darwin build PATH must not leak Homebrew/usr/local: %q", env["PATH"])
	}
	if env["PATH"] != "/tmp/bt/wrappers/lib/bomtree-wrappers/bin:/tmp/bt/usr/bin:/usr/bin:/bin" {
		t.Fatalf("PATH = %q", env["PATH"])
	}

	exe, args, used := buildDarwinExecCommand("/usr/bin/sandbox-exec", "echo hi")
	if !used || exe != "/usr/bin/sandbox-exec" {
		t.Fatalf("expected sandbox-exec wrapper, got (%q, %v)", exe, used)
	}
	wantArgs := []string{"-p", DarwinSandboxProfile, "/bin/sh", "-eu", "-c", "echo hi"}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("args = %v, want %v", args, wantArgs)
	}

	exe2, args2, used2 := buildDarwinExecCommand("", "echo hi")
	if used2 || exe2 != "/bin/sh" || !reflect.DeepEqual(args2, []string{"-eu", "-c", "echo hi"}) {
		t.Fatalf("unexpected fallback exec: (%q, %v, %v)", exe2, args2, used2)
	}

	mapped := mapDarwinWrapperLibDirs("/tmp/bt/usr", []string{"/usr/lib/bomtree/zlib-aaa", "/custom/lib"})
	wantMapped := []string{"/tmp/bt/usr/lib/bomtree/zlib-aaa", "/custom/lib"}
	if !reflect.DeepEqual(mapped, wantMapped) {
		t.Fatalf("mapDarwinWrapperLibDirs = %v, want %v", mapped, wantMapped)
	}
}
