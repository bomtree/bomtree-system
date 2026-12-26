package bootstrap

import (
	"reflect"
	"testing"

	"github.com/bomtree/bomtree-system/internal/store"
)

func TestDarwinStage0MetaRoundTrip(t *testing.T) {
	storeDir := t.TempDir()
	want := &DarwinStage0Meta{
		FormatVersion:    store.FormatVersion,
		OS:               "darwin",
		Arch:             "aarch64",
		Stage:            0,
		DeveloperDir:     "/Library/Developer/CommandLineTools",
		SDKRoot:          "/Library/Developer/CommandLineTools/SDKs/MacOSX14.5.sdk",
		SDKVersion:       "14.5",
		DeploymentTarget: "14.0",
		Tools: map[string]string{
			"clang":             "/Library/Developer/CommandLineTools/usr/bin/clang",
			"ld":                "/Library/Developer/CommandLineTools/usr/bin/ld",
			"codesign":          "/usr/bin/codesign",
			"install_name_tool": "/Library/Developer/CommandLineTools/usr/bin/install_name_tool",
		},
		RecordedAt: "2026-12-26T00:00:00Z",
	}

	if err := WriteDarwinStage0Meta(storeDir, want); err != nil {
		t.Fatalf("WriteDarwinStage0Meta: %v", err)
	}
	got, err := ReadDarwinStage0Meta(storeDir)
	if err != nil {
		t.Fatalf("ReadDarwinStage0Meta: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}
