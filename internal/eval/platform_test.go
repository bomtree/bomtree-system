package eval

import (
	"testing"
)

func TestParsePlatformAndOSHashSeparation(t *testing.T) {
	mac, err := ParsePlatform("darwin", "arm64")
	if err != nil {
		t.Fatalf("ParsePlatform(darwin, arm64): %v", err)
	}
	if mac.OS != "darwin" || mac.Arch != "aarch64" || mac.Triplet != "aarch64-apple-darwin" || mac.CC != "clang" {
		t.Fatalf("unexpected darwin platform: %+v", mac)
	}

	if _, err := ParsePlatform("darwin", "amd64"); err == nil {
		t.Fatalf("expected error for darwin/amd64 while targeting arm64 only")
	}

	lin, err := ParsePlatform("linux", "aarch64")
	if err != nil {
		t.Fatalf("ParsePlatform(linux, aarch64): %v", err)
	}

	idLin := MakeNodeID("https://example.com/repo", "abc", "curl", "8.0", nil, lin.OS, lin.Arch)
	idMac := MakeNodeID("https://example.com/repo", "abc", "curl", "8.0", nil, mac.OS, mac.Arch)
	if idLin == idMac {
		t.Fatalf("expected distinct NodeIDs for linux vs darwin, both %q", idLin)
	}

	nLin := &Node{
		ID:         idLin,
		Kind:       "binary",
		Package:    "curl",
		Version:    "8.0",
		HostOS:     lin.OS,
		HostArch:   lin.Arch,
		TargetOS:   lin.OS,
		TargetArch: lin.Arch,
	}
	nMac := &Node{
		ID:         idMac,
		Kind:       "binary",
		Package:    "curl",
		Version:    "8.0",
		HostOS:     mac.OS,
		HostArch:   mac.Arch,
		TargetOS:   mac.OS,
		TargetArch: mac.Arch,
	}
	if err := nLin.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if err := nMac.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if nLin.InputHash == nMac.InputHash {
		t.Fatalf("expected distinct input hashes for linux vs darwin, both %s", nLin.InputHash)
	}

	// Verify host_os / target_os are always hashed (even when empty).
	nEmpty := &Node{
		Kind:       "binary",
		Package:    "curl",
		Version:    "8.0",
		HostArch:   lin.Arch,
		TargetArch: lin.Arch,
	}
	if err := nEmpty.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if nEmpty.InputHash == nLin.InputHash {
		t.Fatalf("expected empty OS fields to hash differently from linux")
	}
}
