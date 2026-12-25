package eval

import (
	"fmt"
	"runtime"
	"strings"
)

// Platform describes a build host or target platform passed into Starlark evaluation context.
type Platform struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Triplet string `json:"triplet"`
	CC      string `json:"cc"`
}

// HostPlatform returns the Platform corresponding to the current machine.
func HostPlatform() Platform {
	arch := runtime.GOARCH
	p, err := ParseArch(arch)
	if err != nil {
		return Platform{
			OS:      runtime.GOOS,
			Arch:    arch,
			Triplet: arch + "-linux-gnu",
			CC:      arch + "-linux-gnu-gcc",
		}
	}
	return p
}

// ParseArch parses an architecture identifier ("x86_64"/"amd64" or "aarch64"/"arm64").
func ParseArch(arch string) (Platform, error) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "x86_64", "amd64":
		return Platform{
			OS:      "linux",
			Arch:    "x86_64",
			Triplet: "x86_64-linux-gnu",
			CC:      "x86_64-linux-gnu-gcc",
		}, nil
	case "aarch64", "arm64":
		return Platform{
			OS:      "linux",
			Arch:    "aarch64",
			Triplet: "aarch64-linux-gnu",
			CC:      "aarch64-linux-gnu-gcc",
		}, nil
	default:
		return Platform{}, fmt.Errorf("unsupported architecture %q (supported: x86_64, aarch64)", arch)
	}
}
