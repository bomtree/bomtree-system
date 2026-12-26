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
	p, err := ParsePlatform(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return Platform{
			OS:      runtime.GOOS,
			Arch:    runtime.GOARCH,
			Triplet: runtime.GOARCH + "-" + runtime.GOOS,
			CC:      "cc",
		}
	}
	return p
}

// ParsePlatform parses an OS ("linux" or "darwin") and architecture
// ("x86_64"/"amd64" or "aarch64"/"arm64") into a canonical Platform.
func ParsePlatform(osName, arch string) (Platform, error) {
	normOS := strings.ToLower(strings.TrimSpace(osName))
	normArch := strings.ToLower(strings.TrimSpace(arch))
	switch normArch {
	case "amd64":
		normArch = "x86_64"
	case "arm64":
		normArch = "aarch64"
	}

	switch normOS {
	case "linux":
		switch normArch {
		case "x86_64":
			return Platform{
				OS:      "linux",
				Arch:    "x86_64",
				Triplet: "x86_64-linux-gnu",
				CC:      "x86_64-linux-gnu-gcc",
			}, nil
		case "aarch64":
			return Platform{
				OS:      "linux",
				Arch:    "aarch64",
				Triplet: "aarch64-linux-gnu",
				CC:      "aarch64-linux-gnu-gcc",
			}, nil
		}
	case "darwin":
		if normArch == "aarch64" {
			return Platform{
				OS:      "darwin",
				Arch:    "aarch64",
				Triplet: "aarch64-apple-darwin",
				CC:      "clang",
			}, nil
		}
		return Platform{}, fmt.Errorf("unsupported macOS architecture %q (supported: aarch64/arm64)", arch)
	default:
		return Platform{}, fmt.Errorf("unsupported OS %q (supported: linux, darwin)", osName)
	}
	return Platform{}, fmt.Errorf("unsupported architecture %q (supported: x86_64, aarch64)", arch)
}

// ParseArch parses a Linux architecture identifier ("x86_64"/"amd64" or "aarch64"/"arm64").
func ParseArch(arch string) (Platform, error) {
	return ParsePlatform("linux", arch)
}
