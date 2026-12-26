//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	appArmorRestrictUsernsPath = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
	unprivilegedUsernsClonePath  = "/proc/sys/kernel/unprivileged_userns_clone"
)

// UsernsRestrictionHint inspects err and host sysctls, returning an actionable
// hint if unprivileged user namespaces appear blocked by AppArmor or sysctl.
func UsernsRestrictionHint(err error) string {
	exePath := "/usr/local/bin/bomtree"
	if p, e := os.Executable(); e == nil && p != "" {
		if resolved, re := filepath.EvalSymlinks(p); re == nil && resolved != "" {
			exePath = resolved
		} else {
			exePath = p
		}
	}
	return usernsRestrictionHint(err, exePath, os.ReadFile)
}

func usernsRestrictionHint(err error, exePath string, readFile func(string) ([]byte, error)) string {
	if !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EPERM) {
		return ""
	}
	if data, rerr := readFile(appArmorRestrictUsernsPath); rerr == nil && strings.TrimSpace(string(data)) == "1" {
		if exePath == "" {
			exePath = "/usr/local/bin/bomtree"
		}
		return fmt.Sprintf(`hint: AppArmor is restricting unprivileged user namespaces on this host (%s=1).
To allow only %s, install an AppArmor profile:
  sudo tee /etc/apparmor.d/bomtree >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bomtree %s flags=(unconfined) {
  userns,
}
EOF
  sudo apparmor_parser -r /etc/apparmor.d/bomtree
Or disable the restriction host-wide:
  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`,
			appArmorRestrictUsernsPath, exePath, exePath)
	}
	if data, rerr := readFile(unprivilegedUsernsClonePath); rerr == nil && strings.TrimSpace(string(data)) == "0" {
		return fmt.Sprintf(
			"hint: unprivileged user namespaces are disabled (%s=0); enable them with:\n  sudo sysctl -w kernel.unprivileged_userns_clone=1",
			unprivilegedUsernsClonePath,
		)
	}
	return ""
}
