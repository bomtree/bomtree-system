//go:build !linux

package store

import "errors"

// ErrVerityUnsupported indicates the underlying filesystem or kernel does not support fs-verity.
var ErrVerityUnsupported = errors.New("fs-verity not supported on this platform")

// EnableFSVerity returns ErrVerityUnsupported on non-Linux platforms.
func EnableFSVerity(string) error {
	return ErrVerityUnsupported
}

// HasFSVerity returns ErrVerityUnsupported on non-Linux platforms.
func HasFSVerity(string) (bool, error) {
	return false, ErrVerityUnsupported
}

// EnableFSVerityForManifests reports every unique regular-file object blob as unsupported on non-Linux platforms.
func EnableFSVerityForManifests(_ *Store, manifests []*Manifest) (enabled, already, unsupported int, err error) {
	seen := make(map[string]bool)
	for _, m := range manifests {
		for _, e := range m.Entries {
			if e.Type != "reg" || seen[e.SHA256] {
				continue
			}
			seen[e.SHA256] = true
			unsupported++
		}
	}
	return 0, 0, unsupported, nil
}
