//go:build !linux

package daemon

// NotifySystemd is a no-op on non-Linux platforms.
func NotifySystemd(_ string) error {
	return nil
}
