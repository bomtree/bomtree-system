//go:build !linux

package generation

import "fmt"

// SoftRebootOptions configures staging /run/nextroot for systemd-soft-reboot.
type SoftRebootOptions struct {
	StoreDir string
	RunDir   string
	NextRoot string
	TargetID int
	DryRun   bool
}

// SoftRebootResult describes the prepared soft-reboot target.
type SoftRebootResult struct {
	GenerationID int    `json:"generation_id"`
	ClosureHash  string `json:"closure_hash"`
	CFSPath      string `json:"cfs_path"`
	CFSMount     string `json:"cfs_mount"`
	NextRoot     string `json:"next_root"`
	BootMode     string `json:"boot_mode"`
	DryRun       bool   `json:"dry_run,omitempty"`
}

// PrepareSoftReboot is only supported on Linux.
func PrepareSoftReboot(_ SoftRebootOptions) (*SoftRebootResult, error) {
	return nil, fmt.Errorf("soft-reboot preparation is only supported on Linux")
}

// CleanupStaleCFSMounts is a no-op on non-Linux platforms.
func CleanupStaleCFSMounts(_ string) ([]string, error) {
	return nil, nil
}
