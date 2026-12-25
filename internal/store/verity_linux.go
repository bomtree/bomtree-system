//go:build linux

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// ErrVerityUnsupported indicates the underlying filesystem or kernel does not support fs-verity.
var ErrVerityUnsupported = errors.New("fs-verity not supported on this filesystem")

const (
	fsIocGetFlags      = 0x80086601 // _IOR('f', 1, long)
	fsIocEnableVerity  = 0x40806685 // _IOW('f', 133, struct fsverity_enable_arg)
	fsVerityFlag       = 0x00100000 // FS_VERITY_FL
	fsVerityHashSHA256 = 1
)

// fsverityEnableArg matches Linux UAPI struct fsverity_enable_arg (128 bytes).
type fsverityEnableArg struct {
	Version       uint32
	HashAlgorithm uint32
	BlockSize     uint32
	SaltSize      uint32
	SaltPtr       uint64
	SigSize       uint32
	Reserved1     uint32
	SigPtr        uint64
	Reserved2     [11]uint64
}

// EnableFSVerity enables kernel-enforced SHA-256 fs-verity on the read-only file at path.
// Returns nil if already enabled (EEXIST). Returns ErrVerityUnsupported when the filesystem
// does not support fs-verity (ENOTTY, EOPNOTSUPP, EINVAL, EROFS).
func EnableFSVerity(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	arg := fsverityEnableArg{
		Version:       1,
		HashAlgorithm: fsVerityHashSHA256,
		BlockSize:     4096,
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), fsIocEnableVerity, uintptr(unsafe.Pointer(&arg)))
	if errno == 0 || errno == syscall.EEXIST {
		return nil
	}
	if errno == syscall.ENOTTY || errno == syscall.EOPNOTSUPP || errno == syscall.EINVAL || errno == syscall.EROFS {
		return fmt.Errorf("%w (%s: %v)", ErrVerityUnsupported, path, errno)
	}
	return fmt.Errorf("FS_IOC_ENABLE_VERITY %s: %v", path, errno)
}

// HasFSVerity reports whether path currently has the FS_VERITY_FL inode flag enabled.
func HasFSVerity(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()

	var flags uint64
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), fsIocGetFlags, uintptr(unsafe.Pointer(&flags)))
	if errno != 0 {
		if errno == syscall.ENOTTY || errno == syscall.EOPNOTSUPP {
			return false, fmt.Errorf("%w (%s: %v)", ErrVerityUnsupported, path, errno)
		}
		return false, fmt.Errorf("FS_IOC_GETFLAGS %s: %v", path, errno)
	}
	return (flags & fsVerityFlag) != 0, nil
}

// EnableFSVerityForManifests enables fs-verity on every unique regular-file object blob
// referenced by manifests (used on server/sealed profiles).
func EnableFSVerityForManifests(st *Store, manifests []*Manifest) (enabled, already, unsupported int, err error) {
	seen := make(map[string]bool)
	for _, m := range manifests {
		for _, e := range m.Entries {
			if e.Type != "reg" || seen[e.SHA256] {
				continue
			}
			seen[e.SHA256] = true
			p := st.ObjectPath(e.SHA256)
			has, hErr := HasFSVerity(p)
			if hErr != nil {
				if errors.Is(hErr, ErrVerityUnsupported) {
					unsupported++
					continue
				}
				return enabled, already, unsupported, hErr
			}
			if has {
				already++
				continue
			}
			if eErr := EnableFSVerity(p); eErr != nil {
				if errors.Is(eErr, ErrVerityUnsupported) {
					unsupported++
					continue
				}
				return enabled, already, unsupported, eErr
			}
			enabled++
		}
	}
	return enabled, already, unsupported, nil
}
