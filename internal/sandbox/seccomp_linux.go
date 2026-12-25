//go:build linux

package sandbox

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	auditArchX86_64  = 0xc000003e
	auditArchAArch64 = 0xc00000b7

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000

	bpfLD  = 0x00
	bpfJMP = 0x05
	bpfRET = 0x06
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJEQ = 0x10
	bpfK   = 0x00

	// offsetof(struct seccomp_data, nr) == 0
	// offsetof(struct seccomp_data, arch) == 4
	seccompDataOffsetNR   = 0
	seccompDataOffsetArch = 4
)

// installSeccompBaseline installs a minimal BPF seccomp filter that denies
// high-risk syscalls not needed during Phase 2 builds with EPERM.
func installSeccompBaseline() error {
	var expectedArch uint32
	switch runtime.GOARCH {
	case "amd64":
		expectedArch = auditArchX86_64
	case "arm64":
		expectedArch = auditArchAArch64
	default:
		return fmt.Errorf("seccomp baseline unsupported on GOARCH %q", runtime.GOARCH)
	}

	blocked := []uint32{
		unix.SYS_MOUNT,
		unix.SYS_UMOUNT2,
		unix.SYS_PIVOT_ROOT,
		unix.SYS_UNSHARE,
		unix.SYS_SETNS,
		unix.SYS_KEXEC_LOAD,
		unix.SYS_REBOOT,
		unix.SYS_SWAPON,
		unix.SYS_SWAPOFF,
		unix.SYS_INIT_MODULE,
		unix.SYS_FINIT_MODULE,
		unix.SYS_DELETE_MODULE,
		unix.SYS_PTRACE,
		unix.SYS_BPF,
		unix.SYS_PERF_EVENT_OPEN,
	}

	denyEPERM := uint32(seccompRetErrno | uint32(unix.EPERM))

	// Program layout:
	//   [0] LD arch
	//   [1] JEQ expectedArch -> [3], else [2]
	//   [2] RET denyEPERM
	//   [3] LD nr
	//   [4 .. 4+N-1] JEQ blocked[i] -> deny, else next
	//   [4+N] RET allow
	//   [4+N+1] RET denyEPERM
	prog := make([]unix.SockFilter, 0, len(blocked)+6)
	prog = append(prog,
		unix.SockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetArch},
		unix.SockFilter{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: expectedArch},
		unix.SockFilter{Code: bpfRET | bpfK, K: denyEPERM},
		unix.SockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetNR},
	)
	for i, nr := range blocked {
		// Next PC is 4+i+1; target deny instruction is at index 4+len(blocked)+1.
		jt := uint8(len(blocked) - i)
		prog = append(prog, unix.SockFilter{
			Code: bpfJMP | bpfJEQ | bpfK,
			Jt:   jt,
			Jf:   0,
			K:    nr,
		})
	}
	prog = append(prog,
		unix.SockFilter{Code: bpfRET | bpfK, K: seccompRetAllow},
		unix.SockFilter{Code: bpfRET | bpfK, K: denyEPERM},
	)

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	}
	_, _, errno := unix.Syscall(
		unix.SYS_PRCTL,
		unix.PR_SET_SECCOMP,
		unix.SECCOMP_MODE_FILTER,
		uintptr(unsafe.Pointer(&fprog)),
	)
	if errno != 0 {
		return fmt.Errorf("prctl(PR_SET_SECCOMP): %w", errno)
	}
	return nil
}
