//go:build linux

package daemon

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bomtree/bomtree-system/internal/gc"
	"github.com/bomtree/bomtree-system/internal/store"
)

type activeMount struct {
	mountID     string
	closureHex  string
	uid         uint32
	pid         int
	gcRootFile  string
	usrPath     string
	kernelMount bool
}

type closureRef struct {
	count    int
	erofsDir string
	usrDir   string
	loopDev  string
}

// Server serves bomtreed requests over a Unix domain socket, authenticating callers
// via SO_PEERCRED and managing EROFS composefs mounts + active-mount GC roots.
type Server struct {
	StoreDir   string
	RunDir     string
	SocketPath string
	GroupName  string

	mu       sync.Mutex
	mounts   map[string]*activeMount
	closures map[string]*closureRef
}

// NewServer constructs a bomtreed Server.
func NewServer(storeDir, runDir, socketPath, groupName string) *Server {
	if storeDir == "" {
		storeDir = DefaultStoreDir
	}
	if runDir == "" {
		runDir = DefaultRunDir
	}
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	return &Server{
		StoreDir:   storeDir,
		RunDir:     runDir,
		SocketPath: socketPath,
		GroupName:  groupName,
		mounts:     make(map[string]*activeMount),
		closures:   make(map[string]*closureRef),
	}
}

// KernelEROFSAvailable reports whether this process can mount kernel EROFS composefs images.
func KernelEROFSAvailable() bool {
	if os.Geteuid() != 0 {
		return false
	}
	data, err := os.ReadFile("/proc/filesystems")
	if err != nil {
		return false
	}
	s := string(data)
	return strings.Contains(s, "\terofs") && strings.Contains(s, "\toverlay")
}

// ListenAndServe binds the Unix socket, configures permissions/group ownership,
// and serves requests until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.SocketPath), 0o755); err != nil {
		return err
	}
	activeMountsDir := filepath.Join(s.RunDir, "active-mounts")
	if err := os.MkdirAll(activeMountsDir, 0o755); err != nil {
		return err
	}
	_ = os.Remove(s.SocketPath)

	ln, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.SocketPath, err)
	}
	if err := os.Chmod(s.SocketPath, 0o660); err != nil {
		_ = ln.Close()
		return err
	}
	if s.GroupName != "" && os.Geteuid() == 0 {
		if grp, err := user.LookupGroup(s.GroupName); err == nil {
			if gid, err := strconv.Atoi(grp.Gid); err == nil {
				_ = os.Chown(s.SocketPath, 0, gid)
				_ = os.Chown(activeMountsDir, 0, gid)
				_ = os.Chmod(activeMountsDir, os.ModeSetgid|0o775)
			}
		}
	}

	_ = NotifySystemd("READY=1")

	go func() {
		<-ctx.Done()
		_ = NotifySystemd("STOPPING=1")
		_ = ln.Close()
		_ = os.Remove(s.SocketPath)
	}()

	defer s.cleanupAllMounts()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	ucred, err := peerCred(conn)
	if err != nil {
		writeResp(conn, Response{OK: false, Error: fmt.Sprintf("peercred: %v", err)})
		return
	}

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var req Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			writeResp(conn, Response{OK: false, Error: fmt.Sprintf("invalid request: %v", err)})
			continue
		}
		resp := s.dispatch(req, ucred)
		writeResp(conn, resp)
	}
}

func (s *Server) dispatch(req Request, ucred *unix.Ucred) Response {
	switch req.Action {
	case "ping":
		return Response{
			OK:          true,
			Version:     ProtocolVersion,
			StoreDir:    s.StoreDir,
			KernelEROFS: KernelEROFSAvailable(),
		}
	case "prepare_mount":
		return s.handlePrepareMount(req, ucred)
	case "release_mount":
		return s.handleReleaseMount(req, ucred)
	case "gc":
		grace := time.Duration(req.GraceSeconds) * time.Second
		rep, err := gc.Run(gc.Options{
			StoreDir:    s.StoreDir,
			RunDir:      s.RunDir,
			GracePeriod: grace,
			DryRun:      req.DryRun,
		})
		if err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		return Response{OK: true, GCReport: rep}
	default:
		return Response{OK: false, Error: fmt.Sprintf("unknown action %q", req.Action)}
	}
}

func validateClosureHex(raw string) (string, error) {
	h := store.TrimHashPrefix(raw)
	if len(h) != 64 {
		return "", fmt.Errorf("invalid closure hash %q: expected 64 hex chars", raw)
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", fmt.Errorf("invalid closure hash %q: %w", raw, err)
	}
	return h, nil
}

func (s *Server) handlePrepareMount(req Request, ucred *unix.Ucred) Response {
	closureHex, err := validateClosureHex(req.ClosureHash)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}

	cfsPath := filepath.Join(s.StoreDir, "env", closureHex+".cfs")
	dirFallback := filepath.Join(s.StoreDir, "env", closureHex+".dir")

	if _, err := os.Stat(cfsPath); err != nil {
		return Response{OK: false, Error: fmt.Sprintf("closure image not found: %s", cfsPath)}
	}

	pid := int(ucred.Pid)
	gcRootFile, err := gc.RegisterActiveMount(s.StoreDir, s.RunDir, gc.RootRecord{
		Name:     "daemon-" + closureHex,
		Kind:     "active-mount",
		PID:      pid,
		Closures: []string{closureHex},
	})
	if err != nil {
		return Response{OK: false, Error: fmt.Sprintf("register GC root: %v", err)}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	kernelMount := false
	usrPath := dirFallback
	if KernelEROFSAvailable() {
		mp, err := s.ensureKernelMountLocked(closureHex, cfsPath)
		if err != nil {
			_ = gc.UnregisterActiveMount(gcRootFile)
			return Response{OK: false, Error: fmt.Sprintf("kernel composefs mount failed: %v", err)}
		}
		usrPath = mp
		kernelMount = true
	}

	mountID := filepath.Base(gcRootFile)
	s.mounts[mountID] = &activeMount{
		mountID:     mountID,
		closureHex:  closureHex,
		uid:         ucred.Uid,
		pid:         pid,
		gcRootFile:  gcRootFile,
		usrPath:     usrPath,
		kernelMount: kernelMount,
	}

	return Response{
		OK:           true,
		MountID:      mountID,
		UsrMountPath: usrPath,
		KernelEROFS:  kernelMount,
	}
}

func (s *Server) handleReleaseMount(req Request, ucred *unix.Ucred) Response {
	if req.MountID == "" {
		return Response{OK: false, Error: "mount_id is required"}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	m, ok := s.mounts[req.MountID]
	if !ok {
		return Response{OK: false, Error: fmt.Sprintf("unknown mount_id %q", req.MountID)}
	}
	if ucred.Uid != 0 && ucred.Uid != m.uid {
		return Response{OK: false, Error: "permission denied: caller does not own mount"}
	}

	_ = gc.UnregisterActiveMount(m.gcRootFile)
	delete(s.mounts, req.MountID)

	if m.kernelMount {
		s.releaseKernelMountLocked(m.closureHex)
	}
	return Response{OK: true, MountID: req.MountID}
}

func (s *Server) ensureKernelMountLocked(closureHex, cfsPath string) (string, error) {
	if cr, ok := s.closures[closureHex]; ok {
		cr.count++
		return cr.usrDir, nil
	}

	base := filepath.Join(s.RunDir, "mounts", closureHex)
	erofsDir := filepath.Join(base, "erofs")
	usrDir := filepath.Join(base, "usr")
	if err := os.MkdirAll(erofsDir, 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(usrDir, 0o755); err != nil {
		return "", err
	}

	// Loop-mount EROFS metadata image read-only with nosuid.
	out, err := exec.Command("mount", "-t", "erofs", "-o", "loop,ro,nosuid", cfsPath, erofsDir).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("mount erofs: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// Stack overlayfs metadata over /bomtree/objects/ backing store with MS_NOSUID
	// so setuid binaries only apply on the host OS /usr, never inside dev shells.
	// Prefer Linux 6.6+ data-only lowerdir (::) so object shards stay hidden.
	objectsDir := filepath.Join(s.StoreDir, "objects")
	mountFlags := uintptr(unix.MS_RDONLY | unix.MS_NOSUID)
	optsDataOnly := fmt.Sprintf("ro,metacopy=on,redirect_dir=on,lowerdir=%s::%s", erofsDir, objectsDir)
	if err := unix.Mount("overlay", usrDir, "overlay", mountFlags, optsDataOnly); err != nil {
		optsFallback := fmt.Sprintf("ro,metacopy=on,redirect_dir=on,lowerdir=%s:%s", erofsDir, objectsDir)
		if err2 := unix.Mount("overlay", usrDir, "overlay", mountFlags, optsFallback); err2 != nil {
			_ = unix.Unmount(erofsDir, unix.MNT_DETACH)
			return "", fmt.Errorf("mount composefs overlay (%s): %w", optsFallback, err2)
		}
	}

	s.closures[closureHex] = &closureRef{
		count:    1,
		erofsDir: erofsDir,
		usrDir:   usrDir,
	}
	return usrDir, nil
}

func (s *Server) cleanupAllMounts() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, m := range s.mounts {
		_ = gc.UnregisterActiveMount(m.gcRootFile)
		delete(s.mounts, id)
	}
	for hexKey, cr := range s.closures {
		_ = unix.Unmount(cr.usrDir, unix.MNT_DETACH)
		_ = unix.Unmount(cr.erofsDir, unix.MNT_DETACH)
		_ = os.RemoveAll(filepath.Dir(cr.usrDir))
		delete(s.closures, hexKey)
	}
}

func (s *Server) releaseKernelMountLocked(closureHex string) {
	cr, ok := s.closures[closureHex]
	if !ok {
		return
	}
	cr.count--
	if cr.count > 0 {
		return
	}
	_ = unix.Unmount(cr.usrDir, unix.MNT_DETACH)
	_ = unix.Unmount(cr.erofsDir, unix.MNT_DETACH)
	_ = os.RemoveAll(filepath.Dir(cr.usrDir))
	delete(s.closures, closureHex)
}

func peerCred(conn net.Conn) (*unix.Ucred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, fmt.Errorf("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var ucred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return ucred, credErr
}

func writeResp(conn net.Conn, r Response) {
	data, _ := json.Marshal(r)
	data = append(data, '\n')
	_, _ = conn.Write(data)
}
