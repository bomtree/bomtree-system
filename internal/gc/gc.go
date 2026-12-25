//go:build linux

package gc

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/store"
)

// RootRecord declares a persistent or ephemeral GC root keeping closures,
// manifests, realisations, and repo commits alive.
type RootRecord struct {
	Name         string    `json:"name"`
	Kind         string    `json:"kind"` // "generation", "pin", "active-mount", "active-build"
	PID          int       `json:"pid,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	Closures     []string  `json:"closures,omitempty"`      // sha256:<closure-hash> or <hex>
	PkgHashes    []string  `json:"pkg_hashes,omitempty"`    // sha256:<output-hash>
	SrcHashes    []string  `json:"src_hashes,omitempty"`    // sha256:<src-hash>
	Realisations []string  `json:"realisations,omitempty"`  // sha256:<input-hash>
	RepoCommits  []string  `json:"repo_commits,omitempty"`  // "<repoID>/<commitSHA>"
}

// Options configures a mark-and-sweep garbage collection run.
type Options struct {
	StoreDir    string
	RunDir      string
	GracePeriod time.Duration
	DryRun      bool
}

// Report summarizes what GC retained and reclaimed.
type Report struct {
	LiveRoots           int   `json:"live_roots"`
	StaleMountsRemoved  int   `json:"stale_mounts_removed"`
	KeptBlobs           int   `json:"kept_blobs"`
	RemovedBlobs        int   `json:"removed_blobs"`
	RemovedPkg          int   `json:"removed_pkg"`
	RemovedSrc          int   `json:"removed_src"`
	RemovedRealisations int   `json:"removed_realisations"`
	RemovedEnvs         int   `json:"removed_envs"`
	RemovedRepos        int   `json:"removed_repos"`
	FreedBytes          int64 `json:"freed_bytes"`
	DryRun              bool  `json:"dry_run"`
}

func lockFile(storeDir string, exclusive bool) (func(), error) {
	if err := os.MkdirAll(storeDir, 0o755); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(storeDir, "gc.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if err := unix.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}, nil
}

// LockShared acquires a shared GC lock (used when registering roots or active mounts).
func LockShared(storeDir string) (func(), error) {
	return lockFile(storeDir, false)
}

// LockExclusive acquires an exclusive GC lock (used during mark-and-sweep).
func LockExclusive(storeDir string) (func(), error) {
	return lockFile(storeDir, true)
}

// RegisterPin writes a persistent GC root record under <storeDir>/gc-roots/<safe-name>.json.
func RegisterPin(storeDir string, rec RootRecord) (string, error) {
	unlock, err := LockShared(storeDir)
	if err != nil {
		return "", err
	}
	defer unlock()

	if rec.Kind == "" {
		rec.Kind = "pin"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	dir := filepath.Join(storeDir, "gc-roots")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, store.SafeName(rec.Name)+".json")
	if err := writeJSONAtomic(dst, rec); err != nil {
		return "", err
	}
	return dst, nil
}

// RemovePin removes a persistent GC root record by name.
func RemovePin(storeDir, name string) error {
	p := filepath.Join(storeDir, "gc-roots", store.SafeName(name)+".json")
	err := os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RegisterActiveMount registers an ephemeral active-mount GC root tied to rec.PID.
func RegisterActiveMount(storeDir, runDir string, rec RootRecord) (string, error) {
	unlock, err := LockShared(storeDir)
	if err != nil {
		return "", err
	}
	defer unlock()

	if rec.Kind == "" {
		rec.Kind = "active-mount"
	}
	if rec.PID == 0 {
		rec.PID = os.Getpid()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	dir := filepath.Join(runDir, "active-mounts")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(rnd[:])
	if rec.Name == "" {
		rec.Name = id
	}
	dst := filepath.Join(dir, fmt.Sprintf("%d-%s.json", rec.PID, id))
	if err := writeJSONAtomic(dst, rec); err != nil {
		return "", err
	}
	return dst, nil
}

// UnregisterActiveMount removes an active-mount GC root file.
func UnregisterActiveMount(path string) error {
	if path == "" {
		return nil
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Run executes mark-and-sweep garbage collection across generations, pins,
// active-mounts, and active-builds, holding an exclusive flock on <StoreDir>/gc.lock.
func Run(opts Options) (*Report, error) {
	if opts.StoreDir == "" {
		return nil, fmt.Errorf("gc: StoreDir is required")
	}
	unlock, err := LockExclusive(opts.StoreDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	now := time.Now()
	cutoff := now.Add(-opts.GracePeriod)
	rep := &Report{DryRun: opts.DryRun}

	liveClosures := make(map[string]struct{})
	livePkg := make(map[string]struct{})
	liveSrc := make(map[string]struct{})
	liveReal := make(map[string]struct{})
	liveRepos := make(map[string]struct{})
	liveBlobs := make(map[string]struct{})

	addRecord := func(rec RootRecord) {
		rep.LiveRoots++
		for _, c := range rec.Closures {
			liveClosures[store.TrimHashPrefix(c)] = struct{}{}
		}
		for _, h := range rec.PkgHashes {
			livePkg[store.TrimHashPrefix(h)] = struct{}{}
		}
		for _, h := range rec.SrcHashes {
			liveSrc[store.TrimHashPrefix(h)] = struct{}{}
		}
		for _, h := range rec.Realisations {
			liveReal[store.TrimHashPrefix(h)] = struct{}{}
		}
		for _, rc := range rec.RepoCommits {
			liveRepos[strings.Trim(rc, "/")] = struct{}{}
		}
	}

	// 1. Scan persistent roots (generations & gc-roots).
	for _, dir := range []string{
		filepath.Join(opts.StoreDir, "generations"),
		filepath.Join(opts.StoreDir, "gc-roots"),
	} {
		recs, _, err := readRootDir(dir, false, opts.DryRun)
		if err != nil {
			return nil, err
		}
		for _, rec := range recs {
			addRecord(rec)
		}
	}

	// 2. Scan ephemeral roots (active-mounts & active-builds), pruning dead PIDs.
	if opts.RunDir != "" {
		for _, sub := range []string{"active-mounts", "active-builds"} {
			recs, stale, err := readRootDir(filepath.Join(opts.RunDir, sub), true, opts.DryRun)
			if err != nil {
				return nil, err
			}
			rep.StaleMountsRemoved += stale
			for _, rec := range recs {
				addRecord(rec)
			}
		}
	}

	// 3. Expand live realisations into livePkg output hashes.
	realDir := filepath.Join(opts.StoreDir, "realisations")
	if entries, err := os.ReadDir(realDir); err == nil {
		for _, de := range entries {
			if !strings.HasSuffix(de.Name(), ".json") {
				continue
			}
			key := strings.TrimSuffix(de.Name(), ".json")
			if _, ok := liveReal[key]; !ok {
				continue
			}
			data, err := os.ReadFile(filepath.Join(realDir, de.Name()))
			if err != nil {
				continue
			}
			var r store.Realisation
			if json.Unmarshal(data, &r) == nil {
				for _, outHash := range r.Outputs {
					livePkg[store.TrimHashPrefix(outHash)] = struct{}{}
				}
			}
		}
	}

	// 4. Mark blobs from live pkg manifests.
	markFromManifestDir := func(dir string, liveSet map[string]struct{}) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, de := range entries {
			if !strings.HasSuffix(de.Name(), ".manifest") {
				continue
			}
			hashHex := extractLeadingHash(de.Name())
			if _, ok := liveSet[hashHex]; !ok {
				continue
			}
			m, err := store.ReadManifest(filepath.Join(dir, de.Name()))
			if err != nil {
				continue
			}
			for _, e := range m.Entries {
				if e.Type == "reg" && len(e.SHA256) == 64 {
					liveBlobs[strings.ToLower(e.SHA256)] = struct{}{}
				}
			}
		}
	}
	markFromManifestDir(filepath.Join(opts.StoreDir, "pkg"), livePkg)
	markFromManifestDir(filepath.Join(opts.StoreDir, "src"), liveSrc)

	// 5. Mark blobs directly referenced by live .cfs EROFS images via trusted.overlay.redirect.
	envDir := filepath.Join(opts.StoreDir, "env")
	if entries, err := os.ReadDir(envDir); err == nil {
		for _, de := range entries {
			if !strings.HasSuffix(de.Name(), ".cfs") {
				continue
			}
			hashHex := strings.TrimSuffix(de.Name(), ".cfs")
			if _, ok := liveClosures[hashHex]; !ok {
				continue
			}
			info, err := composefs.InspectEROFS(filepath.Join(envDir, de.Name()))
			if err != nil {
				continue
			}
			for _, ni := range info.Nodes {
				redir := ni.Xattrs["trusted.overlay.redirect"]
				if redir == "" {
					continue
				}
				// redirect format: "/<xx>/<sha256>"
				parts := strings.Split(strings.TrimPrefix(redir, "/"), "/")
				if len(parts) == 2 && len(parts[1]) == 64 {
					liveBlobs[strings.ToLower(parts[1])] = struct{}{}
				}
			}
		}
	}

	// Also mark blobs inside live .dir fallback closures (by reading pkg hashes wasn't required;
	// if a .dir exists, its regular files are hardlinked to objects/ or copied, so keep inodes safe).
	rep.KeptBlobs = len(liveBlobs)

	// Helper to check grace period using ctime (or mtime fallback).
	isFresh := func(info os.FileInfo) bool {
		if opts.GracePeriod <= 0 {
			return false
		}
		t := info.ModTime()
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			ct := time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
			if ct.After(t) {
				t = ct
			}
		}
		return t.After(cutoff)
	}

	// 6. Sweep unreachable env/ entries.
	if entries, err := os.ReadDir(envDir); err == nil {
		for _, de := range entries {
			name := de.Name()
			key := strings.TrimSuffix(strings.TrimSuffix(name, ".cfs"), ".dir")
			if _, ok := liveClosures[key]; ok {
				continue
			}
			full := filepath.Join(envDir, name)
			info, err := os.Lstat(full)
			if err != nil || isFresh(info) {
				continue
			}
			sz := pathSize(full)
			if !opts.DryRun {
				_ = os.RemoveAll(full)
			}
			rep.RemovedEnvs++
			rep.FreedBytes += sz
		}
	}

	// 7. Sweep unreachable realisations/.
	if entries, err := os.ReadDir(realDir); err == nil {
		for _, de := range entries {
			if !strings.HasSuffix(de.Name(), ".json") {
				continue
			}
			key := strings.TrimSuffix(de.Name(), ".json")
			if _, ok := liveReal[key]; ok {
				continue
			}
			full := filepath.Join(realDir, de.Name())
			info, err := os.Lstat(full)
			if err != nil || isFresh(info) {
				continue
			}
			if !opts.DryRun {
				_ = os.Remove(full)
			}
			rep.RemovedRealisations++
			rep.FreedBytes += info.Size()
		}
	}

	// 8. Sweep unreachable pkg/ and src/ manifests.
	sweepManifests := func(dir string, liveSet map[string]struct{}, counter *int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, de := range entries {
			if !strings.HasSuffix(de.Name(), ".manifest") {
				continue
			}
			key := extractLeadingHash(de.Name())
			if _, ok := liveSet[key]; ok {
				continue
			}
			full := filepath.Join(dir, de.Name())
			info, err := os.Lstat(full)
			if err != nil || isFresh(info) {
				continue
			}
			if !opts.DryRun {
				_ = os.Remove(full)
			}
			*counter++
			rep.FreedBytes += info.Size()
		}
	}
	sweepManifests(filepath.Join(opts.StoreDir, "pkg"), livePkg, &rep.RemovedPkg)
	sweepManifests(filepath.Join(opts.StoreDir, "src"), liveSrc, &rep.RemovedSrc)

	// 9. Sweep unreachable cached repo commits (skipping _mirrors/).
	reposDir := filepath.Join(opts.StoreDir, "repos")
	if repoIDs, err := os.ReadDir(reposDir); err == nil {
		for _, rid := range repoIDs {
			if !rid.IsDir() || rid.Name() == "_mirrors" {
				continue
			}
			subDir := filepath.Join(reposDir, rid.Name())
			commits, err := os.ReadDir(subDir)
			if err != nil {
				continue
			}
			for _, c := range commits {
				key := rid.Name() + "/" + c.Name()
				if _, ok := liveRepos[key]; ok {
					continue
				}
				full := filepath.Join(subDir, c.Name())
				info, err := os.Lstat(full)
				if err != nil || isFresh(info) {
					continue
				}
				sz := pathSize(full)
				if !opts.DryRun {
					_ = os.RemoveAll(full)
				}
				rep.RemovedRepos++
				rep.FreedBytes += sz
			}
		}
	}

	// 10. Sweep unreferenced blobs in objects/00..ff.
	objectsDir := filepath.Join(opts.StoreDir, "objects")
	if shards, err := os.ReadDir(objectsDir); err == nil {
		for _, sh := range shards {
			if !sh.IsDir() {
				continue
			}
			shardPath := filepath.Join(objectsDir, sh.Name())
			objs, err := os.ReadDir(shardPath)
			if err != nil {
				continue
			}
			for _, o := range objs {
				name := strings.ToLower(o.Name())
				if _, ok := liveBlobs[name]; ok {
					continue
				}
				full := filepath.Join(shardPath, o.Name())
				info, err := os.Lstat(full)
				if err != nil || isFresh(info) {
					continue
				}
				if !opts.DryRun {
					_ = os.Remove(full)
				}
				rep.RemovedBlobs++
				rep.FreedBytes += info.Size()
			}
		}
	}

	return rep, nil
}

func readRootDir(dir string, checkPID, dryRun bool) ([]RootRecord, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	var live []RootRecord
	stale := 0
	for _, de := range entries {
		var p string
		if de.IsDir() {
			cand := filepath.Join(dir, de.Name(), "generation.json")
			if _, err := os.Stat(cand); err != nil {
				continue
			}
			p = cand
		} else if strings.HasSuffix(de.Name(), ".json") {
			p = filepath.Join(dir, de.Name())
		} else {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec RootRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			continue
		}
		if checkPID && rec.PID > 0 && !pidAlive(rec.PID) {
			stale++
			if !dryRun {
				_ = os.Remove(p)
			}
			continue
		}
		live = append(live, rec)
	}
	return live, stale, nil
}

func pidAlive(pid int) bool {
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func extractLeadingHash(filename string) string {
	hashHex, _, ok := strings.Cut(filename, "-")
	if ok && len(hashHex) == 64 {
		return strings.ToLower(hashHex)
	}
	return ""
}

func pathSize(p string) int64 {
	var total int64
	_ = filepath.Walk(p, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func writeJSONAtomic(dst string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".gcroot-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
