package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/gc"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/store"
)

// GraphOptions configures a full-repository Stage 0 -> Stage 3 self-hosting bootstrap.
type GraphOptions struct {
	StoreDir       string
	WorkDir        string
	RepoURL        string // default: repo.DefaultBomtreeRepoURL
	RepoRev        string // git tag/commit/prefix (or pinned commit)
	RepoAlias      string // default: "bomtree"
	Arch           string // "x86_64" or "aarch64"
	MaxStage       Stage  // defaults to Stage3Verify
	StagesFile     string // optional path to bootstrap/stages.bt
	StagePackages  [4][]string
	SigningKey     *store.Signer
	BuilderID      string
	KeyID          string
	RemoteCache    *cache.Client
	TrustPolicy    *cache.TrustPolicy
	DisableSeccomp bool
	Progress       io.Writer // optional progress logger
	// HostSeedFallbackStage123 is false in strict self-hosting; tests using host gcc may stay false with static seeds.
}

// RunGraph evaluates Starlark package recipes from a real Bomtree repository across
// Stage 0 (host seed) -> Stage 1 (initial native) -> Stage 2 (self-hosted) -> Stage 3
// (bit-identical verification), asserting output_hash(Stage 2) == output_hash(Stage 3)
// before committing (and optionally PQ-signing) Stage 2/3 artifacts into opts.StoreDir.
func RunGraph(ctx context.Context, opts GraphOptions) (*Report, error) {
	start := time.Now()
	logf := func(format string, args ...any) {
		if opts.Progress != nil {
			_, _ = fmt.Fprintf(opts.Progress, "[bootstrap] "+format+"\n", args...)
		}
	}
	if opts.StoreDir == "" {
		return nil, fmt.Errorf("bootstrap.RunGraph: StoreDir is required")
	}
	arch := opts.Arch
	if arch == "" {
		arch = "x86_64"
	}
	maxStage := opts.MaxStage
	if maxStage < Stage0HostSeed || maxStage > Stage3Verify {
		maxStage = Stage3Verify
	}
	alias := opts.RepoAlias
	if alias == "" {
		alias = "bomtree"
	}
	repoURL := opts.RepoURL
	if repoURL == "" {
		repoURL = repo.DefaultBomtreeRepoURL
	}
	repoRev := opts.RepoRev
	if repoRev == "" {
		repoRev = repo.DefaultBomtreeRepoRev
	}

	stagePkgs := opts.StagePackages
	if len(stagePkgs[0]) == 0 {
		var cfg *StagesConfig
		var err error
		if opts.StagesFile != "" {
			cfg, err = LoadStagesConfig(opts.StagesFile)
			if err != nil {
				return nil, err
			}
		} else {
			cfg = DefaultStagesConfig()
		}
		ac, ok := cfg.Architectures[arch]
		if !ok {
			if opts.StagesFile != "" {
				return nil, fmt.Errorf("architecture %q not defined in %s", arch, opts.StagesFile)
			}
			return nil, fmt.Errorf("architecture %q not defined in built-in bootstrap defaults", arch)
		}
		stagePkgs = [4][]string{
			ac.Stage0Packages,
			ac.Stage1Packages,
			ac.Stage2Packages,
			ac.Stage3Packages,
		}
	}
	for s := Stage0HostSeed; s <= maxStage; s++ {
		if len(stagePkgs[s]) == 0 {
			return nil, fmt.Errorf("stage %d has no packages configured for arch %q", s, arch)
		}
	}

	workDir := opts.WorkDir
	cleanupWork := false
	if workDir == "" {
		var err error
		workDir, err = os.MkdirTemp("", "bomtree-boot-graph-*")
		if err != nil {
			return nil, err
		}
		cleanupWork = true
	}
	if cleanupWork {
		defer os.RemoveAll(workDir)
	}

	host := eval.HostPlatform()
	target, err := eval.ParseArch(arch)
	if err != nil {
		return nil, err
	}

	rep := &Report{Arch: arch}

	if opts.RemoteCache != nil && opts.TrustPolicy != nil && maxStage >= Stage1InitialNative {
		logf("checking remote binary cache for %s bootstrap base (%s@%s)", arch, alias, repoRev)
		cachedRep, pullErr := tryPullBase(ctx, opts, alias, repoURL, repoRev, arch, maxStage, stagePkgs[maxStage], workDir, host, target, logf)
		if pullErr == nil {
			cachedRep.DurationMs = time.Since(start).Milliseconds()
			return cachedRep, nil
		}
		if !errors.Is(pullErr, os.ErrNotExist) && !errors.Is(pullErr, store.ErrUntrustedSigner) {
			return rep, fmt.Errorf("remote cache bootstrap pull failed: %w", pullErr)
		}
		logf("remote cache skipped (%v); falling back to local bootstrap build", pullErr)
	}

	var prevUsrDir string
	var stageStores [4]*store.Store
	var stageResults [4]*StageResult

	for stg := Stage0HostSeed; stg <= maxStage; stg++ {
		stageStart := time.Now()
		logf("starting %s (%d root packages, allow_host_usr=%v)", stg, len(stagePkgs[stg]), stg == Stage0HostSeed)
		stageRoot := filepath.Join(workDir, stg.String())
		st := store.New(filepath.Join(stageRoot, "store"))
		if err := st.EnsureDirs(); err != nil {
			return nil, err
		}
		stageStores[stg] = st

		// Seed ONLY verified src/ manifests and source blobs from Stage 0 to avoid
		// re-downloading large upstream tarballs while keeping binary outputs 100% isolated.
		if stg > Stage0HostSeed && stageStores[Stage0HostSeed] != nil {
			if err := seedSourcesOnly(stageStores[Stage0HostSeed], st); err != nil {
				return rep, fmt.Errorf("%s seeding src cache: %w", stg, err)
			}
		}

		mgr := repo.NewManager(st.Root, map[string]string{alias: repoURL})
		pins := make(map[string]repo.ResolvedRepo)
		if repoRev != "" {
			rr, err := mgr.ResolveAndFetch(ctx, alias, repoRev, "")
			if err != nil {
				return rep, fmt.Errorf("%s resolving %s@%s: %w", stg, alias, repoRev, err)
			}
			rr.Alias = alias
			pins[alias] = rr
		}

		ev := eval.NewEvaluator(mgr, host, target, nil, pins)
		g, err := ev.EvalRefs(ctx, stagePkgs[stg])
		if err != nil {
			return rep, fmt.Errorf("%s eval: %w", stg, err)
		}

		bOpts := builder.Options{
			AllowHostUsr:   stg == Stage0HostSeed,
			ExtraUsrDir:    prevUsrDir,
			DisableSeccomp: opts.DisableSeccomp,
			OnProgress: func(ev builder.ProgressEvent) {
				if ev.Kind == "source" || ev.BinaryTotal == 0 {
					return
				}
				switch ev.Phase {
				case builder.PhaseFetching, builder.PhaseBuilding, builder.PhaseTesting:
					logf("%s [%d/%d] %s %s:%s...", stg, ev.BinaryIndex, ev.BinaryTotal, ev.Phase, ev.Package, ev.Version)
				case builder.PhaseDone:
					if ev.Status == builder.StatusBuilt || ev.Status == builder.StatusSubstituted || ev.Status == builder.StatusEarlyCutoff {
						logf("%s [%d/%d] %s %s:%s (%s)", stg, ev.BinaryIndex, ev.BinaryTotal, ev.Status, ev.Package, ev.Version, ev.Duration.Round(100*time.Millisecond))
					}
				}
			},
		}
		if stg == Stage0HostSeed {
			bOpts.HostProvidedPkgs = map[string]bool{"gcc": true, "glibc": true}
		}
		// Never substitute remote-cached binaries in Stage0HostSeed: Stage 0 executes
		// against host glibc (via HostProvidedPkgs), whereas cached Stage 1+ binaries
		// link against Bomtree's glibc and fail when host glibc is older (e.g. perl
		// POSIX.so needing GLIBC_2.42/2.43/2.44 on Ubuntu 24.04 glibc 2.39).
		if stg != Stage0HostSeed && opts.RemoteCache != nil && opts.TrustPolicy != nil {
			bOpts.RemoteCache = opts.RemoteCache
			bOpts.TrustPolicy = opts.TrustPolicy
			bOpts.PullSplits = []string{"out", "dev"}
		}
		b := builder.New(st, bOpts)
		bres, err := b.BuildGraph(ctx, g)
		if err != nil {
			return rep, fmt.Errorf("%s build: %w", stg, err)
		}

		sr := &StageResult{
			Stage:    stg,
			Name:     stg.String(),
			Arch:     arch,
			Packages: make(map[string]PackageOutput),
		}

		nextUsrDir := filepath.Join(stageRoot, "stage-usr")
		if err := os.MkdirAll(nextUsrDir, 0o755); err != nil {
			return rep, err
		}

		// Materialize busybox FIRST so full GNU utilities (coreutils, gawk, bash, make)
		// overwrite applet symlinks while busybox fills remaining POSIX build utilities.
		matOrder := make([]string, 0, len(bres.Order))
		var nonBusybox []string
		for _, id := range bres.Order {
			if bres.Nodes[id].Package == "busybox" {
				matOrder = append(matOrder, id)
			} else {
				nonBusybox = append(nonBusybox, id)
			}
		}
		matOrder = append(matOrder, nonBusybox...)

		for _, id := range matOrder {
			nr := bres.Nodes[id]
			if nr.Kind == "source" {
				continue
			}
			substituted := nr.Status == builder.StatusSubstituted
			mfs := make(map[string]*store.Manifest, len(nr.Outputs))
			for split, outHash := range nr.Outputs {
				if substituted && split != "out" && split != "dev" {
					continue
				}
				m, err := st.ReadPkgManifestByHash(outHash, split)
				if err != nil {
					return rep, fmt.Errorf("%s reading manifest %s (%s): %w", stg, nr.Package, split, err)
				}
				mfs[split] = m
				if split == "out" || split == "dev" {
					// Materialize built usr/ into nextUsrDir for Stage N+1.
					matRoot := filepath.Join(stageRoot, "mat-tmp")
					_ = os.RemoveAll(matRoot)
					if err := st.MaterializeManifest(m, matRoot); err != nil {
						return rep, err
					}
					depUsr := filepath.Join(matRoot, "usr")
					if info, statErr := os.Stat(depUsr); statErr == nil && info.IsDir() {
						if err := copyOverlayDir(depUsr, nextUsrDir); err != nil {
							return rep, err
						}
					}
					_ = os.RemoveAll(matRoot)
				}
			}
			sr.Packages[nr.Package] = PackageOutput{
				Package:     nr.Package,
				Version:     nr.Version,
				InputHash:   nr.InputHash,
				Substituted: substituted,
				Outputs:     nr.Outputs,
				Manifests:   mfs,
			}
			action := "built"
			if substituted {
				action = "substituted"
			}
			logf("  %s %s %s:%s out=%s", stg, action, nr.Package, nr.Version, nr.Outputs["out"])
		}

		stageResults[stg] = sr
		rep.Stages = append(rep.Stages, sr)
		prevUsrDir = nextUsrDir
		logf("finished %s in %s (%d packages)", stg, time.Since(stageStart).Round(time.Second), len(sr.Packages))
	}

	if maxStage == Stage3Verify {
		mismatches := VerifyBitIdentical(stageResults[Stage2SelfHosted], stageResults[Stage3Verify])
		rep.Mismatches = mismatches
		if len(mismatches) > 0 {
			rep.DurationMs = time.Since(start).Milliseconds()
			return rep, fmt.Errorf("bootstrap graph verification FAILED: %d mismatch(es) between stage2 and stage3", len(mismatches))
		}
		rep.Verified = true
	}

	if maxStage >= Stage1InitialNative {
		dstStore := store.New(opts.StoreDir)
		if err := dstStore.EnsureDirs(); err != nil {
			return rep, err
		}
		finalStage := stageResults[maxStage]
		srcStore := stageStores[maxStage]
		pkgOutMap := make(map[string]string, len(finalStage.Packages))
		var pinPkgHashes []string
		seenPinHash := make(map[string]bool)

		for _, pkg := range finalStage.Packages {
			for _, m := range pkg.Manifests {
				for _, e := range m.Entries {
					if e.Type != "reg" || dstStore.HasBlob(e.SHA256) {
						continue
					}
					f, err := os.Open(srcStore.ObjectPath(e.SHA256))
					if err != nil {
						return rep, err
					}
					_, _, putErr := dstStore.PutBlob(f)
					_ = f.Close()
					if putErr != nil {
						return rep, putErr
					}
				}
				if _, err := dstStore.WritePkgManifest(m); err != nil {
					return rep, err
				}
			}
			for split, h := range pkg.Outputs {
				if (split == "out" || split == "dev") && h != "" && !seenPinHash[h] {
					seenPinHash[h] = true
					pinPkgHashes = append(pinPkgHashes, h)
				}
			}
			if outHash, ok := pkg.Outputs["out"]; ok && outHash != "" {
				pkgOutMap[pkg.Package] = outHash
			}
			var real *store.Realisation
			if pkg.Substituted {
				if existing, rErr := srcStore.ReadRealisation(pkg.InputHash); rErr == nil {
					real = existing
				}
			}
			if real == nil {
				real = &store.Realisation{
					FormatVersion: store.FormatVersion,
					InputHash:     pkg.InputHash,
					Package:       pkg.Package,
					Version:       pkg.Version,
					TargetOS:      "linux",
					TargetArch:    arch,
					Outputs:       pkg.Outputs,
				}
				if !pkg.Substituted && opts.SigningKey != nil {
					builderID := opts.BuilderID
					if builderID == "" {
						builderID = "bootstrap-local"
					}
					keyID := opts.KeyID
					if keyID == "" {
						keyID = "bootstrap"
					}
					if err := store.SignRealisation(real, builderID, keyID, opts.SigningKey); err != nil {
						return rep, fmt.Errorf("signing verified bootstrap realisation: %w", err)
					}
					rep.Signed = true
				}
			}
			if err := dstStore.WriteRealisation(pkg.InputHash, real); err != nil {
				return rep, err
			}
			rep.Committed = append(rep.Committed, pkg.InputHash)
			if !pkg.Substituted {
				rep.Built = append(rep.Built, pkg.InputHash)
			}
		}
		sort.Strings(rep.Committed)
		sort.Strings(rep.Built)
		sort.Strings(pinPkgHashes)

		if err := persistBootstrapBase(dstStore, arch, int(maxStage), rep.Verified, false, prevUsrDir, pkgOutMap, rep.Committed, pinPkgHashes); err != nil {
			return rep, err
		}
	}

	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func persistBootstrapBase(
	dstStore *store.Store,
	arch string,
	stage int,
	verified bool,
	fromCache bool,
	stagedUsrDir string,
	pkgOutMap map[string]string,
	committed []string,
	pinPkgHashes []string,
) error {
	bootDir := dstStore.BootstrapDir(arch)
	if err := os.MkdirAll(bootDir, 0o755); err != nil {
		return fmt.Errorf("creating bootstrap dir %s: %w", bootDir, err)
	}
	dstUsr := dstStore.BootstrapUsrDir(arch)
	tmpUsr := fmt.Sprintf("%s.tmp-%d", dstUsr, os.Getpid())
	oldUsr := fmt.Sprintf("%s.old-%d", dstUsr, os.Getpid())
	_ = os.RemoveAll(tmpUsr)
	_ = os.RemoveAll(oldUsr)
	if err := os.MkdirAll(tmpUsr, 0o755); err != nil {
		return fmt.Errorf("creating temp bootstrap usr dir: %w", err)
	}
	if err := copyOverlayDir(stagedUsrDir, tmpUsr); err != nil {
		_ = os.RemoveAll(tmpUsr)
		return fmt.Errorf("persisting bootstrap usr tree: %w", err)
	}
	hadExisting := false
	if _, err := os.Stat(dstUsr); err == nil {
		if err := os.Rename(dstUsr, oldUsr); err != nil {
			_ = os.RemoveAll(tmpUsr)
			return fmt.Errorf("moving aside previous bootstrap usr tree: %w", err)
		}
		hadExisting = true
	}
	if err := os.Rename(tmpUsr, dstUsr); err != nil {
		if hadExisting {
			_ = os.Rename(oldUsr, dstUsr)
		}
		_ = os.RemoveAll(tmpUsr)
		return fmt.Errorf("activating bootstrap usr tree: %w", err)
	}
	if hadExisting {
		_ = os.RemoveAll(oldUsr)
	}

	// Record ordered interactive shell fallback hashes (bash + ncurses + glibc first, busybox last).
	var shellPkgs []string
	for _, name := range []string{"bash", "ncurses", "glibc", "busybox"} {
		if h, ok := pkgOutMap[name]; ok && h != "" {
			shellPkgs = append(shellPkgs, h)
		}
	}
	meta := &store.BootstrapBaseMeta{
		FormatVersion: store.FormatVersion,
		Arch:          arch,
		Stage:         stage,
		Verified:      verified,
		FromCache:     fromCache,
		Packages:      pkgOutMap,
		Realisations:  committed,
		ShellPackages: shellPkgs,
	}
	if err := dstStore.WriteBootstrapBase(arch, meta); err != nil {
		return fmt.Errorf("writing bootstrap metadata: %w", err)
	}
	if _, err := gc.RegisterPin(dstStore.Root, gc.RootRecord{
		Name:         "bootstrap-" + arch,
		Kind:         "pin",
		PkgHashes:    pinPkgHashes,
		Realisations: committed,
	}); err != nil {
		return fmt.Errorf("pinning bootstrap base for GC: %w", err)
	}
	return nil
}

func tryPullBase(
	ctx context.Context,
	opts GraphOptions,
	alias, repoURL, repoRev, arch string,
	stage Stage,
	refs []string,
	workDir string,
	host, target eval.Platform,
	logf func(string, ...any),
) (*Report, error) {
	dstStore := store.New(opts.StoreDir)
	if err := dstStore.EnsureDirs(); err != nil {
		return nil, err
	}

	mgr := repo.NewManager(dstStore.Root, map[string]string{alias: repoURL})
	pins := make(map[string]repo.ResolvedRepo)
	if repoRev != "" {
		rr, err := mgr.ResolveAndFetch(ctx, alias, repoRev, "")
		if err != nil {
			return nil, fmt.Errorf("resolving %s@%s: %w", alias, repoRev, err)
		}
		rr.Alias = alias
		pins[alias] = rr
	}

	ev := eval.NewEvaluator(mgr, host, target, nil, pins)
	g, err := ev.EvalRefs(ctx, refs)
	if err != nil {
		return nil, fmt.Errorf("eval: %w", err)
	}

	var nodeIDs []string
	for id, n := range g.Nodes {
		if n.Kind == "source" {
			continue
		}
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	// Pull busybox first when materializing stage-usr so full GNU utilities overwrite applets.
	var matOrder []string
	var nonBusybox []string
	for _, id := range nodeIDs {
		if g.Nodes[id].Package == "busybox" {
			matOrder = append(matOrder, id)
		} else {
			nonBusybox = append(nonBusybox, id)
		}
	}
	matOrder = append(matOrder, nonBusybox...)

	cacheStageRoot := filepath.Join(workDir, "cache-pull")
	cacheUsrDir := filepath.Join(cacheStageRoot, "stage-usr")
	if err := os.MkdirAll(cacheUsrDir, 0o755); err != nil {
		return nil, err
	}

	sr := &StageResult{
		Stage:    stage,
		Name:     "cache-pull",
		Arch:     arch,
		Packages: make(map[string]PackageOutput, len(matOrder)),
	}
	pkgOutMap := make(map[string]string, len(matOrder))
	var committed []string
	var pinPkgHashes []string
	seenPinHash := make(map[string]bool)

	for _, id := range matOrder {
		n := g.Nodes[id]
		r, stats, pullErr := opts.RemoteCache.PullRealisation(ctx, dstStore, n.InputHash, opts.TrustPolicy, "out", "dev")
		if pullErr != nil {
			if errors.Is(pullErr, os.ErrNotExist) {
				return nil, fmt.Errorf("%s:%s (%s): %w", n.Package, n.Version, n.InputHash, os.ErrNotExist)
			}
			return nil, fmt.Errorf("%s:%s (%s): %w", n.Package, n.Version, n.InputHash, pullErr)
		}

		mfs := make(map[string]*store.Manifest, 2)
		for split, outHash := range r.Outputs {
			if split != "out" && split != "dev" {
				continue
			}
			m, err := dstStore.ReadPkgManifestByHash(outHash, split)
			if err != nil {
				return nil, fmt.Errorf("reading pulled manifest %s (%s): %w", n.Package, split, err)
			}
			mfs[split] = m
			if outHash != "" && !seenPinHash[outHash] {
				seenPinHash[outHash] = true
				pinPkgHashes = append(pinPkgHashes, outHash)
			}
			matRoot := filepath.Join(cacheStageRoot, "mat-tmp")
			_ = os.RemoveAll(matRoot)
			if err := dstStore.MaterializeManifest(m, matRoot); err != nil {
				return nil, err
			}
			depUsr := filepath.Join(matRoot, "usr")
			if info, statErr := os.Stat(depUsr); statErr == nil && info.IsDir() {
				if err := copyOverlayDir(depUsr, cacheUsrDir); err != nil {
					return nil, err
				}
			}
			_ = os.RemoveAll(matRoot)
		}
		if outHash, ok := r.Outputs["out"]; ok && outHash != "" {
			pkgOutMap[n.Package] = outHash
		}
		committed = append(committed, r.InputHash)
		sr.Packages[n.Package] = PackageOutput{
			Package:   n.Package,
			Version:   n.Version,
			InputHash: r.InputHash,
			Outputs:   r.Outputs,
			Manifests: mfs,
		}
		logf("  cache hit %s:%s (blobs=%d skipped=%d)", n.Package, n.Version, stats.DownloadedBlobs, stats.SkippedBlobs)
	}

	sort.Strings(committed)
	sort.Strings(pinPkgHashes)

	if err := persistBootstrapBase(dstStore, arch, int(stage), false, true, cacheUsrDir, pkgOutMap, committed, pinPkgHashes); err != nil {
		return nil, err
	}

	return &Report{
		Arch:      arch,
		Signed:    true,
		FromCache: true,
		Stages:    []*StageResult{sr},
		Committed: committed,
	}, nil
}

func copyOverlayDir(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		linfo, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case linfo.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_ = os.RemoveAll(target)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.Symlink(link, target)
		case linfo.IsDir():
			return os.MkdirAll(target, 0o755)
		case linfo.Mode().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			return os.WriteFile(target, data, linfo.Mode().Perm())
		}
		return nil
	})
}

func seedSourcesOnly(srcStore, dstStore *store.Store) error {
	srcDir := filepath.Join(srcStore.Root, "src")
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	dstSrcDir := filepath.Join(dstStore.Root, "src")
	if err := os.MkdirAll(dstSrcDir, 0o755); err != nil {
		return err
	}
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		sp := filepath.Join(srcDir, de.Name())
		dp := filepath.Join(dstSrcDir, de.Name())
		if _, err := os.Stat(dp); err == nil {
			continue
		}
		raw, err := os.ReadFile(sp)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dp, raw, 0o644); err != nil {
			return err
		}
	}
	// Hardlink/copy objects/ referenced by src/ manifests only.
	srcManifests, err := filepath.Glob(filepath.Join(srcDir, "*.manifest"))
	if err != nil {
		return err
	}
	for _, mp := range srcManifests {
		m, err := store.ReadManifest(mp)
		if err != nil {
			continue
		}
		for _, e := range m.Entries {
			if e.Type != "reg" || e.SHA256 == "" || dstStore.HasBlob(e.SHA256) {
				continue
			}
			srcObj := srcStore.ObjectPath(e.SHA256)
			dstObj := dstStore.ObjectPath(e.SHA256)
			if err := os.MkdirAll(filepath.Dir(dstObj), 0o755); err != nil {
				return err
			}
			if err := os.Link(srcObj, dstObj); err != nil {
				f, oerr := os.Open(srcObj)
				if oerr != nil {
					return oerr
				}
				_, _, perr := dstStore.PutBlob(f)
				_ = f.Close()
				if perr != nil {
					return perr
				}
			}
		}
	}
	return nil
}
