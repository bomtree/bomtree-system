package bootstrap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/store"
)

// GraphOptions configures a full-repository Stage 0 -> Stage 3 self-hosting bootstrap.
type GraphOptions struct {
	StoreDir      string
	WorkDir       string
	RepoURL       string // default: repo.DefaultBomtreeRepoURL
	RepoRev       string // git tag/commit/prefix (or pinned commit)
	RepoAlias     string // default: "bomtree"
	Arch          string // "x86_64" or "aarch64"
	MaxStage      Stage  // defaults to Stage3Verify
	StagesFile    string // optional path to bootstrap/stages.star
	StagePackages [4][]string
	SigningKey    *store.Signer
	BuilderID     string
	KeyID         string
	DisableSeccomp bool
	// HostSeedFallbackStage123 is false in strict self-hosting; tests using host gcc may stay false with static seeds.
}

// RunGraph evaluates Starlark package recipes from a real Bomtree repository across
// Stage 0 (host seed) -> Stage 1 (initial native) -> Stage 2 (self-hosted) -> Stage 3
// (bit-identical verification), asserting output_hash(Stage 2) == output_hash(Stage 3)
// before committing (and optionally PQ-signing) Stage 2/3 artifacts into opts.StoreDir.
func RunGraph(ctx context.Context, opts GraphOptions) (*Report, error) {
	start := time.Now()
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

	stagePkgs := opts.StagePackages
	if len(stagePkgs[0]) == 0 && opts.StagesFile != "" {
		cfg, err := LoadStagesConfig(opts.StagesFile)
		if err != nil {
			return nil, err
		}
		ac, ok := cfg.Architectures[arch]
		if !ok {
			return nil, fmt.Errorf("architecture %q not defined in %s", arch, opts.StagesFile)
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
	var prevUsrDir string
	var stageStores [4]*store.Store
	var stageResults [4]*StageResult

	for stg := Stage0HostSeed; stg <= maxStage; stg++ {
		stageRoot := filepath.Join(workDir, stg.String())
		st := store.New(filepath.Join(stageRoot, "store"))
		if err := st.EnsureDirs(); err != nil {
			return nil, err
		}
		stageStores[stg] = st

		mgr := repo.NewManager(st.Root, map[string]string{alias: repoURL})
		pins := make(map[string]repo.ResolvedRepo)
		if opts.RepoRev != "" {
			rr, err := mgr.ResolveAndFetch(ctx, alias, opts.RepoRev, "")
			if err != nil {
				return rep, fmt.Errorf("%s resolving %s@%s: %w", stg, alias, opts.RepoRev, err)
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

		for _, id := range bres.Order {
			nr := bres.Nodes[id]
			if nr.Kind == "source" {
				continue
			}
			mfs := make(map[string]*store.Manifest, len(nr.Outputs))
			for split, outHash := range nr.Outputs {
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
				Package:   nr.Package,
				Version:   nr.Version,
				InputHash: nr.InputHash,
				Outputs:   nr.Outputs,
				Manifests: mfs,
			}
		}

		stageResults[stg] = sr
		rep.Stages = append(rep.Stages, sr)
		prevUsrDir = nextUsrDir
	}

	if maxStage == Stage3Verify {
		mismatches := VerifyBitIdentical(stageResults[Stage2SelfHosted], stageResults[Stage3Verify])
		rep.Mismatches = mismatches
		if len(mismatches) > 0 {
			rep.DurationMs = time.Since(start).Milliseconds()
			return rep, fmt.Errorf("bootstrap graph verification FAILED: %d mismatch(es) between stage2 and stage3", len(mismatches))
		}
		rep.Verified = true

		dstStore := store.New(opts.StoreDir)
		if err := dstStore.EnsureDirs(); err != nil {
			return rep, err
		}
		srcStore := stageStores[Stage3Verify]
		for _, pkg := range stageResults[Stage3Verify].Packages {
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
			real := &store.Realisation{
				FormatVersion: store.FormatVersion,
				InputHash:     pkg.InputHash,
				Package:       pkg.Package,
				Version:       pkg.Version,
				TargetArch:    arch,
				Outputs:       pkg.Outputs,
			}
			if opts.SigningKey != nil {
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
			if err := dstStore.WriteRealisation(pkg.InputHash, real); err != nil {
				return rep, err
			}
			rep.Committed = append(rep.Committed, pkg.InputHash)
		}
		sort.Strings(rep.Committed)
	}

	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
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
