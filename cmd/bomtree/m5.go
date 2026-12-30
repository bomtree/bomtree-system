package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/bomtree/bomtree-system/internal/bootstrap"
	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/etc"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/generation"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/store"
)

func cmdApply(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL (env BOMTREE_CACHE or cache.bt)")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy (required with --cache; env BOMTREE_KEYS or cache.bt)")
	hostToolchain := fs.Bool("host-toolchain", false, "layer host /usr underneath sandbox /usr")
	hostPkgs := fs.String("host-pkgs", "gcc,glibc", "comma-separated non-root packages satisfied by host /usr when --host-toolchain is set")
	kernelPath := fs.String("kernel", "", "optional kernel image path to hash & copy to ESP")
	initrdPath := fs.String("initrd", "", "optional initrd image path to hash & copy to ESP")
	overlayUsr := fs.String("overlay-usr", "", "optional staged usr/... overlay directory merged on top of closure manifests")
	overlayPkgName := fs.String("overlay-pkg-name", "bomtree-os-overlay", "package name for --overlay-usr manifest")
	overlayPkgVersion := fs.String("overlay-pkg-version", "0.1.0", "package version for --overlay-usr manifest")
	rootParam := fs.String("root-param", "LABEL=BOMTREE_ROOT", "kernel root= parameter for systemd-boot")
	extraKargs := fs.String("extra-kargs", "", "extra kernel cmdline arguments")
	materializeDir := fs.Bool("materialize-dir", false, "also materialize fallback .dir tree for non-EROFS boots")
	enableVerity := fs.Bool("fs-verity", false, "enable fs-verity on closure blobs (automatic on server/sealed profiles)")
	requireVerity := fs.Bool("require-fs-verity", false, "fail apply if fs-verity is unsupported on the store filesystem")
	asJSON := fs.Bool("json", false, "print apply result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ws, err := eval.EvalWorkspace(*wsFile)
	if err != nil {
		return err
	}
	var sysPkgRefs []string
	if ws.System != nil {
		sysPkgRefs = ws.System.ResolvedPackages()
	}
	if len(sysPkgRefs) == 0 {
		return fmt.Errorf("workspace %s defines no system(packages=[...]) packages", *wsFile)
	}

	host := eval.HostPlatform()
	target := host
	if *targetArch != "" {
		target, err = eval.ParseArch(*targetArch)
		if err != nil {
			return err
		}
	}

	remote, policy, err := resolveRemoteCache(fs, *cacheURL, *keysFile)
	if err != nil {
		return err
	}

	mgr := repo.NewManager(*storeDir, ws.Aliases())
	pins, err := resolveWorkspaceRepos(ctx, mgr, ws)
	if err != nil {
		return err
	}
	ev := eval.NewEvaluator(mgr, host, target, ws.Overrides, pins)
	g, err := ev.EvalRefs(ctx, sysPkgRefs)
	if err != nil {
		return err
	}

	st := store.New(*storeDir)
	b := builder.New(st, builder.Options{
		AllowHostUsr:     *hostToolchain,
		HostProvidedPkgs: parseHostPkgs(*hostToolchain, *hostPkgs),
		RemoteCache:      remote,
		TrustPolicy:      policy,
		RuntimeOnly:      true,
		OnProgress:       newCLIProgressReporter(os.Stderr),
	})
	bres, err := b.BuildGraph(ctx, g)
	if err != nil {
		return err
	}

	rc, err := builder.CollectRuntimeClosure(g, bres, st, builder.RuntimeClosureOptions{
		Outputs:                []string{"out"},
		AllowIncompleteClosure: *hostToolchain,
	})
	if err != nil {
		return err
	}

	var manifests []*store.Manifest
	var realisations []string
	var srcHashes []string
	seenOut := make(map[string]bool)
	seenPkgName := make(map[string]bool)
	for _, id := range bres.Order {
		nr := bres.Nodes[id]
		if nr.Status == builder.StatusHostProvided || nr.Kind != "source" {
			continue
		}
		if sh, ok := nr.Outputs["src"]; ok {
			srcHashes = append(srcHashes, sh)
		}
	}
	for _, id := range rc.NodeIDs {
		nr := bres.Nodes[id]
		if nr.InputHash != "" {
			realisations = append(realisations, nr.InputHash)
		}
	}
	for _, m := range rc.Manifests {
		if seenOut[m.OutputHash] {
			continue
		}
		seenOut[m.OutputHash] = true
		seenPkgName[m.Package] = true
		manifests = append(manifests, m)
	}

	gm := generation.NewManager(st, *etcDir, *varLibDir, *bootDir)
	if prev, perr := gm.Current(); perr == nil && prev != nil {
		for _, p := range prev.Packages {
			switch p.Package {
			case "bomtree-os-base", "bomtree-base", "bomtree-demo", "bomtree-demo-base", "bomtree-demo-systemd", "bomtree-demo-systemd-base", "bomtree-demo-desktop", "bomtree-demo-desktop-base":
			default:
				continue
			}
			if seenPkgName[p.Package] || seenOut[p.OutputHash] {
				continue
			}
			if *overlayUsr != "" && p.Package == *overlayPkgName {
				continue
			}
			m, err := st.ReadPkgManifestByHash(p.OutputHash, p.Output)
			if err != nil {
				return fmt.Errorf("carrying forward %s:%s from generation %d: %w", p.Package, p.Version, prev.ID, err)
			}
			seenOut[p.OutputHash] = true
			seenPkgName[p.Package] = true
			manifests = append(manifests, m)
		}
	}

	if *overlayUsr != "" {
		entries, outHash, err := st.IngestDir(*overlayUsr)
		if err != nil {
			return fmt.Errorf("ingesting overlay %s: %w", *overlayUsr, err)
		}
		om := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       *overlayPkgName,
			Version:       *overlayPkgVersion,
			Output:        "out",
			TargetArch:    target.Arch,
			Entries:       entries,
			OutputHash:    outHash,
		}
		if _, err := st.WritePkgManifest(om); err != nil {
			return err
		}
		manifests = append(manifests, om)
	}

	var repoCommits []string
	for _, rr := range g.Repos {
		if rr.TreeDir != "" {
			repoCommits = append(repoCommits, filepath.Base(filepath.Dir(rr.TreeDir))+"/"+rr.CommitSHA)
		} else if rr.Alias != "" {
			repoCommits = append(repoCommits, rr.Alias+"/"+rr.CommitSHA)
		}
	}
	sort.Strings(repoCommits)

	res, err := gm.Apply(generation.ApplyOptions{
		Profile:                ws.System.Profile,
		Desktop:                ws.System.Desktop,
		DisplayManager:         ws.System.EffectiveDisplayManager(),
		ManageDesktopUnits:     true,
		DesktopEnabled:         ws.System.HasDesktop(),
		DisplayManagerService:  ws.System.DisplayManagerServiceName(),
		Manifests:              manifests,
		Realisations:           realisations,
		SrcHashes:              srcHashes,
		RepoCommits:            repoCommits,
		KernelPath:             *kernelPath,
		InitrdPath:             *initrdPath,
		RootParam:              *rootParam,
		ExtraKernelArgs:        *extraKargs,
		MaterializeDirFallback: *materializeDir,
		EnableFSVerity:         *enableVerity,
		RequireFSVerity:        *requireVerity,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	fmt.Printf("Activated generation %d (%s)\n", res.Generation.ID, res.Generation.ClosureHash)
	if res.EtcReport != nil {
		fmt.Printf("/etc sync: installed=%d updated=%d unchanged=%d conflicts=%d\n",
			res.EtcReport.Installed, res.EtcReport.Updated, res.EtcReport.Unchanged, res.EtcReport.Conflicts)
		if res.EtcReport.Conflicts > 0 {
			fmt.Println("Run 'bomtree etc diff' / 'bomtree etc merge' to inspect preserved local edits.")
		}
	}
	if res.Generation.BootEntry != "" {
		fmt.Printf("Boot entry: %s\n", res.Generation.BootEntry)
	}
	switch res.Generation.RebootMode {
	case generation.RebootNone:
		fmt.Println("Reboot: none (closure and kernel unchanged)")
	case generation.RebootSoftReboot:
		fmt.Println("Reboot: userspace-only change -> run 'systemctl soft-reboot'")
	default:
		fmt.Println("Reboot: full reboot required (kernel/initrd changed or initial generation)")
	}
	return nil
}

func cmdRollback(args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	withEtc := fs.Bool("with-etc", false, "restore /etc snapshot saved for the target generation")
	asJSON := fs.Bool("json", false, "print rollback result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	targetID := 0
	if fs.NArg() > 1 {
		return fmt.Errorf("usage: bomtree rollback [flags] [<gen-id>]")
	}
	if fs.NArg() == 1 {
		id, err := strconv.Atoi(fs.Arg(0))
		if err != nil || id <= 0 {
			return fmt.Errorf("invalid generation ID %q", fs.Arg(0))
		}
		targetID = id
	}

	gm := generation.NewManager(store.New(*storeDir), *etcDir, *varLibDir, *bootDir)
	res, err := gm.Rollback(generation.RollbackOptions{
		TargetID: targetID,
		WithEtc:  *withEtc,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	fmt.Printf("Rolled back generation %d -> %d (reboot=%s, etc_restored=%v)\n",
		res.PreviousID, res.ActiveID, res.RebootMode, res.EtcRestored)
	return nil
}

func cmdGenerations(args []string) error {
	fs := flag.NewFlagSet("generations", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	asJSON := fs.Bool("json", false, "print generations as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	gm := generation.NewManager(store.New(*storeDir), "", "", "")
	gens, err := gm.List()
	if err != nil {
		return err
	}
	cur, _ := gm.Current()
	curID := 0
	if cur != nil {
		curID = cur.ID
	}

	if *asJSON {
		return printJSON(struct {
			CurrentID   int                      `json:"current_id"`
			Generations []*generation.Generation `json:"generations"`
		}{curID, gens})
	}
	if len(gens) == 0 {
		fmt.Println("(no generations)")
		return nil
	}
	fmt.Printf("%-2s %-4s %-20s %-19s %-12s %s\n", "", "ID", "CREATED", "CLOSURE", "REBOOT", "PKGS")
	for _, g := range gens {
		mark := " "
		if g.ID == curID {
			mark = "*"
		}
		ch := g.ClosureHash
		if len(ch) > 19 {
			ch = ch[:19]
		}
		fmt.Printf("%-2s %-4d %-20s %-19s %-12s %d\n",
			mark, g.ID, g.CreatedAt.Format("2006-01-02T15:04:05Z"), ch, g.RebootMode, len(g.Packages))
	}
	return nil
}

func cmdEtc(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: bomtree etc <diff|merge|snapshots> [flags] [paths...]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("etc "+sub, flag.ContinueOnError)
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	strategy := fs.String("strategy", "3way", "merge strategy: 3way, keep-local, take-factory")
	dryRun := fs.Bool("dry-run", false, "preview merge results without writing files")
	asJSON := fs.Bool("json", false, "print output as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	switch sub {
	case "diff":
		diffs, err := etc.Diff(etc.DiffOptions{
			EtcDir:    *etcDir,
			VarLibDir: *varLibDir,
			Paths:     fs.Args(),
		})
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(diffs)
		}
		if len(diffs) == 0 {
			fmt.Println("No /etc differences or pending factory upgrades.")
			return nil
		}
		for _, d := range diffs {
			fmt.Printf("=== %s (%s) ===\n", d.RelPath, d.Status)
			if d.LocalDiff != "" {
				fmt.Print(d.LocalDiff)
			}
			if d.UpgradeDiff != "" {
				fmt.Print(d.UpgradeDiff)
			}
		}
		return nil

	case "merge":
		res, err := etc.Merge(etc.MergeOptions{
			EtcDir:    *etcDir,
			VarLibDir: *varLibDir,
			Strategy:  *strategy,
			DryRun:    *dryRun,
			Paths:     fs.Args(),
		})
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(res)
		}
		if len(res) == 0 {
			fmt.Println("No pending factory upgrades to merge.")
			return nil
		}
		for _, mr := range res {
			fmt.Printf("%s: %s (strategy=%s conflicts=%v)\n", mr.RelPath, mr.Status, mr.Strategy, mr.HasConflicts)
		}
		return nil

	case "snapshots":
		snaps, err := etc.ListSnapshots(etc.SnapshotsDir(*varLibDir))
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(snaps)
		}
		if len(snaps) == 0 {
			fmt.Println("(no /etc snapshots)")
			return nil
		}
		for _, s := range snaps {
			fmt.Printf("%-24s %-20s %d files\n", s.GenID, s.CreatedAt.Format("2006-01-02T15:04:05Z"), s.FileCount)
		}
		return nil

	default:
		return fmt.Errorf("unknown etc subcommand %q (expected diff, merge, or snapshots)", sub)
	}
}

func cmdBootstrap(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	workDir := fs.String("work-dir", "", "optional scratch directory for stage stores")
	arch := fs.String("arch", "x86_64", "target architecture (x86_64 or aarch64)")
	maxStage := fs.Int("stage", 3, "maximum stage to execute (0..3)")
	stagesFile := fs.String("stages-file", filepath.Join("bootstrap", "stages.bt"), "path to stages.bt manifest")
	mini := fs.Bool("mini", false, "run self-contained static C mini-toolchain Stage 0->3 verification")
	runFull := fs.Bool("run", false, "execute full-repository Stage 0->3 bootstrap against --repo / --rev")
	repoURL := fs.String("repo", "", "package repository URL or local path (used with --run)")
	repoRev := fs.String("rev", "", "package repository tag or commit SHA (used with --run)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL to pull signed base (env BOMTREE_CACHE or cache.bt)")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy (required with --cache; env BOMTREE_KEYS or cache.bt)")
	pushCacheURL := fs.String("push-cache", "", "optional remote cache URL to push committed realisations after bootstrap")
	signKeyPath := fs.String("sign-key", "", "optional private key file to sign verified Stage 2/3 realisations")
	builderID := fs.String("builder-id", "bootstrap-local", "builder ID recorded in signatures")
	keyID := fs.String("key-id", "bootstrap", "key ID matching keys.bt")
	asJSON := fs.Bool("json", false, "print bootstrap report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stagesFileSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "stages-file" {
			stagesFileSet = true
		}
	})
	effectiveStagesFile := *stagesFile
	if !stagesFileSet {
		if _, statErr := os.Stat(effectiveStagesFile); statErr != nil {
			effectiveStagesFile = ""
		}
	}

	if *maxStage < 0 || *maxStage > 3 {
		return fmt.Errorf("--stage must be between 0 and 3")
	}

	var signer *store.Signer
	if *signKeyPath != "" {
		var err error
		signer, err = store.LoadPrivateKeyFile(*signKeyPath)
		if err != nil {
			return err
		}
	}

	remote, policy, err := resolveRemoteCache(fs, *cacheURL, *keysFile)
	if err != nil {
		return err
	}

	if *mini {
		rep, err := bootstrap.RunMini(ctx, bootstrap.Options{
			StoreDir:   *storeDir,
			WorkDir:    *workDir,
			Arch:       *arch,
			MaxStage:   bootstrap.Stage(*maxStage),
			SigningKey: signer,
			BuilderID:  *builderID,
			KeyID:      *keyID,
		})
		if *asJSON {
			_ = printJSON(rep)
			return err
		}
		if err != nil {
			return err
		}
		fmt.Printf("Bootstrap mini (%s) completed: stages=%d verified=%v signed=%v duration=%dms\n",
			rep.Arch, len(rep.Stages), rep.Verified, rep.Signed, rep.DurationMs)
		for _, s := range rep.Stages {
			for pkg, po := range s.Packages {
				fmt.Printf("  %-22s %s out=%s\n", s.Name, pkg, po.Outputs["out"])
			}
		}
		return nil
	}

	if *runFull {
		if runtime.GOOS == "darwin" {
			var prog *os.File
			if !*asJSON {
				prog = os.Stderr
			}
			meta, err := bootstrap.RunDarwinStage0(ctx, *storeDir, prog)
			if *asJSON {
				_ = printJSON(meta)
				return err
			}
			if err != nil {
				return err
			}
			fmt.Printf("Bootstrap darwin Stage 0 recorded: sdk=%s deployment_target=%s path=%s\n",
				meta.SDKVersion, meta.DeploymentTarget, bootstrap.DarwinStage0MetaPath(*storeDir))
			return nil
		}
		var prog *os.File
		if !*asJSON {
			prog = os.Stderr
		}
		rep, err := bootstrap.RunGraph(ctx, bootstrap.GraphOptions{
			StoreDir:    *storeDir,
			WorkDir:     *workDir,
			RepoURL:     *repoURL,
			RepoRev:     *repoRev,
			Arch:        *arch,
			MaxStage:    bootstrap.Stage(*maxStage),
			StagesFile:  effectiveStagesFile,
			SigningKey:  signer,
			BuilderID:   *builderID,
			KeyID:       *keyID,
			RemoteCache: remote,
			TrustPolicy: policy,
			Progress:    prog,
		})
		if err == nil && *pushCacheURL != "" {
			if rep.FromCache || len(rep.Built) == 0 {
				if !*asJSON {
					fmt.Fprintln(os.Stderr, "[bootstrap] all packages already present in remote cache; skipping push")
				}
			} else {
				pushClient, pushErr := cache.NewClient(*pushCacheURL)
				if pushErr != nil {
					err = pushErr
				} else {
					st := store.New(*storeDir)
					// Avoid double-signing if RunGraph already signed committed realisations.
					var pushSigner *store.Signer
					if !rep.Signed {
						pushSigner = signer
					}
					for _, inHash := range rep.Built {
						stats, perr := pushClient.PushRealisation(ctx, st, inHash, pushSigner, *builderID, *keyID)
						if perr != nil {
							err = fmt.Errorf("pushing %s to %s: %w", inHash, *pushCacheURL, perr)
							break
						}
						if !*asJSON {
							fmt.Fprintf(os.Stderr, "[bootstrap] pushed %s (blobs=%d skipped=%d manifests=%d)\n",
								inHash, stats.UploadedBlobs, stats.SkippedBlobs, stats.UploadedManifests)
						}
					}
				}
			}
		}
		if *asJSON {
			_ = printJSON(rep)
			return err
		}
		if err != nil {
			return err
		}
		fmt.Printf("Bootstrap graph (%s) completed: stages=%d verified=%v signed=%v from_cache=%v committed=%d duration=%dms\n",
			rep.Arch, len(rep.Stages), rep.Verified, rep.Signed, rep.FromCache, len(rep.Committed), rep.DurationMs)
		return nil
	}

	var cfg *bootstrap.StagesConfig
	sourceLabel := effectiveStagesFile
	if effectiveStagesFile != "" {
		cfg, err = bootstrap.LoadStagesConfig(effectiveStagesFile)
		if err != nil {
			return err
		}
	} else {
		cfg = bootstrap.DefaultStagesConfig()
		sourceLabel = "built-in defaults"
	}
	ac, ok := cfg.Architectures[*arch]
	if !ok {
		return fmt.Errorf("architecture %q not defined in %s", *arch, sourceLabel)
	}
	if *asJSON {
		return printJSON(ac)
	}
	fmt.Printf("Bootstrap plan for %s (%s) from %s:\n", ac.Arch, ac.TargetTriple, sourceLabel)
	fmt.Printf("  Stage 0 (host seed):      %s\n", strings.Join(ac.Stage0Packages, ", "))
	fmt.Printf("  Stage 1 (initial native): %s\n", strings.Join(ac.Stage1Packages, ", "))
	fmt.Printf("  Stage 2 (self-hosted):    %s\n", strings.Join(ac.Stage2Packages, ", "))
	fmt.Printf("  Stage 3 (verify 2 == 3):  %s\n", strings.Join(ac.Stage3Packages, ", "))
	fmt.Println("Run with --run --stage 1 to bootstrap a pure native base, or --run --stage 3 for full bit-identical verification.")
	return nil
}

func cmdImage(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "stage" {
		return fmt.Errorf("usage: bomtree image stage [flags]")
	}
	fs := flag.NewFlagSet("image stage", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to target rootfs Bomtree store directory")
	buildStoreDir := fs.String("build-store", "", "optional host build cache store (copies only runtime closure into --store)")
	etcDir := fs.String("etc", "", "path to target rootfs /etc directory")
	varLibDir := fs.String("var-lib", "", "path to target rootfs /var/lib/bomtree directory")
	bootDir := fs.String("boot", "", "path to target ESP/boot directory (optional)")
	usrSrc := fs.String("usr-src", "", "directory containing staged usr/... tree to ingest")
	overlayUsr := fs.String("overlay-usr", "", "optional staged usr/... overlay directory merged on top of closure manifests")
	wsFile := fs.String("f", "", "optional system.bt manifest defining repos and system(packages=[...])")
	packagesFlag := fs.String("packages", "", "optional comma-separated package refs (overrides system.bt packages)")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL (env BOMTREE_CACHE or cache.bt)")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy (required with --cache; env BOMTREE_KEYS or cache.bt)")
	hostToolchain := fs.Bool("host-toolchain", false, "layer host /usr underneath sandbox /usr")
	hostPkgs := fs.String("host-pkgs", "gcc,glibc", "comma-separated non-root packages satisfied by host /usr when --host-toolchain is set")
	pkgName := fs.String("pkg-name", "bomtree-base", "package name for staged base/overlay manifest")
	pkgVersion := fs.String("pkg-version", "0.1.0", "package version for staged base/overlay manifest")
	kernelPath := fs.String("kernel", "", "optional kernel image path to hash & copy to ESP")
	initrdPath := fs.String("initrd", "", "optional initrd image path to hash & copy to ESP")
	extractKernelOut := fs.String("extract-kernel-out", "", "optional output path to write extracted closure vmlinuz")
	extractEFIOut := fs.String("extract-efi-out", "", "optional output path to write extracted systemd-boot EFI binary")
	rootParam := fs.String("root-param", "LABEL=BOMTREE_ROOT", "kernel root= parameter")
	extraKargs := fs.String("extra-kargs", "", "extra kernel cmdline args")
	profile := fs.String("profile", "vm", "generation profile name")
	bootTimeout := fs.Int("boot-timeout", 0, "systemd-boot menu timeout in seconds (0 preserves existing or defaults to 3)")
	bootConsoleMode := fs.String("boot-console-mode", "", "systemd-boot console-mode (empty preserves existing or defaults to max)")
	materializeDir := fs.Bool("materialize-dir", true, "materialize fallback .dir tree for non-EROFS boots")
	asJSON := fs.Bool("json", false, "print result as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	overlayDir := *overlayUsr
	if overlayDir == "" && *wsFile == "" && *packagesFlag == "" {
		if *usrSrc == "" {
			return fmt.Errorf("bomtree image stage: --usr-src or -f/--packages is required")
		}
	} else if overlayDir == "" {
		overlayDir = *usrSrc
	}

	st := store.New(*storeDir)
	if err := st.EnsureDirs(); err != nil {
		return err
	}

	var manifests []*store.Manifest
	var realisations []string
	var repoCommits []string
	var wsSys *eval.SystemDecl
	effectiveKernel := *kernelPath

	if *wsFile != "" || *packagesFlag != "" {
		host := eval.HostPlatform()
		target := host
		if *targetArch != "" {
			var err error
			target, err = eval.ParseArch(*targetArch)
			if err != nil {
				return err
			}
		}

		var (
			ws       *eval.WorkspaceConfig
			pkgRefs  []string
			err      error
		)
		if *wsFile != "" {
			ws, err = eval.EvalWorkspace(*wsFile)
			if err != nil {
				return err
			}
			if ws.System != nil {
				wsSys = ws.System
				pkgRefs = append(pkgRefs, ws.System.ResolvedPackages()...)
			}
		}
		if *packagesFlag != "" {
			pkgRefs = nil
			for _, p := range strings.Split(*packagesFlag, ",") {
				p = strings.TrimSpace(p)
				if p != "" {
					pkgRefs = append(pkgRefs, p)
				}
			}
		}
		if len(pkgRefs) == 0 {
			return fmt.Errorf("bomtree image stage: no packages specified in -f or --packages")
		}

		remote, policy, err := resolveRemoteCache(fs, *cacheURL, *keysFile)
		if err != nil {
			return err
		}

		workStoreDir := *storeDir
		if *buildStoreDir != "" {
			workStoreDir = *buildStoreDir
		}
		workStore := store.New(workStoreDir)
		if err := workStore.EnsureDirs(); err != nil {
			return err
		}

		var aliases map[string]string
		var overrides []eval.OverrideRule
		var pins map[string]repo.ResolvedRepo
		if ws != nil {
			aliases = ws.Aliases()
			overrides = ws.Overrides
		}
		mgr := repo.NewManager(workStoreDir, aliases)
		if ws != nil {
			pins, err = resolveWorkspaceRepos(ctx, mgr, ws)
			if err != nil {
				return err
			}
		}
		ev := eval.NewEvaluator(mgr, host, target, overrides, pins)
		g, err := ev.EvalRefs(ctx, pkgRefs)
		if err != nil {
			return err
		}

		b := builder.New(workStore, builder.Options{
			AllowHostUsr:     *hostToolchain,
			HostProvidedPkgs: parseHostPkgs(*hostToolchain, *hostPkgs),
			RemoteCache:      remote,
			TrustPolicy:      policy,
			RuntimeOnly:      true,
			OnProgress:       newCLIProgressReporter(os.Stderr),
		})
		bres, err := b.BuildGraph(ctx, g)
		if err != nil {
			return err
		}

		rc, err := builder.CollectRuntimeClosure(g, bres, workStore, builder.RuntimeClosureOptions{
			Outputs:                []string{"out"},
			AllowIncompleteClosure: *hostToolchain,
		})
		if err != nil {
			return err
		}

		sameStore := filepath.Clean(workStoreDir) == filepath.Clean(*storeDir)
		for _, id := range rc.NodeIDs {
			nr := bres.Nodes[id]
			if nr.InputHash == "" {
				continue
			}
			realisations = append(realisations, nr.InputHash)
			if !sameStore {
				if r, rerr := workStore.ReadRealisation(nr.InputHash); rerr == nil {
					if werr := st.WriteRealisation(nr.InputHash, r); werr != nil {
						return werr
					}
				}
			}
		}
		for _, m := range rc.Manifests {
			if !sameStore {
				if err := copyManifestToStore(workStore, st, m); err != nil {
					return fmt.Errorf("copying %s:%s into target store: %w", m.Package, m.Version, err)
				}
			}
			manifests = append(manifests, m)
		}

		for _, rr := range g.Repos {
			if rr.TreeDir != "" {
				repoCommits = append(repoCommits, filepath.Base(filepath.Dir(rr.TreeDir))+"/"+rr.CommitSHA)
			} else if rr.Alias != "" {
				repoCommits = append(repoCommits, rr.Alias+"/"+rr.CommitSHA)
			}
		}
		sort.Strings(repoCommits)

		// Optionally extract kernel and systemd-boot EFI binary from the closure.
		if *extractKernelOut != "" || effectiveKernel == "" {
			if kPath, ok := findManifestEntryBlob(st, manifests, func(p string) bool {
				return p == "usr/boot/vmlinuz" || (strings.HasPrefix(p, "usr/lib/modules/") && strings.HasSuffix(p, "/vmlinuz"))
			}); ok {
				if *extractKernelOut != "" {
					if err := copyFileStream(kPath, *extractKernelOut, 0o644); err != nil {
						return fmt.Errorf("extracting kernel to %s: %w", *extractKernelOut, err)
					}
				}
				if effectiveKernel == "" {
					effectiveKernel = kPath
				}
			}
		}
		if *extractEFIOut != "" {
			efiName := "systemd-bootx64.efi"
			if target.Arch == "aarch64" {
				efiName = "systemd-bootaa64.efi"
			}
			wantPath := "usr/lib/systemd/boot/efi/" + efiName
			if ePath, ok := findManifestEntryBlob(st, manifests, func(p string) bool { return p == wantPath }); ok {
				if err := copyFileStream(ePath, *extractEFIOut, 0o644); err != nil {
					return fmt.Errorf("extracting EFI binary to %s: %w", *extractEFIOut, err)
				}
			}
		}

		if overlayDir != "" {
			entries, outHash, err := st.IngestDir(overlayDir)
			if err != nil {
				return fmt.Errorf("ingesting overlay %s: %w", overlayDir, err)
			}
			om := &store.Manifest{
				FormatVersion: store.FormatVersion,
				Kind:          "binary",
				Package:       *pkgName,
				Version:       *pkgVersion,
				Output:        "out",
				TargetArch:    target.Arch,
				Entries:       entries,
				OutputHash:    outHash,
			}
			if _, err := st.WritePkgManifest(om); err != nil {
				return err
			}
			manifests = append(manifests, om)
		}
	} else {
		entries, outHash, err := st.IngestDir(*usrSrc)
		if err != nil {
			return fmt.Errorf("ingesting %s: %w", *usrSrc, err)
		}
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       *pkgName,
			Version:       *pkgVersion,
			Output:        "out",
			Entries:       entries,
			OutputHash:    outHash,
		}
		if _, err := st.WritePkgManifest(m); err != nil {
			return err
		}
		manifests = append(manifests, m)
	}

	gm := generation.NewManager(st, *etcDir, *varLibDir, *bootDir)
	applyOpts := generation.ApplyOptions{
		Profile:                *profile,
		Manifests:              manifests,
		Realisations:           realisations,
		RepoCommits:            repoCommits,
		KernelPath:             effectiveKernel,
		InitrdPath:             *initrdPath,
		RootParam:              *rootParam,
		ExtraKernelArgs:        *extraKargs,
		MaterializeDirFallback: *materializeDir,
		BootTimeoutSeconds:     *bootTimeout,
		BootConsoleMode:        *bootConsoleMode,
	}
	if wsSys != nil {
		applyOpts.Desktop = wsSys.Desktop
		applyOpts.DisplayManager = wsSys.EffectiveDisplayManager()
		applyOpts.ManageDesktopUnits = true
		applyOpts.DesktopEnabled = wsSys.HasDesktop()
		applyOpts.DisplayManagerService = wsSys.DisplayManagerServiceName()
	}
	res, err := gm.Apply(applyOpts)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	fmt.Printf("Staged generation %d: pkg=%s:%s closure=%s cfs=%s\n",
		res.Generation.ID, *pkgName, *pkgVersion, res.Generation.ClosureHash, res.Generation.CFSPath)
	return nil
}

func cmdSoftReboot(args []string) error {
	fs := flag.NewFlagSet("soft-reboot", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	runDir := fs.String("run-dir", "/run/bomtree", "path to runtime directory")
	nextRoot := fs.String("nextroot", "/run/nextroot", "path to systemd-soft-reboot staging directory")
	genID := fs.Int("gen", 0, "target generation ID (0 selects generations/current)")
	prepareOnly := fs.Bool("prepare-only", false, "stage /run/nextroot without invoking systemctl soft-reboot")
	dryRun := fs.Bool("dry-run", false, "resolve target generation and paths without mounting")
	asJSON := fs.Bool("json", false, "print result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := generation.PrepareSoftReboot(generation.SoftRebootOptions{
		StoreDir: *storeDir,
		RunDir:   *runDir,
		NextRoot: *nextRoot,
		TargetID: *genID,
		DryRun:   *dryRun,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if err := printJSON(res); err != nil {
			return err
		}
	} else {
		fmt.Printf("Prepared soft-reboot for generation %d (%s) at %s\n",
			res.GenerationID, res.ClosureHash, res.NextRoot)
	}
	if *prepareOnly || *dryRun {
		return nil
	}
	cmd := exec.Command("systemctl", "soft-reboot")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func cmdInternal(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: bomtree internal <prepare-soft-reboot|cleanup-generations> [flags]")
	}
	switch args[0] {
	case "prepare-soft-reboot":
		fs := flag.NewFlagSet("internal prepare-soft-reboot", flag.ContinueOnError)
		storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
		runDir := fs.String("run-dir", "/run/bomtree", "path to runtime directory")
		nextRoot := fs.String("nextroot", "/run/nextroot", "path to systemd-soft-reboot staging directory")
		genID := fs.Int("gen", 0, "target generation ID (0 selects generations/current)")
		dryRun := fs.Bool("dry-run", false, "resolve target generation and paths without mounting")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		res, err := generation.PrepareSoftReboot(generation.SoftRebootOptions{
			StoreDir: *storeDir,
			RunDir:   *runDir,
			NextRoot: *nextRoot,
			TargetID: *genID,
			DryRun:   *dryRun,
		})
		if err != nil {
			return err
		}
		fmt.Printf("bomtree: prepared soft-reboot generation %d (%s) at %s\n",
			res.GenerationID, res.ClosureHash[:12], res.NextRoot)
		return nil

	case "cleanup-generations":
		fs := flag.NewFlagSet("internal cleanup-generations", flag.ContinueOnError)
		runDir := fs.String("run-dir", "/run/bomtree", "path to runtime directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		removed, err := generation.CleanupStaleCFSMounts(*runDir)
		if err != nil {
			return err
		}
		for _, mp := range removed {
			fmt.Printf("bomtree: cleaned up stale cfs mount %s\n", mp)
		}
		return nil

	default:
		return fmt.Errorf("unknown internal subcommand %q", args[0])
	}
}

func copyManifestToStore(src, dst *store.Store, m *store.Manifest) error {
	for _, e := range m.Entries {
		if e.Type != "reg" || e.SHA256 == "" {
			continue
		}
		if dst.HasBlob(e.SHA256) {
			continue
		}
		srcPath := src.ObjectPath(e.SHA256)
		dstPath := dst.ObjectPath(e.SHA256)
		if err := copyFileStream(srcPath, dstPath, 0o444); err != nil {
			return fmt.Errorf("blob %s (%s): %w", e.SHA256, e.Path, err)
		}
	}
	_, err := dst.WritePkgManifest(m)
	return err
}

func copyFileStream(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".bomtree-copy-*")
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
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func findManifestEntryBlob(st *store.Store, manifests []*store.Manifest, match func(string) bool) (string, bool) {
	for _, m := range manifests {
		for _, e := range m.Entries {
			if e.Type != "reg" || e.SHA256 == "" {
				continue
			}
			if match(e.Path) {
				p := st.ObjectPath(e.SHA256)
				if _, err := os.Stat(p); err == nil {
					return p, true
				}
			}
		}
	}
	return "", false
}
