package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/daemon"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/fetch"
	"github.com/bomtree/bomtree-system/internal/gc"
	"github.com/bomtree/bomtree-system/internal/importer"
	"github.com/bomtree/bomtree-system/internal/lockfile"
	"github.com/bomtree/bomtree-system/internal/ref"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/sbom"
	"github.com/bomtree/bomtree-system/internal/shell"
	"github.com/bomtree/bomtree-system/internal/store"
	"github.com/bomtree/bomtree-system/internal/version"
)

func defaultStoreDir() string {
	if env := os.Getenv("BOMTREE_STORE"); env != "" {
		return env
	}
	if _, err := os.Stat("/bomtree"); err == nil {
		return "/bomtree"
	}
	home, err := os.UserHomeDir()
	if err == nil {
		return filepath.Join(home, ".local", "share", "bomtree")
	}
	return "/tmp/bomtree-store"
}

func defaultRunDir() string {
	if env := os.Getenv("BOMTREE_RUN"); env != "" {
		return env
	}
	if info, err := os.Stat("/run/bomtree"); err == nil && info.IsDir() {
		return "/run/bomtree"
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		return filepath.Join(xdg, "bomtree")
	}
	return filepath.Join(defaultStoreDir(), "run")
}

func main() {
	sandbox.MaybeRunInit()
	shell.MaybeRunInit()

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	ctx := context.Background()
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "ref":
		err = cmdRef(args)
	case "eval":
		err = cmdEval(ctx, args)
	case "fetch":
		err = cmdFetch(ctx, args)
	case "build":
		err = cmdBuild(ctx, args)
	case "shell":
		err = cmdShell(ctx, args)
	case "run":
		err = cmdRun(ctx, args)
	case "oci":
		err = cmdOCI(ctx, args)
	case "gc":
		err = cmdGC(args)
	case "keygen":
		err = cmdKeygen(args)
	case "cache":
		err = cmdCache(ctx, args)
	case "sbom":
		err = cmdSBOM(ctx, args)
	case "import":
		err = cmdImport(ctx, args)
	case "bump-dep":
		err = cmdBumpDep(ctx, args)
	case "apply":
		err = cmdApply(ctx, args)
	case "desktop":
		err = cmdDesktop(ctx, args)
	case "install":
		err = cmdInstall(ctx, args)
	case "remove":
		err = cmdRemove(ctx, args)
	case "upgrade":
		err = cmdUpgrade(ctx, args)
	case "rollback":
		err = cmdRollback(args)
	case "generations":
		err = cmdGenerations(args)
	case "etc":
		err = cmdEtc(args)
	case "bootstrap":
		err = cmdBootstrap(ctx, args)
	case "image":
		err = cmdImage(ctx, args)
	case "soft-reboot":
		err = cmdSoftReboot(args)
	case "internal":
		err = cmdInternal(args)
	case "store":
		err = cmdStore(args)
	case "lock":
		err = cmdLock(ctx, args)
	case "pin":
		err = cmdPin(ctx, args)
	case "why":
		err = cmdWhy(args)
	case "audit":
		err = cmdAudit(args)
	case "cve-check":
		err = cmdCVECheck(ctx, args)
	case "self-update":
		err = cmdSelfUpdate(ctx, args)
	case "version", "--version", "-v":
		fmt.Printf("bomtree %s\n", version.Version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		err = fmt.Errorf("unknown subcommand %q", cmd)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "bomtree: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: bomtree <command> [flags] [args]

Commands:
  ref parse <ref>                  Parse a Bomtree package reference and print JSON
  eval [flags] <ref>...            Evaluate package references into Build IR
  fetch [flags] <ref>...           Run Phase 1 fetch for all sources in closure
  build [flags] <ref>...           Run 2-phase hermetic build for package closure
  shell [flags] [ref]...           Launch an isolated Bomtree shell
  run [flags] <ref> -- <cmd>...    Run a command in a package's isolated namespace
  oci [flags] [ref]...             Build an OCI/Docker image from package closure
  install [flags] <ref>...         Add package(s) to system.bt, lock & apply
  remove [flags] <pkg>...          Remove package(s) from system.bt, lock & apply
  upgrade [flags]                  Check for bomtree/bomtreed updates, lock & apply system.bt
  apply [flags]                    Evaluate system.bt, build closure & activate new generation
  desktop <subcmd> [flags]         Manage desktop env (status|list|set|add|remove|enable|disable)
  soft-reboot [flags]              Prepare /run/nextroot and run systemctl soft-reboot
  rollback [flags] [<gen-id>]      Switch active generation & systemd-boot default back
  generations [flags]              List OS generations in /bomtree/generations
  etc <diff|merge|snapshots>       Inspect/3-way-merge /etc factory defaults & snapshots
  bootstrap [flags]                Run Stage 0 -> Stage 3 self-hosting bootstrap verification
  image stage [flags]              Ingest a closure or staged /usr tree into a bootable generation
  gc [flags]                       Run mark-and-sweep garbage collection
  keygen [flags]                   Generate hybrid PQ (ed25519+ml-dsa-65) builder keypair
  cache push|pull|sign-and-push    Push/pull or verify+sign+push cached artifacts
  sbom [flags] [<ref>...|--system] Export exact SPDX 3.0 or CycloneDX 1.6 SBOM JSON
  import [flags] <lockfile>        Import go.sum or Cargo.lock into sources/ via AST merge
  bump-dep [flags] <pkg> <d>@<v>   Bump a Go module or Cargo crate, patch lockfile & update BUILD.bt
  store ls [--store DIR]           List cached src, pkg, and realisations in /bomtree
  lock [flags]                     Evaluate bomtree.bt and write bomtree.lock
  pin [flags]                      Pin bare tags in repos = {...} to <tag>@<7-char-sha>
  why [flags] <pkg[:ver]>          Query reverse dependencies from a lockfile
  audit [flags] [<pkg[:ver]>...]   Check advisories/packages & trace impacted roots
  cve-check [flags]                List all repo packages/versions & check against full CVE list
  self-update [flags]              Update bomtree (and bomtreed daemon on Linux) from releases
  version                          Print bomtree version`)
}

func cmdRef(args []string) error {
	if len(args) < 2 || args[0] != "parse" {
		return fmt.Errorf("usage: bomtree ref parse <ref>")
	}
	r, err := ref.Parse(args[1])
	if err != nil {
		return err
	}
	return printJSON(r)
}

func cmdEval(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "workspace Starlark file (defaults to ./bomtree.bt if present)")
	tree := fs.Bool("tree", false, "print human-readable dependency DAG instead of JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()
	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree eval [--store DIR] [--target ARCH] [-f bomtree.bt] [--tree] <ref>...")
	}

	g, err := evalGraphHelper(ctx, *storeDir, *targetArch, defaultWorkspaceFile(*wsFile), refs)
	if err != nil {
		return err
	}
	if *tree {
		printTree(g)
		return nil
	}
	return printJSON(g)
}

func cmdLock(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "bomtree.bt", "path to workspace Starlark file")
	outFile := fs.String("o", "bomtree.lock", "path to output lockfile")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ws, err := eval.EvalWorkspace(*wsFile)
	if err != nil {
		return err
	}
	host := eval.HostPlatform()
	target := host
	if *targetArch != "" {
		target, err = eval.ParseArch(*targetArch)
		if err != nil {
			return err
		}
	}

	mgr := repo.NewManager(*storeDir, ws.Aliases())
	pins, err := resolveWorkspaceRepos(ctx, mgr, ws)
	if err != nil {
		return err
	}

	var allRefs []string
	for _, name := range ws.SortedShellNames() {
		allRefs = append(allRefs, ws.Shells[name].Packages...)
	}
	var sysPkgRefs []string
	if ws.System != nil {
		sysPkgRefs = ws.System.ResolvedPackages()
		allRefs = append(allRefs, sysPkgRefs...)
	}

	ev := eval.NewEvaluator(mgr, host, target, ws.Overrides, pins)
	var g *eval.Graph
	if len(allRefs) > 0 {
		g, err = ev.EvalRefs(ctx, allRefs)
		if err != nil {
			return err
		}
	} else {
		g = &eval.Graph{
			Nodes: make(map[string]*eval.Node),
			Repos: make(map[string]repo.ResolvedRepo),
		}
	}

	// Map shell names and system entries to resolved node IDs in deterministic order.
	cursor := 0
	shells := make(map[string][]string, len(ws.Shells))
	for _, name := range ws.SortedShellNames() {
		n := len(ws.Shells[name].Packages)
		shells[name] = append([]string(nil), g.Roots[cursor:cursor+n]...)
		cursor += n
	}
	var systemRoots []string
	if ws.System != nil {
		n := len(sysPkgRefs)
		systemRoots = append([]string(nil), g.Roots[cursor:cursor+n]...)
	}

	lf := lockfile.FromGraph(pins, ws.Overrides, shells, systemRoots, g)

	// Evaluate image(...) declarations across each image's declared targets
	// (defaulting to CLI --target / host arch). Node IDs already include @<targetArch>.
	if len(ws.Images) > 0 {
		images := make(map[string][]string, len(ws.Images))
		for _, name := range ws.SortedImageNames() {
			img := ws.Images[name]
			if len(img.Packages) == 0 {
				images[name] = nil
				continue
			}
			imgTargets := img.Targets
			if len(imgTargets) == 0 {
				imgTargets = []string{target.Arch}
			}
			seenTarget := make(map[string]bool)
			var imgRoots []string
			for _, tArch := range imgTargets {
				tp, err := eval.ParseArch(tArch)
				if err != nil {
					return fmt.Errorf("image(%q): %w", name, err)
				}
				if seenTarget[tp.Arch] {
					continue
				}
				seenTarget[tp.Arch] = true
				imgEv := eval.NewEvaluator(mgr, host, tp, ws.Overrides, pins)
				ig, err := imgEv.EvalRefs(ctx, img.Packages)
				if err != nil {
					return fmt.Errorf("evaluating image %q for %s: %w", name, tp.Arch, err)
				}
				for id, n := range ig.Nodes {
					lf.Packages[id] = n
				}
				for _, rr := range ig.Repos {
					key := rr.Alias
					if key == "" {
						key = rr.URL
					}
					if _, exists := lf.Repos[key]; !exists {
						lf.Repos[key] = lockfile.LockedRepo{
							Alias:        rr.Alias,
							URL:          rr.URL,
							Rev:          rr.Rev,
							CommitPrefix: rr.CommitPrefix,
							CommitSHA:    rr.CommitSHA,
						}
					}
				}
				imgRoots = append(imgRoots, ig.Roots...)
			}
			images[name] = imgRoots
		}
		lf.Images = images
	}

	if err := lockfile.Write(*outFile, lf); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "Wrote %s (%d repos, %d packages)\n", *outFile, len(lf.Repos), len(lf.Packages))
	return nil
}

func cmdPin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	wsFile := fs.String("f", "bomtree.bt", "path to workspace Starlark file")
	write := fs.Bool("write", false, "rewrite the workspace file in place")
	if err := fs.Parse(args); err != nil {
		return err
	}

	raw, err := os.ReadFile(*wsFile)
	if err != nil {
		return err
	}
	ws, err := eval.EvalWorkspaceSource(*wsFile, raw)
	if err != nil {
		return err
	}
	mgr := repo.NewManager(*storeDir, ws.Aliases())
	pins, err := resolveWorkspaceRepos(ctx, mgr, ws)
	if err != nil {
		return err
	}

	updated := string(raw)
	// Sort aliases for deterministic replacement.
	var aliases []string
	for alias := range ws.Repos {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)

	for _, alias := range aliases {
		decl := ws.Repos[alias]
		if decl.Rev == "" || decl.CommitPrefix != "" || ref.IsHexSHA(decl.Rev) {
			continue
		}
		rr := pins[alias]
		pinnedRev := decl.Rev + "@" + rr.CommitSHA[:7]

		// Match repo(...) declaration for this alias and replace its rev string literal.
		entryPattern := fmt.Sprintf(`(?s)("%s"|'%s')\s*:\s*repo\(([^)]*?rev\s*=\s*)("%s"|'%s')`,
			regexp.QuoteMeta(alias), regexp.QuoteMeta(alias),
			regexp.QuoteMeta(decl.Rev), regexp.QuoteMeta(decl.Rev))
		re := regexp.MustCompile(entryPattern)
		updated = re.ReplaceAllStringFunc(updated, func(match string) string {
			sub := re.FindStringSubmatchIndex(match)
			if len(sub) < 8 {
				return match
			}
			quote := match[sub[6] : sub[6]+1]
			return match[:sub[6]] + quote + pinnedRev + quote + match[sub[7]:]
		})
	}

	if *write {
		if err := os.WriteFile(*wsFile, []byte(updated), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Updated %s\n", *wsFile)
		return nil
	}
	fmt.Print(updated)
	return nil
}

func cmdWhy(args []string) error {
	fs := flag.NewFlagSet("why", flag.ContinueOnError)
	lockPath := fs.String("l", "bomtree.lock", "path to lockfile")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: bomtree why [-l bomtree.lock] <pkg[:ver]>")
	}
	query := fs.Arg(0)

	lf, err := lockfile.Read(*lockPath)
	if err != nil {
		return err
	}
	edges := lockfile.Why(lf, query)
	if len(edges) == 0 {
		fmt.Fprintf(os.Stdout, "No reverse dependencies found for %s\n", query)
		return nil
	}
	for _, e := range edges {
		fmt.Fprintf(os.Stdout, "%s:%s <- %s:%s (%s)\n",
			e.TargetPackage, e.TargetVersion, e.FromPackage, e.FromVersion, e.Kind)
	}
	return nil
}

func evalGraphHelper(ctx context.Context, storeDir, targetArch, wsFile string, refs []string) (*eval.Graph, error) {
	host := eval.HostPlatform()
	target := host
	if targetArch != "" {
		var err error
		target, err = eval.ParseArch(targetArch)
		if err != nil {
			return nil, err
		}
	}

	var (
		aliases   map[string]string
		overrides []eval.OverrideRule
		pins      = make(map[string]repo.ResolvedRepo)
		mgr       *repo.Manager
	)
	if wsFile != "" {
		ws, err := eval.EvalWorkspace(wsFile)
		if err != nil {
			return nil, err
		}
		aliases = ws.Aliases()
		overrides = ws.Overrides
		mgr = repo.NewManager(storeDir, aliases)
		pins, err = resolveWorkspaceRepos(ctx, mgr, ws)
		if err != nil {
			return nil, err
		}
	} else {
		mgr = repo.NewManager(storeDir, nil)
	}
	ev := eval.NewEvaluator(mgr, host, target, overrides, pins)
	ev.DefaultRevs = defaultImplicitRevs(wsFile)
	return ev.EvalRefs(ctx, refs)
}

func cmdFetch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "workspace Starlark file (defaults to ./bomtree.bt if present)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()
	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree fetch [--store DIR] [--target ARCH] [-f bomtree.bt] <ref>...")
	}

	g, err := evalGraphHelper(ctx, *storeDir, *targetArch, defaultWorkspaceFile(*wsFile), refs)
	if err != nil {
		return err
	}
	st := store.New(*storeDir)

	var ids []string
	for id := range g.Nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		n := g.Nodes[id]
		if n.Kind == "meta" && n.Source.Handler == "" {
			fmt.Printf("skipped %s:%s (meta, no source)\n", n.Package, n.Version)
			continue
		}
		m, err := fetch.FetchSource(ctx, st, n.Package, n.Version, n.License, n.PURL, n.Source)
		if err != nil {
			return err
		}
		shortHash := m.OutputHash
		if len(shortHash) > 19 {
			shortHash = shortHash[:19]
		}
		fmt.Printf("fetched %s:%s (%s) %s\n", n.Package, n.Version, n.Source.Handler, shortHash)
	}
	return nil
}

func openRemoteCache(cacheURL, keysFile string) (*cache.Client, *cache.TrustPolicy, error) {
	if cacheURL == "" {
		return nil, nil, nil
	}
	if keysFile == "" {
		return nil, nil, fmt.Errorf("--keys <keys.bt> (or BOMTREE_KEYS) is required when --cache is specified")
	}
	remote, err := cache.NewClient(cacheURL)
	if err != nil {
		return nil, nil, err
	}
	policy, err := cache.EvalTrustPolicy(keysFile)
	if err != nil {
		return nil, nil, err
	}
	return remote, policy, nil
}

func resolveCacheArgs(fs *flag.FlagSet, cacheURL, keysFile string) (string, string, error) {
	var cacheSet, keysSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "cache":
			cacheSet = true
		case "keys":
			keysSet = true
		}
	})
	if !cacheSet {
		if envCache := os.Getenv("BOMTREE_CACHE"); envCache != "" {
			cacheURL = envCache
		} else {
			cfg, _, err := cache.LoadDefaultCacheConfig()
			if err != nil {
				return "", "", err
			}
			if cfg != nil {
				cacheURL = cfg.URL
				if !keysSet && os.Getenv("BOMTREE_KEYS") == "" {
					keysFile = cfg.Keys
				}
			}
		}
	}
	if !keysSet && keysFile == "" {
		keysFile = os.Getenv("BOMTREE_KEYS")
	}
	return cacheURL, keysFile, nil
}

func resolveRemoteCache(fs *flag.FlagSet, cacheURL, keysFile string) (*cache.Client, *cache.TrustPolicy, error) {
	u, k, err := resolveCacheArgs(fs, cacheURL, keysFile)
	if err != nil {
		return nil, nil, err
	}
	return openRemoteCache(u, k)
}

func cmdBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "workspace Starlark file (defaults to ./bomtree.bt if present)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL (file://, http(s)://, s3://; env BOMTREE_CACHE or cache.bt)")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy (required with --cache; env BOMTREE_KEYS or cache.bt)")
	hostToolchain := fs.Bool("host-toolchain", false, "layer host /usr underneath sandbox /usr (Stage-0 / dev mode)")
	hostPkgs := fs.String("host-pkgs", "gcc,glibc", "comma-separated non-root packages satisfied by host /usr when --host-toolchain is set")
	extraUsr := fs.String("extra-usr", "", "optional prebuilt /usr dir overlaid underneath dep outputs (pure native builds)")
	noTest := fs.Bool("no-test", false, "skip running package test_cmd after build")
	runtimeOnly := fs.Bool("runtime-only", false, "skip uncached build-only dependencies when all runtime outputs are cached")
	asJSON := fs.Bool("json", false, "print build result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()
	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree build [--store DIR] [--target ARCH] [-f bomtree.bt] [--cache URL --keys keys.bt] [--host-toolchain] [--host-pkgs LIST] [--extra-usr DIR] [--no-test] [--runtime-only] [--json] <ref>...")
	}

	remote, policy, err := resolveRemoteCache(fs, *cacheURL, *keysFile)
	if err != nil {
		return err
	}

	g, err := evalGraphHelper(ctx, *storeDir, *targetArch, defaultWorkspaceFile(*wsFile), refs)
	if err != nil {
		return err
	}
	st := store.New(*storeDir)
	b := builder.New(st, builder.Options{
		AllowHostUsr:     *hostToolchain,
		HostProvidedPkgs: parseHostPkgs(*hostToolchain, *hostPkgs),
		ExtraUsrDir:      *extraUsr,
		SkipTests:        *noTest,
		RemoteCache:      remote,
		TrustPolicy:      policy,
		RuntimeOnly:      *runtimeOnly,
		OnProgress:       newCLIProgressReporter(os.Stderr),
	})
	res, err := b.BuildGraph(ctx, g)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	for _, id := range res.Order {
		nr := res.Nodes[id]
		var outParts []string
		var names []string
		for k := range nr.Outputs {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			h := nr.Outputs[k]
			if len(h) > 19 {
				h = h[:19]
			}
			outParts = append(outParts, k+"="+h)
		}
		extra := ""
		if nr.LibDir != "" {
			extra = " libdir=" + nr.LibDir
		}
		fmt.Printf("%-12s %s:%s (%s) %s%s\n", nr.Status, nr.Package, nr.Version, nr.Kind, strings.Join(outParts, " "), extra)
	}
	return nil
}

func cmdStore(args []string) error {
	if len(args) == 0 || args[0] != "ls" {
		return fmt.Errorf("usage: bomtree store ls [--store DIR]")
	}
	fs := flag.NewFlagSet("store ls", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	for _, section := range []string{"src", "pkg", "realisations"} {
		dir := filepath.Join(*storeDir, section)
		entries, err := os.ReadDir(dir)
		fmt.Printf("=== %s ===\n", section)
		if err != nil {
			if os.IsNotExist(err) {
				fmt.Println("(empty)")
				continue
			}
			return err
		}
		if len(entries) == 0 {
			fmt.Println("(empty)")
			continue
		}
		for _, e := range entries {
			fmt.Println(e.Name())
		}
	}
	return nil
}

func buildClosureHelper(
	ctx context.Context,
	storeDir, targetArch, wsFile, shellName string,
	hostToolchain bool,
	withUserTools bool,
	userToolsFile string,
	ensureInteractiveShell bool,
	remote *cache.Client,
	policy *cache.TrustPolicy,
	cliRefs []string,
) (st *store.Store, cfsPath, usrDir string, tree *composefs.MergedTree, manifests []*store.Manifest, pkgHashes []string, env map[string]string, err error) {
	refs := append([]string(nil), cliRefs...)
	var aliases map[string]string
	var overrides []eval.OverrideRule
	env = make(map[string]string)

	host := eval.HostPlatform()
	target := host
	if targetArch != "" {
		target, err = eval.ParseArch(targetArch)
		if err != nil {
			return nil, "", "", nil, nil, nil, nil, err
		}
	}

	var ws *eval.WorkspaceConfig
	if wsFile != "" {
		var evalErr error
		ws, evalErr = eval.EvalWorkspace(wsFile)
		if evalErr != nil {
			return nil, "", "", nil, nil, nil, nil, evalErr
		}
		aliases = ws.Aliases()
		overrides = ws.Overrides
		if len(refs) == 0 {
			if sh, ok := ws.Shells[shellName]; ok {
				refs = append(refs, sh.Packages...)
				for k, v := range sh.Env {
					env[k] = v
				}
			} else if len(ws.Shells) == 1 {
				for _, sh := range ws.Shells {
					refs = append(refs, sh.Packages...)
					for k, v := range sh.Env {
						env[k] = v
					}
				}
			} else if ws.System != nil {
				refs = append(refs, ws.System.ResolvedPackages()...)
				for k, v := range ws.System.Env {
					env[k] = v
				}
			} else {
				return nil, "", "", nil, nil, nil, nil, fmt.Errorf("workspace %s has no shell %q", wsFile, shellName)
			}
		}
	}

	// Optional personal user-tools overlay (~/.config/bomtree/shell.bt) — never touches bomtree.lock.
	if withUserTools {
		ut, utErr := shell.LoadUserTools(userToolsFile)
		if utErr != nil {
			return nil, "", "", nil, nil, nil, nil, fmt.Errorf("loading user tools: %w", utErr)
		}
		if aliases == nil {
			aliases = make(map[string]string)
		}
		for k, v := range ut.Aliases() {
			if _, exists := aliases[k]; !exists {
				aliases[k] = v
			}
		}
		for _, sh := range ut.Shells {
			refs = append(refs, sh.Packages...)
		}
	}

	if len(refs) == 0 {
		return nil, "", "", nil, nil, nil, nil, fmt.Errorf("no packages specified for shell closure")
	}

	mgr := repo.NewManager(storeDir, aliases)
	pins := make(map[string]repo.ResolvedRepo)
	if ws != nil {
		pins, err = resolveWorkspaceRepos(ctx, mgr, ws)
		if err != nil {
			return nil, "", "", nil, nil, nil, nil, err
		}
	}
	ev := eval.NewEvaluator(mgr, host, target, overrides, pins)
	ev.DefaultRevs = defaultImplicitRevs(wsFile)
	g, err := ev.EvalRefs(ctx, refs)
	if err != nil {
		return nil, "", "", nil, nil, nil, nil, err
	}

	st = store.New(storeDir)
	b := builder.New(st, builder.Options{
		AllowHostUsr:     hostToolchain,
		HostProvidedPkgs: parseHostPkgs(hostToolchain, "gcc,glibc"),
		RemoteCache:      remote,
		TrustPolicy:      policy,
		RuntimeOnly:      true,
		OnProgress:       newCLIProgressReporter(os.Stderr),
	})
	bres, err := b.BuildGraph(ctx, g)
	if err != nil {
		return nil, "", "", nil, nil, nil, nil, err
	}

	rc, err := builder.CollectRuntimeClosure(g, bres, st, builder.RuntimeClosureOptions{
		AllowIncompleteClosure: hostToolchain,
	})
	if err != nil {
		return nil, "", "", nil, nil, nil, nil, err
	}
	manifests = rc.Manifests
	pkgHashes = rc.PkgHashes

	if ensureInteractiveShell && !hostToolchain && target.OS == "linux" {
		manifests, pkgHashes = appendInteractiveShellFallback(st, target.Arch, manifests, pkgHashes)
	}

	cfsPath, tree, _, err = composefs.CompileOrGet(st, manifests)
	if err != nil {
		return nil, "", "", nil, nil, nil, nil, err
	}
	return st, cfsPath, usrDir, tree, manifests, pkgHashes, env, nil
}

func manifestHasShell(m *store.Manifest) bool {
	if m == nil {
		return false
	}
	for _, e := range m.Entries {
		if e.Type != "reg" && e.Type != "symlink" {
			continue
		}
		clean := path.Clean(filepath.ToSlash(e.Path))
		if clean == "usr/bin/bash" || clean == "usr/bin/sh" {
			return true
		}
	}
	return false
}

func manifestsConflict(existing []*store.Manifest, candidate *store.Manifest) bool {
	if candidate == nil {
		return false
	}
	idx := make(map[string]store.Entry)
	for _, m := range existing {
		if m == nil {
			continue
		}
		for _, e := range m.Entries {
			if e.Type == "dir" {
				continue
			}
			clean := path.Clean(filepath.ToSlash(e.Path))
			if clean == "." || clean == "" {
				continue
			}
			idx[clean] = e
		}
	}
	for _, e := range candidate.Entries {
		if e.Type == "dir" {
			continue
		}
		clean := path.Clean(filepath.ToSlash(e.Path))
		if clean == "." || clean == "" {
			continue
		}
		if prev, ok := idx[clean]; ok {
			if prev.Type != e.Type || prev.Mode != e.Mode || prev.Size != e.Size || prev.SHA256 != e.SHA256 || prev.Target != e.Target {
				return true
			}
		}
	}
	return false
}

func appendInteractiveShellFallback(st *store.Store, arch string, manifests []*store.Manifest, pkgHashes []string) ([]*store.Manifest, []string) {
	for _, m := range manifests {
		if manifestHasShell(m) {
			return manifests, pkgHashes
		}
	}
	baseMeta, err := st.ReadBootstrapBase(arch)
	if err != nil || len(baseMeta.ShellPackages) == 0 {
		return manifests, pkgHashes
	}
	seenOut := make(map[string]bool, len(pkgHashes))
	for _, h := range pkgHashes {
		seenOut[h] = true
	}
	for _, h := range baseMeta.ShellPackages {
		if h == "" || seenOut[h] {
			continue
		}
		m, err := st.ReadPkgManifestByHash(h, "out")
		if err != nil {
			continue
		}
		if manifestsConflict(manifests, m) {
			continue
		}
		manifests = append(manifests, m)
		pkgHashes = append(pkgHashes, h)
		seenOut[h] = true
	}
	return manifests, pkgHashes
}

func launchWithDaemonOrFallback(
	ctx context.Context,
	st *store.Store,
	runDir, socketPath string,
	tree *composefs.MergedTree,
	manifests []*store.Manifest,
	allowHostUsr bool,
	command []string,
	env map[string]string,
) (int, error) {
	usrDir := ""
	if daemon.Available(socketPath) {
		client := daemon.NewClient(socketPath)
		prep, err := client.PrepareMount(tree.ClosureHash)
		if err == nil {
			defer func() { _ = client.ReleaseMount(prep.MountID) }()
			if prep.KernelEROFS && prep.UsrMountPath != "" {
				usrDir = prep.UsrMountPath
			}
		}
	}
	if usrDir == "" {
		// Unprivileged rootless fallback: materialize deduplicated /usr tree.
		var err error
		usrDir, _, _, err = composefs.MaterializeUsrTree(st, manifests)
		if err != nil {
			return 125, err
		}
	}
	return shell.Launch(ctx, shell.LaunchConfig{
		StoreDir:     st.Root,
		RunDir:       runDir,
		ClosureHash:  tree.ClosureHash,
		UsrDir:       usrDir,
		AllowHostUsr: allowHostUsr,
		Command:      command,
		Env:          env,
	})
}

func cmdShell(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("shell", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	runDir := fs.String("run-dir", defaultRunDir(), "path to Bomtree runtime directory")
	socketPath := fs.String("socket", daemon.DefaultSocketPath, "path to bomtreed Unix socket")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "workspace Starlark file (defaults to ./bomtree.bt if present)")
	shellName := fs.String("name", "dev", "shell name in bomtree.bt")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL (file://, http(s)://, s3://; env BOMTREE_CACHE or cache.bt)")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy (required with --cache; env BOMTREE_KEYS or cache.bt)")
	withUserTools := fs.Bool("with-user-tools", false, "layer personal CLI tools from ~/.config/bomtree/shell.bt")
	userToolsFile := fs.String("user-tools", "", "explicit path to user tools Starlark file")
	pinName := fs.String("pin", "", "persist closure as a GC root pin under this name")
	hostToolchain := fs.Bool("host-toolchain", false, "layer host /usr underneath sandbox/shell /usr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	remote, policy, err := resolveRemoteCache(fs, *cacheURL, *keysFile)
	if err != nil {
		return err
	}
	refs := fs.Args()
	effectiveWS := defaultWorkspaceFile(*wsFile)

	st, _, _, tree, manifests, pkgHashes, env, err := buildClosureHelper(
		ctx, *storeDir, *targetArch, effectiveWS, *shellName, *hostToolchain, *withUserTools, *userToolsFile, true, remote, policy, refs,
	)
	if err != nil {
		return err
	}

	if *pinName != "" {
		if _, err := gc.RegisterPin(st.Root, gc.RootRecord{
			Name:      *pinName,
			Kind:      "pin",
			Closures:  []string{tree.ClosureHash},
			PkgHashes: pkgHashes,
		}); err != nil {
			return fmt.Errorf("pinning shell %q: %w", *pinName, err)
		}
	}

	code, err := launchWithDaemonOrFallback(ctx, st, *runDir, *socketPath, tree, manifests, *hostToolchain, nil, env)
	if err != nil {
		return err
	}
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	runDir := fs.String("run-dir", defaultRunDir(), "path to Bomtree runtime directory")
	socketPath := fs.String("socket", daemon.DefaultSocketPath, "path to bomtreed Unix socket")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "workspace Starlark file (defaults to ./bomtree.bt if present)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL (file://, http(s)://, s3://; env BOMTREE_CACHE or cache.bt)")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy (required with --cache; env BOMTREE_KEYS or cache.bt)")
	hostToolchain := fs.Bool("host-toolchain", false, "layer host /usr underneath sandbox/shell /usr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	remote, policy, err := resolveRemoteCache(fs, *cacheURL, *keysFile)
	if err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return fmt.Errorf("usage: bomtree run [flags] <ref> -- <cmd> [args...]")
	}
	pkgRef := rest[0]
	cmdArgs := rest[1:]
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		return fmt.Errorf("usage: bomtree run [flags] <ref> -- <cmd> [args...]")
	}

	st, _, _, tree, manifests, _, env, err := buildClosureHelper(
		ctx, *storeDir, *targetArch, defaultWorkspaceFile(*wsFile), "", *hostToolchain, false, "", false, remote, policy, []string{pkgRef},
	)
	if err != nil {
		return err
	}

	code, err := launchWithDaemonOrFallback(ctx, st, *runDir, *socketPath, tree, manifests, *hostToolchain, cmdArgs, env)
	if err != nil {
		return err
	}
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

func cmdGC(args []string) error {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	runDir := fs.String("run-dir", defaultRunDir(), "path to Bomtree runtime directory")
	socketPath := fs.String("socket", daemon.DefaultSocketPath, "path to bomtreed Unix socket")
	grace := fs.Duration("grace", 60*time.Second, "skip unreferenced objects newer than this duration")
	dryRun := fs.Bool("dry-run", false, "report what would be removed without deleting anything")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rep *gc.Report
	var err error
	if daemon.Available(*socketPath) {
		rep, err = daemon.NewClient(*socketPath).GC(*grace, *dryRun)
	} else {
		rep, err = gc.Run(gc.Options{
			StoreDir:    *storeDir,
			RunDir:      *runDir,
			GracePeriod: *grace,
			DryRun:      *dryRun,
		})
	}
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	algo := fs.String("algo", store.AlgoHybrid, "signature algorithm (ed25519+ml-dsa-65, ml-dsa-65, ed25519)")
	outPriv := fs.String("out-priv", "builder.key", "output path for private key (written with 0600)")
	outPub := fs.String("out-pub", "builder.pub", "output path for public key (written with 0644)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		pub  *store.Verifier
		priv *store.Signer
		err  error
	)
	switch *algo {
	case store.AlgoHybrid:
		pub, priv, err = store.GenerateHybridKeyPair(nil)
	case store.AlgoMLDSA65:
		pub, priv, err = store.GenerateMLDSA65KeyPair(nil)
	case store.AlgoEd25519:
		pub, priv, err = store.GenerateEd25519KeyPair(nil)
	default:
		return fmt.Errorf("unsupported algorithm %q (supported: %s, %s, %s)",
			*algo, store.AlgoHybrid, store.AlgoMLDSA65, store.AlgoEd25519)
	}
	if err != nil {
		return err
	}
	if err := store.WriteKeyPair(*outPriv, *outPub, pub, priv); err != nil {
		return err
	}
	fmt.Printf("Generated %s keypair: private=%s (0600) public=%s (0644)\n", *algo, *outPriv, *outPub)
	return nil
}

func cmdCache(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: bomtree cache <push|pull|sign-and-push> [flags] ...")
	}
	switch args[0] {
	case "push":
		fs := flag.NewFlagSet("cache push", flag.ContinueOnError)
		cacheURL := fs.String("cache", "", "remote cache URL (file://, http(s)://, s3://)")
		storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
		signKeyPath := fs.String("sign-key", "", "optional path to private signing key file")
		builderID := fs.String("builder-id", "local", "builder identifier recorded in signature")
		keyID := fs.String("key-id", "local", "key identifier matching keys.bt")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *cacheURL == "" || fs.NArg() == 0 {
			return fmt.Errorf("usage: bomtree cache push --cache <url> [--store DIR] [--sign-key FILE] [--builder-id ID] [--key-id ID] <input-hash>...")
		}
		client, err := cache.NewClient(*cacheURL)
		if err != nil {
			return err
		}
		var signer *store.Signer
		if *signKeyPath != "" {
			signer, err = store.LoadPrivateKeyFile(*signKeyPath)
			if err != nil {
				return err
			}
		}
		st := store.New(*storeDir)
		for _, inHash := range fs.Args() {
			stats, err := client.PushRealisation(ctx, st, inHash, signer, *builderID, *keyID)
			if err != nil {
				return err
			}
			fmt.Printf("pushed %s (blobs=%d skipped=%d manifests=%d merged_sigs=%d)\n",
				inHash, stats.UploadedBlobs, stats.SkippedBlobs, stats.UploadedManifests, stats.MergedSignatures)
		}
		return nil

	case "pull":
		fs := flag.NewFlagSet("cache pull", flag.ContinueOnError)
		cacheURL := fs.String("cache", "", "remote cache URL (file://, http(s)://, s3://)")
		keysFile := fs.String("keys", "", "path to keys.bt trust policy")
		storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
		splitsFlag := fs.String("splits", "", "comma-separated output splits to pull (default: all)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *cacheURL == "" || *keysFile == "" || fs.NArg() != 1 {
			return fmt.Errorf("usage: bomtree cache pull --cache <url> --keys <keys.bt> [--store DIR] [--splits out,dev] <input-hash>")
		}
		client, err := cache.NewClient(*cacheURL)
		if err != nil {
			return err
		}
		policy, err := cache.EvalTrustPolicy(*keysFile)
		if err != nil {
			return err
		}
		var splits []string
		for _, s := range strings.Split(*splitsFlag, ",") {
			if s = strings.TrimSpace(s); s != "" {
				splits = append(splits, s)
			}
		}
		st := store.New(*storeDir)
		r, stats, err := client.PullRealisation(ctx, st, fs.Arg(0), policy, splits...)
		if err != nil {
			return err
		}
		fmt.Printf("pulled %s (%s:%s, blobs=%d skipped_blobs=%d manifests=%d skipped_manifests=%d)\n",
			r.InputHash, r.Package, r.Version, stats.DownloadedBlobs, stats.SkippedBlobs, stats.DownloadedManifests, stats.SkippedManifests)
		return nil

	case "sign-and-push":
		fs := flag.NewFlagSet("cache sign-and-push", flag.ContinueOnError)
		fromDir := fs.String("from", "", "local directory cache containing unsigned realisations/ and pkg/")
		cacheURL := fs.String("cache", "", "remote cache URL (file://, http(s)://, s3://)")
		signKeyPath := fs.String("sign-key", "", "path to private signing key file (required)")
		builderID := fs.String("builder-id", "local", "builder identifier recorded in signature")
		keyID := fs.String("key-id", "local", "key identifier matching keys.bt")
		allowHashesFile := fs.String("allow-hashes", "", "optional file listing allowed input hashes (one per line)")
		asJSON := fs.Bool("json", false, "print signed/pushed results as JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *fromDir == "" || *cacheURL == "" || *signKeyPath == "" || fs.NArg() != 0 {
			return fmt.Errorf("usage: bomtree cache sign-and-push --from <dir> --cache <url> --sign-key <file> [--builder-id ID] [--key-id ID] [--allow-hashes FILE] [--json]")
		}
		var allowHashes map[string]bool
		if *allowHashesFile != "" {
			raw, err := os.ReadFile(*allowHashesFile)
			if err != nil {
				return fmt.Errorf("reading --allow-hashes %s: %w", *allowHashesFile, err)
			}
			allowHashes = make(map[string]bool)
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				allowHashes["sha256:"+store.TrimHashPrefix(line)] = true
			}
		}
		signer, err := store.LoadPrivateKeyFile(*signKeyPath)
		if err != nil {
			return err
		}
		client, err := cache.NewClient(*cacheURL)
		if err != nil {
			return err
		}
		results, err := client.SignAndPushFromDir(ctx, *fromDir, signer, *builderID, *keyID, allowHashes)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(results)
		}
		for _, res := range results {
			fmt.Printf("signed & pushed %s (%s:%s, blobs=%d skipped=%d manifests=%d merged_sigs=%d)\n",
				res.InputHash, res.Package, res.Version,
				res.Stats.UploadedBlobs, res.Stats.SkippedBlobs, res.Stats.UploadedManifests, res.Stats.MergedSignatures)
		}
		return nil

	default:
		return fmt.Errorf("unknown cache subcommand %q (expected push, pull, or sign-and-push)", args[0])
	}
}

func cmdSBOM(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "workspace Starlark file (defaults to /etc/bomtree/system.bt with --system, else ./bomtree.bt if present)")
	lockPath := fs.String("lock", "", "optional lockfile path (used with --system or when no refs given)")
	systemMode := fs.Bool("system", false, "export SBOM for the declared system closure")
	format := fs.String("format", "spdx", "output format (spdx or cyclonedx)")
	outFile := fs.String("o", "", "optional output file path (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()

	var g *eval.Graph
	var err error
	if *systemMode || (*lockPath != "" && len(refs) == 0) {
		effectiveLock := *lockPath
		if effectiveLock == "" && *wsFile == "" {
			effectiveLock = "/etc/bomtree/system.lock"
		}
		if effectiveLock != "" {
			if lf, readErr := lockfile.Read(effectiveLock); readErr == nil {
				g = lockfile.ToGraph(lf)
			} else if *lockPath != "" {
				return readErr
			}
		}
		if g == nil {
			effectiveWS := *wsFile
			if effectiveWS == "" {
				effectiveWS = "/etc/bomtree/system.bt"
			}
			ws, evalErr := eval.EvalWorkspace(effectiveWS)
			if evalErr != nil {
				return evalErr
			}
			sysPkgs := ws.System.ResolvedPackages()
			if len(sysPkgs) == 0 {
				return fmt.Errorf("workspace %s defines no system packages", effectiveWS)
			}
			g, err = evalGraphHelper(ctx, *storeDir, *targetArch, effectiveWS, sysPkgs)
			if err != nil {
				return err
			}
		}
	} else {
		if len(refs) == 0 {
			return fmt.Errorf("usage: bomtree sbom [--store DIR] [--target ARCH] [-f bomtree.bt] [--system] [--lock FILE] [--format spdx|cyclonedx] [-o FILE] [<ref>...]")
		}
		g, err = evalGraphHelper(ctx, *storeDir, *targetArch, defaultWorkspaceFile(*wsFile), refs)
		if err != nil {
			return err
		}
	}
	st := store.New(*storeDir)

	var out []byte
	switch strings.ToLower(*format) {
	case "spdx", "spdx3":
		out, err = sbom.ExportSPDX3(g, st, sbom.Options{})
	case "cyclonedx", "cdx":
		out, err = sbom.ExportCycloneDX(g, st, sbom.Options{})
	default:
		return fmt.Errorf("unsupported SBOM format %q (expected spdx or cyclonedx)", *format)
	}
	if err != nil {
		return err
	}

	if *outFile != "" {
		if err := os.WriteFile(*outFile, out, 0o644); err != nil {
			return err
		}
		fmt.Printf("Wrote %s (%d bytes)\n", *outFile, len(out))
		return nil
	}
	fmt.Print(string(out))
	return nil
}

func cmdImport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	repoDir := fs.String("repo-dir", ".", "path to Bomtree package repository working tree")
	goproxy := fs.String("goproxy", "https://proxy.golang.org", "GOPROXY URL for go.sum imports")
	cratesURL := fs.String("crates-url", "https://static.crates.io/crates", "crates.io archive base URL for Cargo.lock imports")
	verify := fs.Bool("verify", false, "download and verify Cargo.lock crate checksums during import")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory (used with --verify)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: bomtree import [--repo-dir DIR] [--goproxy URL] [--crates-url URL] [--verify] <go.sum|Cargo.lock>")
	}
	lockPath := fs.Arg(0)
	base := strings.ToLower(filepath.Base(lockPath))

	var rep *importer.ImportReport
	var err error
	switch base {
	case "go.sum":
		rep, err = importer.ImportGoSum(ctx, lockPath, importer.GoSumOptions{
			RepoDir:    *repoDir,
			GoProxyURL: *goproxy,
		})
	case "cargo.lock":
		var st *store.Store
		if *verify {
			st = store.New(*storeDir)
		}
		rep, err = importer.ImportCargoLock(ctx, lockPath, importer.CargoLockOptions{
			RepoDir:       *repoDir,
			CratesBaseURL: *cratesURL,
			Verify:        *verify,
			Store:         st,
		})
	default:
		return fmt.Errorf("unsupported lockfile %q (expected go.sum or Cargo.lock)", lockPath)
	}
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func defaultWorkspaceFile(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if info, err := os.Stat("bomtree.bt"); err == nil && !info.IsDir() {
		return "bomtree.bt"
	}
	return ""
}

func defaultImplicitRevs(wsFile string) map[string]string {
	if wsFile != "" {
		return nil
	}
	return map[string]string{
		"bomtree": repo.DefaultBomtreeRepoRev,
	}
}

func resolveWorkspaceRepos(ctx context.Context, mgr *repo.Manager, ws *eval.WorkspaceConfig) (map[string]repo.ResolvedRepo, error) {
	out := make(map[string]repo.ResolvedRepo, len(ws.Repos))
	var aliases []string
	for k := range ws.Repos {
		aliases = append(aliases, k)
	}
	sort.Strings(aliases)

	for _, alias := range aliases {
		decl := ws.Repos[alias]
		rr, err := mgr.ResolveAndFetch(ctx, alias, decl.Rev, decl.CommitPrefix)
		if err != nil {
			return nil, err
		}
		rr.Alias = alias
		out[alias] = rr
	}
	return out, nil
}

func printTree(g *eval.Graph) {
	for i, rootID := range g.Roots {
		if i > 0 {
			fmt.Println()
		}
		printNode(g.Nodes, rootID, g.RootOutput(i), "", "root", make(map[string]bool))
	}
}

func printNode(nodes map[string]*eval.Node, id, output, indent, edgeKind string, seen map[string]bool) {
	n, ok := nodes[id]
	if !ok {
		fmt.Printf("%s[%s] <missing %s>\n", indent, edgeKind, id)
		return
	}
	feats := ref.FormatEnabledFeatures(n.Features)
	outSuffix := ""
	if output != "" && output != "out" {
		outSuffix = "^" + output
	}
	shortHash := n.InputHash
	if strings.HasPrefix(shortHash, "sha256:") && len(shortHash) > 19 {
		shortHash = shortHash[:19]
	}
	suffix := ""
	if n.OverriddenFrom != "" {
		suffix = " (overridden)"
	}
	seenKey := id + "^" + output
	if seen[seenKey] {
		fmt.Printf("%s[%s] %s:%s%s%s [%s] %s ...%s\n",
			indent, edgeKind, n.Package, n.Version, feats, outSuffix, n.TargetArch, shortHash, suffix)
		return
	}
	seen[seenKey] = true
	fmt.Printf("%s[%s] %s:%s%s%s [%s] %s%s\n",
		indent, edgeKind, n.Package, n.Version, feats, outSuffix, n.TargetArch, shortHash, suffix)
	childIndent := indent + "  "
	for _, dep := range n.BuildDeps {
		for _, split := range n.BuildDepSplits(dep) {
			printNode(nodes, dep, split, childIndent, "build", seen)
		}
	}
	for _, dep := range n.RuntimeOutputsFor(output) {
		targetID := dep.NodeID
		if targetID == "" {
			targetID = id
		}
		targetOut := dep.Output
		if targetOut == "" {
			targetOut = "out"
		}
		printNode(nodes, targetID, targetOut, childIndent, "runtime", seen)
	}
	for _, dep := range n.SourceDeps {
		printNode(nodes, dep, "", childIndent, "source", seen)
	}
}

func printJSON(v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func parseHostPkgs(allowHost bool, csv string) map[string]bool {
	if !allowHost || strings.TrimSpace(csv) == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(csv, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out[p] = true
		}
	}
	return out
}

