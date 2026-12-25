package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/fetch"
	"github.com/bomtree/bomtree-system/internal/lockfile"
	"github.com/bomtree/bomtree-system/internal/ref"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/store"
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

func main() {
	sandbox.MaybeRunInit()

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
	case "store":
		err = cmdStore(args)
	case "lock":
		err = cmdLock(ctx, args)
	case "pin":
		err = cmdPin(ctx, args)
	case "why":
		err = cmdWhy(args)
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
  store ls [--store DIR]           List cached src, pkg, and realisations in /bomtree
  lock [flags]                     Evaluate bomtree.star and write bomtree.lock
  pin [flags]                      Pin bare tags in repos = {...} to <tag>@<7-char-sha>
  why [flags] <pkg[:ver]>          Query reverse dependencies from a lockfile`)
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
	wsFile := fs.String("f", "", "optional workspace Starlark file (e.g. bomtree.star)")
	tree := fs.Bool("tree", false, "print human-readable dependency DAG instead of JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()
	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree eval [--store DIR] [--target ARCH] [-f bomtree.star] [--tree] <ref>...")
	}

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
		aliases   map[string]string
		overrides []eval.OverrideRule
		pins      = make(map[string]repo.ResolvedRepo)
	)
	var mgr *repo.Manager
	if *wsFile != "" {
		ws, err := eval.EvalWorkspace(*wsFile)
		if err != nil {
			return err
		}
		aliases = ws.Aliases()
		overrides = ws.Overrides
		mgr = repo.NewManager(*storeDir, aliases)
		pins, err = resolveWorkspaceRepos(ctx, mgr, ws)
		if err != nil {
			return err
		}
	} else {
		mgr = repo.NewManager(*storeDir, nil)
	}

	ev := eval.NewEvaluator(mgr, host, target, overrides, pins)
	g, err := ev.EvalRefs(ctx, refs)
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
	wsFile := fs.String("f", "bomtree.star", "path to workspace Starlark file")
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
	if ws.System != nil {
		allRefs = append(allRefs, ws.System.Packages...)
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
		n := len(ws.System.Packages)
		systemRoots = append([]string(nil), g.Roots[cursor:cursor+n]...)
	}

	lf := lockfile.FromGraph(pins, ws.Overrides, shells, systemRoots, g)
	if err := lockfile.Write(*outFile, lf); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "Wrote %s (%d repos, %d packages)\n", *outFile, len(lf.Repos), len(lf.Packages))
	return nil
}

func cmdPin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	wsFile := fs.String("f", "bomtree.star", "path to workspace Starlark file")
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
	return ev.EvalRefs(ctx, refs)
}

func cmdFetch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "optional workspace Starlark file (e.g. bomtree.star)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()
	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree fetch [--store DIR] [--target ARCH] [-f bomtree.star] <ref>...")
	}

	g, err := evalGraphHelper(ctx, *storeDir, *targetArch, *wsFile, refs)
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

func cmdBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	wsFile := fs.String("f", "", "optional workspace Starlark file (e.g. bomtree.star)")
	hostToolchain := fs.Bool("host-toolchain", false, "layer host /usr underneath sandbox /usr (Stage-0 / dev mode)")
	asJSON := fs.Bool("json", false, "print build result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()
	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree build [--store DIR] [--target ARCH] [-f bomtree.star] [--host-toolchain] [--json] <ref>...")
	}

	g, err := evalGraphHelper(ctx, *storeDir, *targetArch, *wsFile, refs)
	if err != nil {
		return err
	}
	st := store.New(*storeDir)
	b := builder.New(st, builder.Options{
		AllowHostUsr: *hostToolchain,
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
		printNode(g.Nodes, rootID, "", "root", make(map[string]bool))
	}
}

func printNode(nodes map[string]*eval.Node, id, indent, edgeKind string, seen map[string]bool) {
	n, ok := nodes[id]
	if !ok {
		fmt.Printf("%s[%s] <missing %s>\n", indent, edgeKind, id)
		return
	}
	feats := ref.FormatEnabledFeatures(n.Features)
	shortHash := n.InputHash
	if strings.HasPrefix(shortHash, "sha256:") && len(shortHash) > 19 {
		shortHash = shortHash[:19]
	}
	suffix := ""
	if n.OverriddenFrom != "" {
		suffix = " (overridden)"
	}
	if seen[id] {
		fmt.Printf("%s[%s] %s:%s%s [%s] %s ...%s\n",
			indent, edgeKind, n.Package, n.Version, feats, n.TargetArch, shortHash, suffix)
		return
	}
	seen[id] = true
	fmt.Printf("%s[%s] %s:%s%s [%s] %s%s\n",
		indent, edgeKind, n.Package, n.Version, feats, n.TargetArch, shortHash, suffix)
	childIndent := indent + "  "
	for _, dep := range n.BuildDeps {
		printNode(nodes, dep, childIndent, "build", seen)
	}
	for _, dep := range n.RuntimeDeps {
		printNode(nodes, dep, childIndent, "runtime", seen)
	}
	for _, dep := range n.SourceDeps {
		printNode(nodes, dep, childIndent, "source", seen)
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
