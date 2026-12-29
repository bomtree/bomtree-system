package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/lockfile"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/selfupdate"
	"github.com/bomtree/bomtree-system/internal/sysconfig"
)

func siblingLockPath(wsFile, explicitLock string) string {
	if explicitLock != "" {
		return explicitLock
	}
	ext := filepath.Ext(wsFile)
	if ext == ".bt" {
		return strings.TrimSuffix(wsFile, ".bt") + ".lock"
	}
	return wsFile + ".lock"
}

func lockWorkspaceSystem(ctx context.Context, storeDir, wsFile, lockOut, targetArch string) error {
	ws, err := eval.EvalWorkspace(wsFile)
	if err != nil {
		return err
	}
	host := eval.HostPlatform()
	target := host
	if targetArch != "" {
		target, err = eval.ParseArch(targetArch)
		if err != nil {
			return err
		}
	}
	mgr := repo.NewManager(storeDir, ws.Aliases())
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
	cursor := 0
	shells := make(map[string][]string, len(ws.Shells))
	for _, name := range ws.SortedShellNames() {
		n := len(ws.Shells[name].Packages)
		shells[name] = append([]string(nil), g.Roots[cursor:cursor+n]...)
		cursor += n
	}
	var sysRoots []string
	if ws.System != nil {
		n := len(sysPkgRefs)
		sysRoots = append([]string(nil), g.Roots[cursor:cursor+n]...)
	}
	lf := lockfile.FromGraph(pins, ws.Overrides, shells, sysRoots, g)
	return lockfile.Write(lockOut, lf)
}

func cmdInstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	lockPath := fs.String("lock", "", "path to system.lock output (defaults to sibling of -f)")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	dryRun := fs.Bool("dry-run", false, "print updated system.bt without writing or applying")
	skipApply := fs.Bool("no-apply", false, "update system.bt and lockfile without activating a new generation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refs := fs.Args()
	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree install [flags] <ref>...")
	}

	added, updated, err := sysconfig.AddPackages(*wsFile, refs)
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Printf("Would add %d package(s) to %s: %v\n", len(added), *wsFile, added)
		fmt.Print(string(updated))
		return nil
	}
	if len(added) > 0 {
		if err := sysconfig.WriteAtomic(*wsFile, updated); err != nil {
			return err
		}
		fmt.Printf("Added to %s: %s\n", *wsFile, strings.Join(added, ", "))
	} else {
		fmt.Printf("All requested package(s) already declared in %s\n", *wsFile)
	}
	outLock := siblingLockPath(*wsFile, *lockPath)
	if err := lockWorkspaceSystem(ctx, *storeDir, *wsFile, outLock, *targetArch); err != nil {
		return fmt.Errorf("updating lockfile %s: %w", outLock, err)
	}
	fmt.Printf("Updated lockfile %s\n", outLock)
	if *skipApply {
		return nil
	}
	return cmdApply(ctx, []string{
		"-f", *wsFile,
		"--store", *storeDir,
		"--etc", *etcDir,
		"--var-lib", *varLibDir,
		"--boot", *bootDir,
		"--target", *targetArch,
	})
}

func cmdRemove(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	lockPath := fs.String("lock", "", "path to system.lock output (defaults to sibling of -f)")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	dryRun := fs.Bool("dry-run", false, "print updated system.bt without writing or applying")
	skipApply := fs.Bool("no-apply", false, "update system.bt and lockfile without activating a new generation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	queries := fs.Args()
	if len(queries) == 0 {
		return fmt.Errorf("usage: bomtree remove [flags] <pkg>...")
	}

	removed, updated, err := sysconfig.RemovePackages(*wsFile, queries)
	if err != nil {
		return err
	}
	if len(removed) == 0 {
		return fmt.Errorf("no packages matching %v found in %s", queries, *wsFile)
	}
	if *dryRun {
		fmt.Printf("Would remove %d package(s) from %s: %v\n", len(removed), *wsFile, removed)
		fmt.Print(string(updated))
		return nil
	}
	if err := sysconfig.WriteAtomic(*wsFile, updated); err != nil {
		return err
	}
	fmt.Printf("Removed from %s: %s\n", *wsFile, strings.Join(removed, ", "))

	outLock := siblingLockPath(*wsFile, *lockPath)
	if err := lockWorkspaceSystem(ctx, *storeDir, *wsFile, outLock, *targetArch); err != nil {
		return fmt.Errorf("updating lockfile %s: %w", outLock, err)
	}
	if *skipApply {
		return nil
	}
	// If no packages remain, skip apply cleanly (previous generation remains active for rollback).
	ws, err := eval.EvalWorkspace(*wsFile)
	if err == nil && (ws.System == nil || len(ws.System.ResolvedPackages()) == 0) {
		fmt.Println("No system packages remain in system.bt; skipped activation (previous generation kept).")
		return nil
	}
	return cmdApply(ctx, []string{
		"-f", *wsFile,
		"--store", *storeDir,
		"--etc", *etcDir,
		"--var-lib", *varLibDir,
		"--boot", *bootDir,
		"--target", *targetArch,
	})
}

func cmdUpgrade(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	lockPath := fs.String("lock", "", "path to system.lock output (defaults to sibling of -f)")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	noSelfUpdate := fs.Bool("no-self-update", false, "skip checking for bomtree/bomtreed updates")
	var yes bool
	fs.BoolVar(&yes, "y", false, "install new bomtree/bomtreed version without prompting")
	fs.BoolVar(&yes, "yes", false, "install new bomtree/bomtreed version without prompting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	wsExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "f" {
			wsExplicit = true
		}
	})

	hasSystemManifest := wsExplicit
	if !hasSystemManifest {
		_, statErr := os.Stat(*wsFile)
		hasSystemManifest = !os.IsNotExist(statErr)
	}

	if !*noSelfUpdate {
		updatedPath, err := maybeSelfUpdateBeforeUpgrade(ctx, os.Stdin, os.Stderr, yes, selfupdate.Options{})
		if err != nil {
			return err
		}
		if updatedPath != "" && hasSystemManifest {
			reexecArgs := append([]string{updatedPath, "upgrade", "--no-self-update"}, args...)
			return syscall.Exec(updatedPath, reexecArgs, os.Environ())
		}
	}

	refreshed, refreshErrs := repo.NewManager(*storeDir, nil).RefreshMirrors(ctx)
	for _, refreshErr := range refreshErrs {
		fmt.Fprintf(os.Stderr, "warning: %v\n", refreshErr)
	}
	if refreshed > 0 {
		fmt.Printf("Refreshed %d cached repository mirror(s).\n", refreshed)
	}

	if !wsExplicit && !hasSystemManifest {
		fmt.Println("No /etc/bomtree/system.bt found; skipping OS generation upgrade.")
		return nil
	}

	outLock := siblingLockPath(*wsFile, *lockPath)
	if err := lockWorkspaceSystem(ctx, *storeDir, *wsFile, outLock, *targetArch); err != nil {
		return fmt.Errorf("updating lockfile %s: %w", outLock, err)
	}
	fmt.Printf("Updated lockfile %s\n", outLock)
	return cmdApply(ctx, []string{
		"-f", *wsFile,
		"--store", *storeDir,
		"--etc", *etcDir,
		"--var-lib", *varLibDir,
		"--boot", *bootDir,
		"--target", *targetArch,
	})
}

func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	lockPath := fs.String("l", "bomtree.lock", "path to lockfile")
	systemMode := fs.Bool("system", false, "audit /etc/bomtree/system.lock")
	advisoryFile := fs.String("advisory", "", "optional path to JSON advisory list")
	asJSON := fs.Bool("json", false, "print findings as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	effectiveLock := *lockPath
	if *systemMode && effectiveLock == "bomtree.lock" {
		effectiveLock = "/etc/bomtree/system.lock"
	}
	lf, err := lockfile.Read(effectiveLock)
	if err != nil {
		return err
	}

	var findings []lockfile.Finding
	if *advisoryFile != "" {
		advs, err := lockfile.ReadAdvisories(*advisoryFile)
		if err != nil {
			return err
		}
		findings = append(findings, lockfile.Audit(lf, advs)...)
	}
	if fs.NArg() > 0 {
		findings = append(findings, lockfile.AuditQueries(lf, fs.Args())...)
	}
	if *advisoryFile == "" && fs.NArg() == 0 {
		return fmt.Errorf("usage: bomtree audit [-l bomtree.lock | --system] [--advisory FILE.json] [--json] [<pkg[:ver]>...]")
	}

	if *asJSON {
		return printJSON(findings)
	}
	if len(findings) == 0 {
		fmt.Printf("No matching advisories or packages found in %s.\n", effectiveLock)
		return nil
	}
	for _, f := range findings {
		sev := f.Severity
		if sev == "" {
			sev = "INFO"
		}
		fmt.Printf("[%s] %s: %s:%s\n", sev, f.AdvisoryID, f.TargetPackage, f.TargetVersion)
		if f.Summary != "" {
			fmt.Printf("  %s\n", f.Summary)
		}
		if len(f.AffectedRoots) > 0 {
			fmt.Printf("  affected roots: %s\n", strings.Join(f.AffectedRoots, ", "))
		}
		for _, e := range f.DirectDependents {
			fmt.Printf("  <- %s:%s (%s)\n", e.FromPackage, e.FromVersion, e.Kind)
		}
	}
	// Exit cleanly or signal presence? Match standard info output cleanly without unexpected hard fail.
	_ = os.Stdout.Sync()
	return nil
}
