package main

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/bomtree/bomtree-system/internal/importer"
	"github.com/bomtree/bomtree-system/internal/store"
)

func cmdBumpDep(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bump-dep", flag.ContinueOnError)
	repoDir := fs.String("repo-dir", ".", "path to Bomtree package repository working tree")
	pkgVersion := fs.String("pkg-version", "", "target package version in BUILD.bt (defaults to sole/default version)")
	patchName := fs.String("patch-name", "", "output patch filename (defaults to bump-<dep>-<ver>.patch)")
	fixesFlag := fs.String("fixes", "", "comma-separated CVE IDs to tag on the generated patch(...) declaration")
	noPatch := fs.Bool("no-patch", false, "skip writing a lockfile .patch file (still updates sources/ and BUILD.bt deps)")
	goproxy := fs.String("goproxy", "https://proxy.golang.org", "GOPROXY URL for Go module resolution and imports")
	cratesURL := fs.String("crates-url", "https://static.crates.io/crates", "crates.io archive base URL for Cargo.lock imports")
	verify := fs.Bool("verify", false, "download and verify Cargo.lock crate checksums during import")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	goBin := fs.String("go-bin", "go", "path to go binary")
	cargoBin := fs.String("cargo-bin", "cargo", "path to cargo binary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("usage: bomtree bump-dep [flags] <pkg> <dep>@<new_ver>")
	}
	pkg := fs.Arg(0)
	depSpec := fs.Arg(1)
	atIdx := strings.LastIndex(depSpec, "@")
	if atIdx <= 0 || atIdx == len(depSpec)-1 {
		return fmt.Errorf("invalid dependency spec %q (expected <dep>@<new_ver>)", depSpec)
	}
	dep := depSpec[:atIdx]
	newVer := depSpec[atIdx+1:]

	var fixes []string
	if strings.TrimSpace(*fixesFlag) != "" {
		for _, part := range strings.Split(*fixesFlag, ",") {
			id := strings.TrimSpace(part)
			if id != "" {
				fixes = append(fixes, id)
			}
		}
	}

	var st *store.Store
	if *storeDir != "" {
		st = store.New(*storeDir)
	}
	rep, err := importer.BumpDep(ctx, importer.BumpDepOptions{
		RepoDir:       *repoDir,
		Package:       pkg,
		PkgVersion:    *pkgVersion,
		Dep:           dep,
		NewVersion:    newVer,
		PatchName:     *patchName,
		Fixes:         fixes,
		NoPatch:       *noPatch,
		GoProxyURL:    *goproxy,
		CratesBaseURL: *cratesURL,
		Verify:        *verify,
		Store:         st,
		GoBin:         *goBin,
		CargoBin:      *cargoBin,
	})
	if err != nil {
		return err
	}
	return printJSON(rep)
}
