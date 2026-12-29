package importer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/fetch"
	"github.com/bomtree/bomtree-system/internal/ref"
	"github.com/bomtree/bomtree-system/internal/store"
	"go.starlark.net/syntax"
)

// BumpDepOptions configures an authoring-time dependency bump on a go_binary or cargo_binary recipe.
type BumpDepOptions struct {
	RepoDir       string
	Package       string
	PkgVersion    string
	Dep           string
	NewVersion    string
	PatchName     string
	Fixes         []string
	NoPatch       bool
	GoProxyURL    string
	CratesBaseURL string
	Verify        bool
	Store         *store.Store
	GoBin         string
	CargoBin      string
	ExtraEnv      []string
}

// BumpDepReport summarizes a completed bump-dep operation.
type BumpDepReport struct {
	Package        string   `json:"package"`
	PkgVersion     string   `json:"pkg_version"`
	Ecosystem      string   `json:"ecosystem"`
	Dep            string   `json:"dep"`
	OldVersion     string   `json:"old_version,omitempty"`
	NewVersion     string   `json:"new_version"`
	PatchFile      string   `json:"patch_file,omitempty"`
	BuildFile      string   `json:"build_file"`
	AddedDeps      []string `json:"added_deps,omitempty"`
	RemovedDeps    []string `json:"removed_deps,omitempty"`
	SourcesUpdated int      `json:"sources_updated"`
	VersionsAdded  int      `json:"versions_added"`
}

type parsedBinaryCall struct {
	ecosystem   string // "go" or "cargo"
	depKwarg    string // "go_deps" or "crate_deps"
	version     string
	isDefault   bool
	src         eval.SourceSpec
	patches     []PatchDecl
	call        *syntax.CallExpr
	depsKwarg   *syntax.BinaryExpr
	depsList    *syntax.ListExpr
	patchKwarg  *syntax.BinaryExpr
	patchList   *syntax.ListExpr
}

// BumpDep unpacks a package's upstream source (plus existing patches), runs the real
// Go (`go get`) or Cargo (`cargo update --precise`) resolver online, generates and
// verifies a lockfile unified diff patch, imports newly added dependency versions into
// sources/, and rewrites the package's BUILD.bt dependency and patch lists.
func BumpDep(ctx context.Context, opts BumpDepOptions) (*BumpDepReport, error) {
	if opts.RepoDir == "" {
		return nil, fmt.Errorf("RepoDir is required")
	}
	if opts.Package == "" {
		return nil, fmt.Errorf("Package is required")
	}
	if opts.Dep == "" {
		return nil, fmt.Errorf("Dep is required")
	}
	if opts.NewVersion == "" {
		return nil, fmt.Errorf("NewVersion is required")
	}
	if opts.GoProxyURL == "" {
		opts.GoProxyURL = "https://proxy.golang.org"
	}
	if opts.CratesBaseURL == "" {
		opts.CratesBaseURL = "https://static.crates.io/crates"
	}
	if opts.GoBin == "" {
		opts.GoBin = "go"
	}
	if opts.CargoBin == "" {
		opts.CargoBin = "cargo"
	}

	buildRel, err := ref.PackageToFilePath(opts.Package)
	if err != nil {
		return nil, err
	}
	buildPath := filepath.Join(opts.RepoDir, filepath.FromSlash(buildRel))
	pkgDir := filepath.Dir(buildPath)

	rawBuild, err := os.ReadFile(buildPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", buildRel, err)
	}
	target, err := parseTargetBinaryCall(buildPath, rawBuild, opts.PkgVersion)
	if err != nil {
		return nil, err
	}

	cleanNewVer := strings.TrimPrefix(opts.NewVersion, "v")
	if target.ecosystem == "go" && cleanNewVer == "" {
		return nil, fmt.Errorf("invalid target version %q", opts.NewVersion)
	}

	patchName := opts.PatchName
	if patchName == "" {
		base := path.Base(opts.Dep)
		patchName = fmt.Sprintf("bump-%s-%s.patch", sanitizePatchSlug(base), sanitizePatchSlug(cleanNewVer))
	}
	if !strings.HasSuffix(patchName, ".patch") {
		return nil, fmt.Errorf("patch name %q must end with .patch", patchName)
	}
	if strings.Contains(patchName, "/") || strings.Contains(patchName, "\\") || strings.Contains(patchName, "..") {
		return nil, fmt.Errorf("invalid patch name %q", patchName)
	}

	st := opts.Store
	if st == nil {
		tmpStore, err := os.MkdirTemp("", "bomtree-bump-store-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmpStore)
		st = store.New(tmpStore)
	}

	workDir, err := os.MkdirTemp("", "bomtree-bump-work-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(workDir)

	origDir := filepath.Join(workDir, "orig")
	modDir := filepath.Join(workDir, "mod")

	srcManifest, err := fetch.FetchSource(
		ctx, st, opts.Package, target.version, "NOASSERTION",
		fmt.Sprintf("pkg:bomtree/%s@%s", opts.Package, target.version),
		target.src,
	)
	if err != nil {
		return nil, fmt.Errorf("fetching source for %s:%s: %w", opts.Package, target.version, err)
	}
	if err := st.MaterializeManifest(srcManifest, origDir); err != nil {
		return nil, fmt.Errorf("materializing source: %w", err)
	}

	if len(target.patches) > 0 {
		specs := make([]eval.PatchSpec, 0, len(target.patches))
		for _, pd := range target.patches {
			pBytes, readErr := os.ReadFile(filepath.Join(pkgDir, pd.Name))
			if readErr != nil {
				return nil, fmt.Errorf("reading existing patch %q: %w", pd.Name, readErr)
			}
			specs = append(specs, eval.PatchSpec{
				Name:    pd.Name,
				Content: string(pBytes),
			})
		}
		if err := builder.ApplyPatches(origDir, specs); err != nil {
			return nil, fmt.Errorf("applying existing patches: %w", err)
		}
	}

	if err := copyTreePlain(origDir, modDir); err != nil {
		return nil, fmt.Errorf("copying working source tree: %w", err)
	}

	var (
		oldVersion     string
		addedDeps      []string
		removedDeps    []string
		changedFiles   []string
		sourcesUpdated int
		versionsAdded  int
	)

	switch target.ecosystem {
	case "go":
		oldVersion, addedDeps, removedDeps, changedFiles, sourcesUpdated, versionsAdded, err = runGoBumpDep(ctx, origDir, modDir, opts, cleanNewVer, st)
	case "cargo":
		oldVersion, addedDeps, removedDeps, changedFiles, sourcesUpdated, versionsAdded, err = runCargoBumpDep(ctx, origDir, modDir, opts, cleanNewVer, st)
	default:
		err = fmt.Errorf("unsupported ecosystem %q", target.ecosystem)
	}
	if err != nil {
		return nil, err
	}

	var patchRel string
	if !opts.NoPatch && len(changedFiles) > 0 {
		diffText, err := generateUnifiedDiff(origDir, modDir, changedFiles)
		if err != nil {
			return nil, fmt.Errorf("generating patch diff: %w", err)
		}
		if strings.TrimSpace(diffText) != "" {
			verifyDir := filepath.Join(workDir, "verify")
			if err := copyTreePlain(origDir, verifyDir); err != nil {
				return nil, err
			}
			if err := builder.ApplyUnifiedDiff(verifyDir, patchName, diffText); err != nil {
				return nil, fmt.Errorf("generated patch failed Bomtree strict verification: %w", err)
			}
			var hdr strings.Builder
			if oldVersion != "" {
				fmt.Fprintf(&hdr, "# Bump %s from %s to %s\n", opts.Dep, oldVersion, cleanNewVer)
			} else {
				fmt.Fprintf(&hdr, "# Bump %s to %s\n", opts.Dep, cleanNewVer)
			}
			if len(opts.Fixes) > 0 {
				fmt.Fprintf(&hdr, "# Fixes: %s\n", strings.Join(opts.Fixes, ", "))
			}
			patchPath := filepath.Join(pkgDir, patchName)
			if err := writeAtomically(patchPath, []byte(hdr.String()+diffText), 0o644); err != nil {
				return nil, fmt.Errorf("writing patch %s: %w", patchPath, err)
			}
			patchRel = path.Join(path.Dir(buildRel), patchName)
		}
	}

	var patchToAdd *PatchDecl
	if !opts.NoPatch && patchRel != "" {
		patchToAdd = &PatchDecl{
			Name:  patchName,
			Fixes: append([]string(nil), opts.Fixes...),
		}
	}
	if err := rewriteBuildFileDepsAndPatches(buildPath, rawBuild, target, addedDeps, removedDeps, patchToAdd); err != nil {
		return nil, fmt.Errorf("updating %s: %w", buildRel, err)
	}

	return &BumpDepReport{
		Package:        opts.Package,
		PkgVersion:     target.version,
		Ecosystem:      target.ecosystem,
		Dep:            opts.Dep,
		OldVersion:     oldVersion,
		NewVersion:     cleanNewVer,
		PatchFile:      patchRel,
		BuildFile:      buildRel,
		AddedDeps:      addedDeps,
		RemovedDeps:    removedDeps,
		SourcesUpdated: sourcesUpdated,
		VersionsAdded:  versionsAdded,
	}, nil
}

func runGoBumpDep(
	ctx context.Context,
	origDir, modDir string,
	opts BumpDepOptions,
	cleanNewVer string,
	st *store.Store,
) (oldVer string, addedLabels, removedLabels, changedFiles []string, sourcesUpdated, versionsAdded int, err error) {
	origSumMap, err := readGoSumZipEntries(filepath.Join(origDir, "go.sum"))
	if err != nil {
		return "", nil, nil, nil, 0, 0, fmt.Errorf("reading original go.sum: %w", err)
	}
	for k := range origSumMap {
		if k.mod == opts.Dep {
			oldVer = strings.TrimPrefix(k.rawVer, "v")
			break
		}
	}

	goVerArg := cleanNewVer
	if !strings.HasPrefix(goVerArg, "v") {
		goVerArg = "v" + goVerArg
	}
	cmd := exec.CommandContext(ctx, opts.GoBin, "get", opts.Dep+"@"+goVerArg)
	cmd.Dir = modDir
	env := append([]string(nil), os.Environ()...)
	env = append(env,
		"GOPROXY="+opts.GoProxyURL,
		"GOWORK=off",
		"GOTOOLCHAIN=local",
		"GOFLAGS=-modcacherw",
		"GOMODCACHE="+filepath.Join(filepath.Dir(modDir), "gomodcache"),
	)
	if isLocalOrCustomGoProxy(opts.GoProxyURL) {
		env = append(env, "GOSUMDB=off")
	}
	env = append(env, opts.ExtraEnv...)
	cmd.Env = env
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return "", nil, nil, nil, 0, 0, fmt.Errorf("%s get %s@%s failed: %w\n%s", opts.GoBin, opts.Dep, goVerArg, runErr, string(out))
	}

	modSumMap, err := readGoSumZipEntries(filepath.Join(modDir, "go.sum"))
	if err != nil {
		return "", nil, nil, nil, 0, 0, fmt.Errorf("reading updated go.sum: %w", err)
	}

	type modVerKey = goSumEntryKey
	var deltaEntries []string
	var addedKeys []modVerKey
	for k, line := range modSumMap {
		if _, existed := origSumMap[k]; !existed {
			addedKeys = append(addedKeys, k)
			deltaEntries = append(deltaEntries, line)
		}
	}
	sort.Slice(addedKeys, func(i, j int) bool {
		if addedKeys[i].mod != addedKeys[j].mod {
			return addedKeys[i].mod < addedKeys[j].mod
		}
		return addedKeys[i].rawVer < addedKeys[j].rawVer
	})
	for _, k := range addedKeys {
		addedLabels = append(addedLabels, fmt.Sprintf("//sources/go-mod/%s:%s", k.mod, strings.TrimPrefix(k.rawVer, "v")))
	}

	origReqs := readGoModRequireVersions(filepath.Join(origDir, "go.mod"))
	modReqs := readGoModRequireVersions(filepath.Join(modDir, "go.mod"))
	removedKeySet := make(map[modVerKey]bool)
	for k := range origSumMap {
		if _, still := modSumMap[k]; !still {
			removedKeySet[k] = true
		}
	}
	for k := range origReqs {
		if _, still := modReqs[k]; !still {
			removedKeySet[k] = true
		}
	}
	var removedKeys []modVerKey
	for k := range removedKeySet {
		removedKeys = append(removedKeys, k)
	}
	sort.Slice(removedKeys, func(i, j int) bool {
		if removedKeys[i].mod != removedKeys[j].mod {
			return removedKeys[i].mod < removedKeys[j].mod
		}
		return removedKeys[i].rawVer < removedKeys[j].rawVer
	})
	for _, k := range removedKeys {
		removedLabels = append(removedLabels, fmt.Sprintf("//sources/go-mod/%s:%s", k.mod, strings.TrimPrefix(k.rawVer, "v")))
	}

	// Only import newly added module versions so unchanged zips are not re-fetched.
	if len(deltaEntries) > 0 {
		sort.Strings(deltaEntries)
		deltaSumPath := filepath.Join(filepath.Dir(modDir), "go.sum.delta")
		if err := os.WriteFile(deltaSumPath, []byte(strings.Join(deltaEntries, "\n")+"\n"), 0o644); err != nil {
			return "", nil, nil, nil, 0, 0, err
		}
		rep, err := ImportGoSum(ctx, deltaSumPath, GoSumOptions{
			RepoDir:    opts.RepoDir,
			GoProxyURL: opts.GoProxyURL,
			Store:      st,
		})
		if err != nil {
			return "", nil, nil, nil, 0, 0, fmt.Errorf("importing new Go module versions: %w", err)
		}
		sourcesUpdated = rep.FilesUpdated
		versionsAdded = rep.VersionsAdded
	}

	for _, rel := range []string{"go.mod", "go.sum"} {
		a, _ := os.ReadFile(filepath.Join(origDir, rel))
		b, _ := os.ReadFile(filepath.Join(modDir, rel))
		if !bytes.Equal(a, b) {
			changedFiles = append(changedFiles, rel)
		}
	}
	return oldVer, addedLabels, removedLabels, changedFiles, sourcesUpdated, versionsAdded, nil
}

func runCargoBumpDep(
	ctx context.Context,
	origDir, modDir string,
	opts BumpDepOptions,
	cleanNewVer string,
	st *store.Store,
) (oldVer string, addedLabels, removedLabels, changedFiles []string, sourcesUpdated, versionsAdded int, err error) {
	origLockPath := filepath.Join(origDir, "Cargo.lock")
	modLockPath := filepath.Join(modDir, "Cargo.lock")
	origPkgs, err := parseCargoLock(origLockPath)
	if err != nil {
		return "", nil, nil, nil, 0, 0, fmt.Errorf("parsing original Cargo.lock: %w", err)
	}
	type crateKey struct{ name, ver string }
	origSet := make(map[crateKey]cargoPkg)
	var matchingOld []string
	for _, p := range origPkgs {
		if p.source != cratesIORegistryURL && p.source != cratesIORegistry {
			continue
		}
		origSet[crateKey{name: p.name, ver: p.version}] = p
		if p.name == opts.Dep {
			matchingOld = append(matchingOld, p.version)
		}
	}
	if len(matchingOld) > 0 {
		oldVer = matchingOld[0]
	}

	args := []string{"update", "-p"}
	if len(matchingOld) == 1 {
		args = append(args, opts.Dep+"@"+matchingOld[0])
	} else {
		args = append(args, opts.Dep)
	}
	args = append(args, "--precise", cleanNewVer)

	cmd := exec.CommandContext(ctx, opts.CargoBin, args...)
	cmd.Dir = modDir
	env := append([]string(nil), os.Environ()...)
	env = append(env, opts.ExtraEnv...)
	cmd.Env = env
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return "", nil, nil, nil, 0, 0, fmt.Errorf("%s %s failed: %w\n%s", opts.CargoBin, strings.Join(args, " "), runErr, string(out))
	}

	modPkgs, err := parseCargoLock(modLockPath)
	if err != nil {
		return "", nil, nil, nil, 0, 0, fmt.Errorf("parsing updated Cargo.lock: %w", err)
	}
	modSet := make(map[crateKey]cargoPkg)
	var addedPkgs []cargoPkg
	for _, p := range modPkgs {
		if p.source != cratesIORegistry || p.checksum == "" {
			continue
		}
		k := crateKey{name: p.name, ver: p.version}
		modSet[k] = p
		if _, existed := origSet[k]; !existed {
			addedPkgs = append(addedPkgs, p)
			addedLabels = append(addedLabels, fmt.Sprintf("//sources/cargo/%s:%s", p.name, p.version))
		}
	}
	sort.Strings(addedLabels)

	for k := range origSet {
		if _, still := modSet[k]; !still {
			removedLabels = append(removedLabels, fmt.Sprintf("//sources/cargo/%s:%s", k.name, k.ver))
		}
	}
	sort.Strings(removedLabels)

	if len(addedPkgs) > 0 {
		var deltaBuf strings.Builder
		deltaBuf.WriteString("version = 3\n")
		for _, p := range addedPkgs {
			fmt.Fprintf(&deltaBuf, "\n[[package]]\nname = %s\nversion = %s\nsource = %s\nchecksum = %s\n",
				strconv.Quote(p.name), strconv.Quote(p.version), strconv.Quote(p.source), strconv.Quote(p.checksum))
		}
		deltaLockPath := filepath.Join(filepath.Dir(modDir), "Cargo.lock.delta")
		if err := os.WriteFile(deltaLockPath, []byte(deltaBuf.String()), 0o644); err != nil {
			return "", nil, nil, nil, 0, 0, err
		}
		rep, err := ImportCargoLock(ctx, deltaLockPath, CargoLockOptions{
			RepoDir:       opts.RepoDir,
			CratesBaseURL: opts.CratesBaseURL,
			Verify:        opts.Verify,
			Store:         st,
		})
		if err != nil {
			return "", nil, nil, nil, 0, 0, fmt.Errorf("importing new Cargo crates: %w", err)
		}
		sourcesUpdated = rep.FilesUpdated
		versionsAdded = rep.VersionsAdded
	}

	a, _ := os.ReadFile(origLockPath)
	b, _ := os.ReadFile(modLockPath)
	if !bytes.Equal(a, b) {
		changedFiles = append(changedFiles, "Cargo.lock")
	}
	return oldVer, addedLabels, removedLabels, changedFiles, sourcesUpdated, versionsAdded, nil
}

const cratesIORegistryURL = cratesIORegistry

type goSumEntryKey struct {
	mod    string
	rawVer string
}

func readGoSumZipEntries(p string) (map[goSumEntryKey]string, error) {
	out := make(map[goSumEntryKey]string)
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if strings.HasSuffix(fields[1], "/go.mod") {
			continue
		}
		out[goSumEntryKey{mod: fields[0], rawVer: fields[1]}] = line
	}
	return out, sc.Err()
}

func readGoModRequireVersions(p string) map[goSumEntryKey]bool {
	out := make(map[goSumEntryKey]bool)
	data, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	inBlock := false
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := rawLine
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if inBlock {
			if trimmed == ")" {
				inBlock = false
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				out[goSumEntryKey{mod: strings.Trim(fields[0], `"`), rawVer: fields[1]}] = true
			}
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "require" {
			if fields[1] == "(" {
				inBlock = true
				continue
			}
			if len(fields) >= 3 {
				out[goSumEntryKey{mod: strings.Trim(fields[1], `"`), rawVer: fields[2]}] = true
			}
		}
	}
	return out
}

func isLocalOrCustomGoProxy(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme == "file" {
		return true
	}
	host := u.Hostname()
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func generateUnifiedDiff(origDir, modDir string, relFiles []string) (string, error) {
	var out strings.Builder
	for _, rel := range relFiles {
		aPath := filepath.Join(origDir, filepath.FromSlash(rel))
		bPath := filepath.Join(modDir, filepath.FromSlash(rel))
		cmd := exec.Command("diff", "-u", "--label", "a/"+rel, "--label", "b/"+rel, aPath, bPath)
		diffBytes, err := cmd.Output()
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				return "", fmt.Errorf("diff %s: %w", rel, err)
			}
		}
		out.Write(diffBytes)
	}
	return out.String(), nil
}

func parseTargetBinaryCall(filename string, raw []byte, wantVersion string) (*parsedBinaryCall, error) {
	f, err := starOpts.Parse(filename, raw, 0)
	if err != nil {
		return nil, err
	}
	var cands []*parsedBinaryCall
	for _, stmt := range f.Stmts {
		exprStmt, ok := stmt.(*syntax.ExprStmt)
		if !ok {
			continue
		}
		call, ok := exprStmt.X.(*syntax.CallExpr)
		if !ok {
			continue
		}
		fnIdent, ok := call.Fn.(*syntax.Ident)
		if !ok {
			continue
		}
		var eco, depKwarg string
		switch fnIdent.Name {
		case "go_binary":
			eco, depKwarg = "go", "go_deps"
		case "cargo_binary":
			eco, depKwarg = "cargo", "crate_deps"
		default:
			continue
		}

		bc := &parsedBinaryCall{
			ecosystem: eco,
			depKwarg:  depKwarg,
			call:      call,
		}
		for _, arg := range call.Args {
			kw, ok := arg.(*syntax.BinaryExpr)
			if !ok || kw.Op != syntax.EQ {
				continue
			}
			ki, ok := kw.X.(*syntax.Ident)
			if !ok {
				continue
			}
			switch ki.Name {
			case "version":
				if s, ok := literalString(kw.Y); ok {
					bc.version = s
				}
			case "default":
				if id, ok := kw.Y.(*syntax.Ident); ok && id.Name == "True" {
					bc.isDefault = true
				}
			case "src":
				vs, err := parseVersionCall(kw.Y)
				if err != nil {
					return nil, fmt.Errorf("parsing src in %s: %w", filename, err)
				}
				bc.src = eval.SourceSpec{
					Handler:     vs.Handler,
					URL:         vs.URL,
					Rev:         vs.Rev,
					Hash:        vs.Hash,
					StripPrefix: vs.StripPrefix,
				}
			case depKwarg:
				list, ok := kw.Y.(*syntax.ListExpr)
				if !ok {
					return nil, fmt.Errorf("%s in %s must be a static list literal (dynamic expressions are not supported by bump-dep)", depKwarg, filename)
				}
				bc.depsKwarg = kw
				bc.depsList = list
			case "patches":
				list, ok := kw.Y.(*syntax.ListExpr)
				if !ok {
					return nil, fmt.Errorf("patches in %s must be a static list literal", filename)
				}
				decls := make([]PatchDecl, 0, len(list.List))
				for _, item := range list.List {
					pd, err := parsePatchDeclExpr(item)
					if err != nil {
						return nil, fmt.Errorf("patches in %s: %w", filename, err)
					}
					decls = append(decls, pd)
				}
				bc.patches = decls
				bc.patchKwarg = kw
				bc.patchList = list
			}
		}
		cands = append(cands, bc)
	}
	if len(cands) == 0 {
		return nil, fmt.Errorf("no go_binary(...) or cargo_binary(...) call found in %s", filename)
	}
	if wantVersion != "" {
		for _, c := range cands {
			if c.version == wantVersion {
				return c, nil
			}
		}
		return nil, fmt.Errorf("version %q not found in %s", wantVersion, filename)
	}
	if len(cands) == 1 {
		return cands[0], nil
	}
	var defaults []*parsedBinaryCall
	for _, c := range cands {
		if c.isDefault {
			defaults = append(defaults, c)
		}
	}
	if len(defaults) == 1 {
		return defaults[0], nil
	}
	return nil, fmt.Errorf("multiple binary versions found in %s; specify --pkg-version", filename)
}

type byteEdit struct {
	start int
	end   int
	text  string
}

func rewriteBuildFileDepsAndPatches(
	buildPath string,
	raw []byte,
	target *parsedBinaryCall,
	addedDeps, removedDeps []string,
	patchToAdd *PatchDecl,
) error {
	var edits []byteEdit

	if target.depsList != nil && (len(addedDeps) > 0 || len(removedDeps) > 0) {
		removedSet := make(map[string]bool, len(removedDeps))
		for _, d := range removedDeps {
			removedSet[d] = true
		}
		seen := make(map[string]bool)
		var finalDeps []string
		for _, item := range target.depsList.List {
			s, ok := literalString(item)
			if !ok {
				return fmt.Errorf("%s contains non-string entry in %s", target.depKwarg, buildPath)
			}
			if removedSet[s] || seen[s] {
				continue
			}
			seen[s] = true
			finalDeps = append(finalDeps, s)
		}
		for _, d := range addedDeps {
			if !seen[d] {
				seen[d] = true
				finalDeps = append(finalDeps, d)
			}
		}
		sort.Strings(finalDeps)

		startOff, err := posToByteOffset(raw, target.depsList.Lbrack)
		if err != nil {
			return err
		}
		endOff, err := posToByteOffset(raw, target.depsList.Rbrack)
		if err != nil {
			return err
		}
		edits = append(edits, byteEdit{
			start: startOff,
			end:   endOff + 1,
			text:  formatStringListLiteral(finalDeps, "    "),
		})
	} else if target.depsList == nil && len(addedDeps) > 0 {
		insertOff, prefixComma, err := findCallInsertOffset(raw, target.call)
		if err != nil {
			return err
		}
		sorted := append([]string(nil), addedDeps...)
		sort.Strings(sorted)
		var sb strings.Builder
		if prefixComma {
			sb.WriteString(",")
		}
		sb.WriteString("\n    ")
		sb.WriteString(target.depKwarg)
		sb.WriteString(" = ")
		sb.WriteString(formatStringListLiteral(sorted, "    "))
		sb.WriteString(",")
		edits = append(edits, byteEdit{start: insertOff, end: insertOff, text: sb.String()})
	}

	if patchToAdd != nil {
		alreadyPresent := false
		for _, existing := range target.patches {
			if existing.Name == patchToAdd.Name {
				alreadyPresent = true
				break
			}
		}
		if !alreadyPresent {
			allPatches := append(append([]PatchDecl(nil), target.patches...), *patchToAdd)
			if target.patchList != nil {
				startOff, err := posToByteOffset(raw, target.patchList.Lbrack)
				if err != nil {
					return err
				}
				endOff, err := posToByteOffset(raw, target.patchList.Rbrack)
				if err != nil {
					return err
				}
				edits = append(edits, byteEdit{
					start: startOff,
					end:   endOff + 1,
					text:  formatPatchListLiteral(allPatches, "    "),
				})
			} else {
				insertOff, prefixComma, err := findCallInsertOffset(raw, target.call)
				if err != nil {
					return err
				}
				var sb strings.Builder
				if prefixComma {
					sb.WriteString(",")
				}
				sb.WriteString("\n    patches = ")
				sb.WriteString(formatPatchListLiteral(allPatches, "    "))
				sb.WriteString(",")
				edits = append(edits, byteEdit{start: insertOff, end: insertOff, text: sb.String()})
			}
		}
	}

	if len(edits) == 0 {
		return nil
	}

	sort.Slice(edits, func(i, j int) bool {
		return edits[i].start > edits[j].start
	})
	out := append([]byte(nil), raw...)
	for _, e := range edits {
		if e.start < 0 || e.end < e.start || e.end > len(out) {
			return fmt.Errorf("invalid byte edit range [%d:%d] for %s (len %d)", e.start, e.end, buildPath, len(out))
		}
		next := make([]byte, 0, len(out)-(e.end-e.start)+len(e.text))
		next = append(next, out[:e.start]...)
		next = append(next, e.text...)
		next = append(next, out[e.end:]...)
		out = next
	}

	if _, err := starOpts.Parse(buildPath, out, 0); err != nil {
		return fmt.Errorf("internal error: generated invalid Starlark for %s: %w", buildPath, err)
	}
	return writeAtomically(buildPath, out, 0o644)
}

func formatStringListLiteral(items []string, indent string) string {
	if len(items) == 0 {
		return "[]"
	}
	var sb strings.Builder
	sb.WriteString("[\n")
	for _, s := range items {
		sb.WriteString(indent)
		sb.WriteString("    ")
		sb.WriteString(strconv.Quote(s))
		sb.WriteString(",\n")
	}
	sb.WriteString(indent)
	sb.WriteString("]")
	return sb.String()
}

func formatPatchListLiteral(items []PatchDecl, indent string) string {
	if len(items) == 0 {
		return "[]"
	}
	var sb strings.Builder
	sb.WriteString("[\n")
	for _, pd := range items {
		sb.WriteString(indent)
		sb.WriteString("    ")
		if len(pd.Fixes) > 0 {
			qf := make([]string, len(pd.Fixes))
			for i, fx := range pd.Fixes {
				qf[i] = strconv.Quote(fx)
			}
			fmt.Fprintf(&sb, "patch(%s, fixes = [%s]),\n", strconv.Quote(pd.Name), strings.Join(qf, ", "))
		} else {
			sb.WriteString(strconv.Quote(pd.Name))
			sb.WriteString(",\n")
		}
	}
	sb.WriteString(indent)
	sb.WriteString("]")
	return sb.String()
}

func findCallInsertOffset(raw []byte, call *syntax.CallExpr) (offset int, needComma bool, err error) {
	rparenOff, err := posToByteOffset(raw, call.Rparen)
	if err != nil {
		return 0, false, err
	}
	idx := rparenOff
	for idx > 0 && (raw[idx-1] == ' ' || raw[idx-1] == '\t' || raw[idx-1] == '\n' || raw[idx-1] == '\r') {
		idx--
	}
	if len(call.Args) > 0 && idx > 0 && raw[idx-1] != ',' && raw[idx-1] != '(' {
		return idx, true, nil
	}
	return idx, false, nil
}

func posToByteOffset(src []byte, pos syntax.Position) (int, error) {
	if pos.Line < 1 || pos.Col < 1 {
		return 0, fmt.Errorf("invalid AST position %s", pos)
	}
	line := int32(1)
	i := 0
	for line < pos.Line {
		if i >= len(src) {
			return 0, fmt.Errorf("AST position %s past EOF", pos)
		}
		if src[i] == '\n' {
			line++
		}
		i++
	}
	col := int32(1)
	for col < pos.Col {
		if i >= len(src) {
			return 0, fmt.Errorf("AST position %s past EOL/EOF", pos)
		}
		_, size := utf8.DecodeRune(src[i:])
		i += size
		col++
	}
	return i, nil
}

func sanitizePatchSlug(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-.")
	if res == "" {
		return "dep"
	}
	return strings.ToLower(res)
}

func copyTreePlain(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(dstDir, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, dst)
		}
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, (info.Mode().Perm()&0o777)|0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}

func writeAtomically(dst string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".bomtree-bump-*")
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
	if err := tmp.Chmod(perm); err != nil {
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
