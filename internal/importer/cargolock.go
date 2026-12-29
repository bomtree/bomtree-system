package importer

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/fetch"
	"github.com/bomtree/bomtree-system/internal/ref"
	"github.com/bomtree/bomtree-system/internal/store"
)

const cratesIORegistry = "registry+https://github.com/rust-lang/crates.io-index"

// CargoLockOptions configures Cargo.lock importing.
type CargoLockOptions struct {
	RepoDir       string
	CratesBaseURL string
	Verify        bool
	Store         *store.Store
}

type cargoPkg struct {
	name     string
	version  string
	source   string
	checksum string
}

// ImportCargoLock parses a Cargo.lock file, skips local workspace / non-crates.io packages,
// optionally verifies downloads against checksums when opts.Verify is true, and AST-merges
// entries into <RepoDir>/sources/cargo/<crate>.bt.
func ImportCargoLock(ctx context.Context, path string, opts CargoLockOptions) (*ImportReport, error) {
	if opts.RepoDir == "" {
		return nil, fmt.Errorf("RepoDir is required")
	}
	baseURL := strings.TrimRight(opts.CratesBaseURL, "/")
	if baseURL == "" {
		baseURL = "https://static.crates.io/crates"
	}

	pkgs, err := parseCargoLock(path)
	if err != nil {
		return nil, err
	}

	rep := &ImportReport{}
	byCrate := make(map[string]map[string]VersionSpec)
	for _, p := range pkgs {
		if p.source != cratesIORegistry || p.checksum == "" {
			rep.Skipped++
			continue
		}
		crateURL := fmt.Sprintf("%s/%s/%s-%s.crate", baseURL, p.name, p.name, p.version)
		hashStr := "sha256:" + strings.ToLower(p.checksum)

		if opts.Verify {
			st := opts.Store
			if st == nil {
				tmpDir, err := os.MkdirTemp("", "bomtree-cargo-verify-*")
				if err != nil {
					return nil, err
				}
				defer os.RemoveAll(tmpDir)
				st = store.New(tmpDir)
			}
			_, err := fetch.FetchSource(ctx, st, "cargo/"+p.name, p.version, "NOASSERTION",
				fmt.Sprintf("pkg:cargo/%s@%s", p.name, p.version),
				eval.SourceSpec{
					Handler:     "https_tarball",
					URL:         crateURL,
					Hash:        hashStr,
					StripPrefix: fmt.Sprintf("%s-%s", p.name, p.version),
				})
			if err != nil {
				return nil, fmt.Errorf("verifying crate %s@%s: %w", p.name, p.version, err)
			}
		}

		if byCrate[p.name] == nil {
			byCrate[p.name] = make(map[string]VersionSpec)
		}
		byCrate[p.name][p.version] = VersionSpec{
			Handler:     "https_tarball",
			URL:         crateURL,
			Hash:        hashStr,
			StripPrefix: fmt.Sprintf("%s-%s", p.name, p.version),
		}
	}

	var crates []string
	for name := range byCrate {
		crates = append(crates, name)
	}
	sort.Strings(crates)

	for _, crate := range crates {
		dst := filepath.Join(opts.RepoDir, filepath.FromSlash(ref.CargoCrateFilePath(crate)))
		added, preserved, err := MergeAndWriteSourceFile(dst, SourceFile{
			HelperModule: "//lib/rust.bt",
			HelperFunc:   "crate_versions",
			Name:         "cargo/" + crate,
			License:      "NOASSERTION",
			Versions:     byCrate[crate],
		})
		if err != nil {
			return nil, err
		}
		rep.FilesUpdated++
		rep.VersionsAdded += added
		rep.Preserved += preserved
	}
	return rep, nil
}

func parseCargoLock(path string) ([]cargoPkg, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var (
		pkgs    []cargoPkg
		current *cargoPkg
	)
	flush := func() {
		if current != nil && current.name != "" && current.version != "" {
			pkgs = append(pkgs, *current)
		}
		current = nil
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "[[package]]" {
			flush()
			current = &cargoPkg{}
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			continue
		}
		if current == nil {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		valStr := strings.TrimSpace(v)
		if unq, err := strconv.Unquote(valStr); err == nil {
			valStr = unq
		}
		switch key {
		case "name":
			current.name = valStr
		case "version":
			current.version = valStr
		case "source":
			current.source = valStr
		case "checksum":
			current.checksum = valStr
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return pkgs, nil
}
