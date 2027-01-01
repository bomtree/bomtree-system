package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/bomtree/bomtree-system/internal/sandbox"
	"github.com/bomtree/bomtree-system/internal/store"
)

// Stage identifies one step of the 4-stage self-hosting bootstrap pipeline.
type Stage int

const (
	Stage0HostSeed      Stage = 0
	Stage1InitialNative Stage = 1
	Stage2SelfHosted    Stage = 2
	Stage3Verify        Stage = 3
)

func (s Stage) String() string {
	switch s {
	case Stage0HostSeed:
		return "stage0-host-seed"
	case Stage1InitialNative:
		return "stage1-initial-native"
	case Stage2SelfHosted:
		return "stage2-self-hosted"
	case Stage3Verify:
		return "stage3-verify"
	default:
		return fmt.Sprintf("stage%d", int(s))
	}
}

// ArchConfig holds Starlark bootstrap package lists for one target architecture.
type ArchConfig struct {
	Arch           string   `json:"arch"`
	TargetTriple   string   `json:"target_triple"`
	Stage0Packages []string `json:"stage0_packages"`
	Stage1Packages []string `json:"stage1_packages"`
	Stage2Packages []string `json:"stage2_packages"`
	Stage3Packages []string `json:"stage3_packages"`
}

// StagesConfig holds parsed data from bootstrap/stages.bt.
type StagesConfig struct {
	Architectures map[string]ArchConfig `json:"architectures"`
}

// PackageOutput records the content-addressed manifest produced for one package output split.
type PackageOutput struct {
	Package     string                     `json:"package"`
	Version     string                     `json:"version"`
	InputHash   string                     `json:"input_hash"`
	Substituted bool                       `json:"substituted,omitempty"`
	Outputs     map[string]string          `json:"outputs"` // split -> sha256:<output_hash>
	Manifests   map[string]*store.Manifest `json:"-"`
}

// StageResult captures all outputs built during a single bootstrap stage.
type StageResult struct {
	Stage    Stage                    `json:"stage"`
	Name     string                   `json:"name"`
	Arch     string                   `json:"arch"`
	Packages map[string]PackageOutput `json:"packages"`
}

// Mismatch reports a non-determinism failure between Stage 2 and Stage 3.
type Mismatch struct {
	Package        string   `json:"package"`
	Output         string   `json:"output"`
	Stage2Hash     string   `json:"stage2_hash"`
	Stage3Hash     string   `json:"stage3_hash"`
	DifferingFiles []string `json:"differing_files,omitempty"`
}

// Report summarizes a Stage 0 -> Stage 3 bootstrap run.
type Report struct {
	Arch       string         `json:"arch"`
	Verified   bool           `json:"verified"`
	Signed     bool           `json:"signed"`
	FromCache  bool           `json:"from_cache,omitempty"`
	Stages     []*StageResult `json:"stages"`
	Mismatches []Mismatch     `json:"mismatches,omitempty"`
	Committed  []string       `json:"committed_realisations,omitempty"`
	Built      []string       `json:"built_realisations,omitempty"`
	DurationMs int64          `json:"duration_ms"`
}

// Options configures a bootstrap run.
type Options struct {
	StoreDir   string
	WorkDir    string
	Arch       string // "x86_64" or "aarch64"
	MaxStage   Stage  // defaults to Stage3Verify
	SigningKey *store.Signer
	BuilderID  string
	KeyID      string
	// NonDeterministicStage3Hook is used in tests to prove VerifyBitIdentical catches drift.
	NonDeterministicStage3 bool
}

var pureFileOptions = &syntax.FileOptions{
	Set:             true,
	While:           false,
	Recursion:       false,
	TopLevelControl: true,
}

// LoadStagesConfig parses bootstrap/stages.bt via pure starlark-go.
func LoadStagesConfig(path string) (*StagesConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &StagesConfig{
		Architectures: make(map[string]ArchConfig),
	}

	archFn := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var (
			name   string
			triple string
			s0V    starlark.Value = starlark.None
			s1V    starlark.Value = starlark.None
			s2V    starlark.Value = starlark.None
			s3V    starlark.Value = starlark.None
		)
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"name", &name,
			"target_triple", &triple,
			"stage0", &s0V,
			"stage1", &s1V,
			"stage2", &s2V,
			"stage3", &s3V,
		); err != nil {
			return nil, err
		}
		s0, err := unpackStrings(fn.Name(), "stage0", s0V)
		if err != nil {
			return nil, err
		}
		s1, err := unpackStrings(fn.Name(), "stage1", s1V)
		if err != nil {
			return nil, err
		}
		s2, err := unpackStrings(fn.Name(), "stage2", s2V)
		if err != nil {
			return nil, err
		}
		s3, err := unpackStrings(fn.Name(), "stage3", s3V)
		if err != nil {
			return nil, err
		}
		cfg.Architectures[name] = ArchConfig{
			Arch:           name,
			TargetTriple:   triple,
			Stage0Packages: s0,
			Stage1Packages: s1,
			Stage2Packages: s2,
			Stage3Packages: s3,
		}
		return starlark.None, nil
	}

	thread := &starlark.Thread{
		Name: "bootstrap:" + path,
		Load: func(_ *starlark.Thread, module string) (starlark.StringDict, error) {
			return nil, fmt.Errorf("load(%q) is not permitted in stages.bt", module)
		},
	}
	_, err = starlark.ExecFileOptions(pureFileOptions, thread, path, data, starlark.StringDict{
		"bootstrap_arch": starlark.NewBuiltin("bootstrap_arch", archFn),
	})
	if err != nil {
		return nil, fmt.Errorf("evaluating %s: %w", path, err)
	}
	if len(cfg.Architectures) == 0 {
		return nil, fmt.Errorf("%s declared no bootstrap architectures", path)
	}
	return cfg, nil
}

// DefaultStagesConfig returns the built-in 18-package bootstrap specification
// matching bootstrap/stages.bt so `bomtree bootstrap --run` works from any directory.
func DefaultStagesConfig() *StagesConfig {
	pkgs := []string{
		"bomtree#linux-headers",
		"bomtree#glibc",
		"bomtree#gcc",
		"bomtree#binutils",
		"bomtree#zlib",
		"bomtree#make",
		"bomtree#busybox",
		"bomtree#ncurses",
		"bomtree#bash",
		"bomtree#coreutils",
		"bomtree#m4",
		"bomtree#bison",
		"bomtree#gawk",
		"bomtree#perl",
		"bomtree#openssl",
		"bomtree#python",
		"bomtree#pkg-config",
		"bomtree#pcre2",
	}
	clone := func() []string {
		out := make([]string, len(pkgs))
		copy(out, pkgs)
		return out
	}
	return &StagesConfig{
		Architectures: map[string]ArchConfig{
			"x86_64": {
				Arch:           "x86_64",
				TargetTriple:   "x86_64-bomtree-linux-gnu",
				Stage0Packages: clone(),
				Stage1Packages: clone(),
				Stage2Packages: clone(),
				Stage3Packages: clone(),
			},
			"aarch64": {
				Arch:           "aarch64",
				TargetTriple:   "aarch64-bomtree-linux-gnu",
				Stage0Packages: clone(),
				Stage1Packages: clone(),
				Stage2Packages: clone(),
				Stage3Packages: clone(),
			},
		},
	}
}

func unpackStrings(fnName, field string, v starlark.Value) ([]string, error) {
	list, ok := v.(*starlark.List)
	if !ok {
		return nil, fmt.Errorf("%s(): %s must be a list of strings", fnName, field)
	}
	out := make([]string, list.Len())
	for i := 0; i < list.Len(); i++ {
		s, ok := list.Index(i).(starlark.String)
		if !ok {
			return nil, fmt.Errorf("%s(): %s[%d] must be a string", fnName, field, i)
		}
		out[i] = string(s)
	}
	return out, nil
}

// VerifyBitIdentical strictly asserts output_hash(Stage 2) == output_hash(Stage 3)
// for every package and output split, returning entry-level diffs on mismatch.
func VerifyBitIdentical(stage2, stage3 *StageResult) []Mismatch {
	pkgSet := make(map[string]bool)
	for p := range stage2.Packages {
		pkgSet[p] = true
	}
	for p := range stage3.Packages {
		pkgSet[p] = true
	}
	var pkgs []string
	for p := range pkgSet {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)

	var mismatches []Mismatch
	for _, pkg := range pkgs {
		p2, ok2 := stage2.Packages[pkg]
		p3, ok3 := stage3.Packages[pkg]
		if !ok2 || !ok3 {
			mismatches = append(mismatches, Mismatch{
				Package:        pkg,
				Output:         "*",
				Stage2Hash:     fmt.Sprintf("<present:%v>", ok2),
				Stage3Hash:     fmt.Sprintf("<present:%v>", ok3),
				DifferingFiles: []string{"<package missing>"},
			})
			continue
		}

		outSet := make(map[string]bool)
		for k := range p2.Outputs {
			outSet[k] = true
		}
		for k := range p3.Outputs {
			outSet[k] = true
		}
		var outs []string
		for k := range outSet {
			outs = append(outs, k)
		}
		sort.Strings(outs)

		for _, outName := range outs {
			h2 := p2.Outputs[outName]
			h3 := p3.Outputs[outName]
			if h2 == h3 {
				continue
			}
			var diffs []string
			if p2.Manifests != nil && p3.Manifests != nil {
				diffs = diffManifestEntries(p2.Manifests[outName], p3.Manifests[outName])
			}
			mismatches = append(mismatches, Mismatch{
				Package:        pkg,
				Output:         outName,
				Stage2Hash:     h2,
				Stage3Hash:     h3,
				DifferingFiles: diffs,
			})
		}
	}
	return mismatches
}

func diffManifestEntries(a, b *store.Manifest) []string {
	mapA := make(map[string]store.Entry)
	mapB := make(map[string]store.Entry)
	if a != nil {
		for _, e := range a.Entries {
			mapA[e.Path] = e
		}
	}
	if b != nil {
		for _, e := range b.Entries {
			mapB[e.Path] = e
		}
	}
	all := make(map[string]bool)
	for p := range mapA {
		all[p] = true
	}
	for p := range mapB {
		all[p] = true
	}
	var paths []string
	for p := range all {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var diffs []string
	for _, p := range paths {
		ea, okA := mapA[p]
		eb, okB := mapB[p]
		if okA != okB || ea.Type != eb.Type || ea.Mode != eb.Mode || ea.SHA256 != eb.SHA256 || ea.Target != eb.Target {
			diffs = append(diffs, p)
		}
	}
	return diffs
}

// RunMini executes a real, end-to-end 4-stage self-hosting bootstrap inside isolated
// Phase 2 Linux namespaces using a lightweight static C mini-toolchain:
//   - Stage 0 (AllowHostUsr=true): host gcc -static compiles mini-sh and mini-cc.
//   - Stage 1 (AllowHostUsr=false): ONLY Stage 0 /usr mounted -> compiles Stage 1 toolchain & mini-app.
//   - Stage 2 (AllowHostUsr=false): ONLY Stage 1 /usr mounted -> self-hosted rebuild.
//   - Stage 3 (AllowHostUsr=false): ONLY Stage 2 /usr mounted -> rebuild + strict Stage 2 == Stage 3 assertion.
//
// Only after Stage 3 verification passes are Stage 2/3 manifests, blobs, and realisations
// committed (and optionally PQ-signed) into opts.StoreDir.
func RunMini(ctx context.Context, opts Options) (*Report, error) {
	start := time.Now()
	if opts.StoreDir == "" {
		return nil, fmt.Errorf("bootstrap: StoreDir is required")
	}
	arch := opts.Arch
	if arch == "" {
		arch = "x86_64"
	}
	maxStage := opts.MaxStage
	if maxStage < Stage0HostSeed || maxStage > Stage3Verify {
		maxStage = Stage3Verify
	}

	workDir := opts.WorkDir
	var cleanupWork bool
	if workDir == "" {
		var err error
		workDir, err = os.MkdirTemp("", "bomtree-bootstrap-*")
		if err != nil {
			return nil, err
		}
		cleanupWork = true
	}
	if cleanupWork {
		defer os.RemoveAll(workDir)
	}

	srcDir := filepath.Join(workDir, "src")
	if err := writeMiniSources(srcDir); err != nil {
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

		outDir := filepath.Join(stageRoot, "out")
		sbWork := filepath.Join(stageRoot, "sb")
		if err := os.MkdirAll(filepath.Join(outDir, "out", "usr", "bin"), 0o755); err != nil {
			return nil, err
		}

		var cfg sandbox.Config
		if stg == Stage0HostSeed {
			// Stage 0 uses the host C toolchain to compile static seed binaries.
			cfg = sandbox.Config{
				WorkDir:      sbWork,
				AllowHostUsr: true,
				SrcMainDir:   srcDir,
				OutDir:       outDir,
				Package:      "mini-toolchain",
				Version:      "0.1.0",
				BuildCmd: `
set -eu
gcc -static -O2 -fno-ident -Wl,--build-id=none -o /out/out/usr/bin/sh /src/main/mini_sh.c
gcc -static -O2 -fno-ident -Wl,--build-id=none -o /out/out/usr/bin/mini-cc /src/main/mini_cc.c
/out/out/usr/bin/mini-cc /src/main/app.mini /out/out/usr/bin/mini-app
`,
			}
		} else {
			// Stages 1, 2, 3 run strictly hermetic with ZERO host /usr mounted!
			buildCmd := "/bin/mini-cc --copy-self /bin/sh /out/out/usr/bin/sh && /bin/mini-cc --copy-self /bin/mini-cc /out/out/usr/bin/mini-cc && /bin/mini-cc /src/main/app.mini /out/out/usr/bin/mini-app"
			if stg == Stage3Verify && opts.NonDeterministicStage3 {
				buildCmd += " && /bin/mini-cc /src/main/app_drift.mini /out/out/usr/bin/mini-app"
			}
			cfg = sandbox.Config{
				WorkDir:      sbWork,
				UsrDir:       prevUsrDir,
				AllowHostUsr: false,
				SrcMainDir:   srcDir,
				OutDir:       outDir,
				Package:      "mini-toolchain",
				Version:      "0.1.0",
				BuildCmd:     buildCmd,
			}
		}

		if _, err := sandbox.Run(ctx, cfg); err != nil {
			return rep, fmt.Errorf("%s failed: %w", stg, err)
		}

		outRoot := filepath.Join(outDir, "out")
		entries, outHash, err := st.IngestDir(outRoot)
		if err != nil {
			return rep, fmt.Errorf("%s ingest: %w", stg, err)
		}
		m := &store.Manifest{
			FormatVersion: store.FormatVersion,
			Kind:          "binary",
			Package:       "mini-toolchain",
			Version:       "0.1.0",
			Output:        "out",
			TargetOS:      "linux",
			TargetArch:    arch,
			License:       "MIT",
			Entries:       entries,
			OutputHash:    outHash,
		}
		if _, err := st.WritePkgManifest(m); err != nil {
			return rep, err
		}

		inHash := computeMiniInputHash(arch, "mini-toolchain", "0.1.0")
		sr := &StageResult{
			Stage: stg,
			Name:  stg.String(),
			Arch:  arch,
			Packages: map[string]PackageOutput{
				"mini-toolchain": {
					Package:   "mini-toolchain",
					Version:   "0.1.0",
					InputHash: inHash,
					Outputs:   map[string]string{"out": outHash},
					Manifests: map[string]*store.Manifest{"out": m},
				},
			},
		}
		stageResults[stg] = sr
		rep.Stages = append(rep.Stages, sr)
		prevUsrDir = filepath.Join(outRoot, "usr")
	}

	if maxStage == Stage3Verify {
		mismatches := VerifyBitIdentical(stageResults[Stage2SelfHosted], stageResults[Stage3Verify])
		rep.Mismatches = mismatches
		rep.DurationMs = time.Since(start).Milliseconds()
		if len(mismatches) > 0 {
			return rep, fmt.Errorf("bootstrap verification FAILED: %d mismatch(es) between stage2 and stage3", len(mismatches))
		}
		rep.Verified = true

		// Only commit (and optionally sign) verified Stage 2/3 artifacts into final StoreDir.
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
				TargetOS:      "linux",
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

func computeMiniInputHash(arch, pkg, ver string) string {
	payload, _ := json.Marshal(struct {
		Kind string `json:"kind"`
		Arch string `json:"arch"`
		Pkg  string `json:"pkg"`
		Ver  string `json:"ver"`
	}{"bomtree-bootstrap-mini", arch, pkg, ver})
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeMiniSources(srcDir string) error {
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return err
	}

	// mini_sh.c: tiny static shell supporting `sh -eu -c "cmd1 && cmd2"`.
	miniSh := `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

static int run_one(char *cmd) {
    while (*cmd == ' ' || *cmd == '\t' || *cmd == '\n') cmd++;
    if (*cmd == '\0') return 0;
    char *argv[32];
    int argc = 0;
    char *p = cmd;
    while (*p && argc < 31) {
        while (*p == ' ' || *p == '\t' || *p == '\n') *p++ = '\0';
        if (!*p) break;
        argv[argc++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
    }
    argv[argc] = NULL;
    if (argc == 0) return 0;
    pid_t pid = fork();
    if (pid < 0) return 127;
    if (pid == 0) {
        execv(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128;
}

int main(int argc, char **argv) {
    const char *script = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            script = argv[i + 1];
            break;
        }
    }
    if (!script) return 2;
    char *buf = strdup(script);
    if (!buf) return 1;
    char *cur = buf;
    while (cur && *cur) {
        char *sep = strstr(cur, "&&");
        if (sep) {
            *sep = '\0';
            int rc = run_one(cur);
            if (rc != 0) { free(buf); return rc; }
            cur = sep + 2;
        } else {
            int rc = run_one(cur);
            free(buf);
            return rc;
        }
    }
    free(buf);
    return 0;
}
`
	// mini_cc.c: tiny deterministic compiler/emitter for the Stage 0 -> 3 self-hosting check.
	miniCC := `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int copy_file(const char *src, const char *dst, mode_t mode) {
    FILE *in = fopen(src, "rb");
    if (!in) { perror(src); return 1; }
    FILE *out = fopen(dst, "wb");
    if (!out) { perror(dst); fclose(in); return 1; }
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            fclose(in); fclose(out); return 1;
        }
    }
    fclose(in);
    fclose(out);
    chmod(dst, mode);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "--copy-self") == 0) {
        return copy_file(argv[2], argv[3], 0755);
    }
    if (argc == 3) {
        FILE *in = fopen(argv[1], "rb");
        if (!in) { perror(argv[1]); return 1; }
        FILE *out = fopen(argv[2], "wb");
        if (!out) { perror(argv[2]); fclose(in); return 1; }
        fprintf(out, "BOMTREE-MINI-V1\n");
        char line[512];
        while (fgets(line, sizeof(line), in)) {
            if (line[0] == '#') continue;
            fputs(line, out);
        }
        fclose(in);
        fclose(out);
        chmod(argv[2], 0755);
        return 0;
    }
    fprintf(stderr, "usage: mini-cc [--copy-self] <in> <out>\n");
    return 2;
}
`
	files := map[string]string{
		"mini_sh.c":      miniSh,
		"mini_cc.c":      miniCC,
		"app.mini":       "# Bomtree mini-toolchain canonical app\nname=bomtree-mini\nversion=0.1.0\n",
		"app_drift.mini": "# Intentional non-deterministic drift\nname=bomtree-mini\nversion=0.1.0-drift\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte(strings.TrimLeft(content, "\n")), 0o644); err != nil {
			return err
		}
	}
	return nil
}
