package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/builder"
	"github.com/bomtree/bomtree-system/internal/cache"
	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/gc"
	"github.com/bomtree/bomtree-system/internal/oci"
	"github.com/bomtree/bomtree-system/internal/repo"
	"github.com/bomtree/bomtree-system/internal/sbom"
	"github.com/bomtree/bomtree-system/internal/store"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func parseKeyValueFlags(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid KEY=VALUE flag %q", item)
		}
		out[k] = v
	}
	return out, nil
}

func parseCreatedFlag(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if sde := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); sde != "" {
			sec, err := strconv.ParseInt(sde, 10, 64)
			if err != nil {
				return time.Time{}, fmt.Errorf("invalid SOURCE_DATE_EPOCH %q: %w", sde, err)
			}
			return time.Unix(sec, 0).UTC(), nil
		}
		return time.Unix(0, 0).UTC(), nil
	}
	switch strings.ToLower(raw) {
	case "epoch":
		return time.Unix(0, 0).UTC(), nil
	case "now":
		return time.Now().UTC().Truncate(time.Second), nil
	}
	if sec, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(sec, 0).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --created value %q (expected epoch, now, unix seconds, or RFC3339)", raw)
	}
	return t.UTC(), nil
}

func parseCSVFlag(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func cmdOCI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("oci", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	targetFlag := fs.String("target", "", "comma-separated target arch(es): x86_64/amd64, aarch64/arm64")
	wsFile := fs.String("f", "", "workspace Starlark file (defaults to ./bomtree.bt if no refs given)")
	declName := fs.String("name", "", "image (or fallback shell) name in bomtree.bt")
	outputsFlag := fs.String("outputs", "", "comma-separated package output splits (default: out)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL (file://, http(s)://, s3://)")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy (required with --cache)")
	pinName := fs.String("pin", "", "persist closure(s) as a GC root pin under this name")
	hostToolchain := fs.Bool("host-toolchain", false, "layer host /usr underneath sandbox /usr during builds")
	hostPkgs := fs.String("host-pkgs", "gcc,glibc", "comma-separated non-root packages satisfied by host /usr when --host-toolchain is set")
	allowIncomplete := fs.Bool("allow-incomplete-closure", false, "allow skipping host_provided runtime dependencies")

	tagFlag := fs.String("tag", "", "image reference tag (e.g. my-app:latest)")
	outPath := fs.String("o", "", "output archive file or directory path (omit to auto-load into docker/podman)")
	loadFlag := fs.Bool("load", false, "stream archive to docker/podman load (defaults to true when -o is omitted)")
	runtimeBin := fs.String("runtime", "", "container runtime binary (docker or podman; auto-detected)")
	formatFlag := fs.String("format", oci.FormatOCIArchive, "output format: oci-archive, docker-archive, oci-dir")
	compFlag := fs.String("compression", oci.CompressionGzip, "layer compression: gzip, zstd, none")
	layersFlag := fs.String("layers", oci.LayerModeSingle, "layering strategy: single, package")
	overlayDir := fs.String("overlay", "", "directory overlaid on top of container rootfs (wins on collisions)")
	workDir := fs.String("workdir", "", "container working directory (default: /)")
	userFlag := fs.String("user", "", "container user (e.g. nonroot or 65532:65532)")
	createdFlag := fs.String("created", "", "image/tar timestamp: epoch, now, unix seconds, or RFC3339")
	sbomFmt := fs.String("sbom", "", "optional embedded SBOM format at /usr/share/bomtree/sbom.json (spdx or cyclonedx)")
	asJSON := fs.Bool("json", false, "print build result as JSON")

	var entrypointFlags, cmdFlags, envFlags, exposeFlags, labelFlags stringSliceFlag
	fs.Var(&entrypointFlags, "entrypoint", "container entrypoint argv element (repeatable)")
	fs.Var(&cmdFlags, "cmd", "container cmd argv element (repeatable)")
	fs.Var(&envFlags, "env", "container environment variable KEY=VAL (repeatable)")
	fs.Var(&exposeFlags, "expose", "exposed port PORT[/PROTO] (repeatable)")
	fs.Var(&labelFlags, "label", "image label KEY=VAL (repeatable)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cliRefs := fs.Args()
	effectiveWS := *wsFile
	if effectiveWS == "" && len(cliRefs) == 0 {
		if _, err := os.Stat("bomtree.bt"); err == nil {
			effectiveWS = "bomtree.bt"
		}
	}

	var (
		refs      = append([]string(nil), cliRefs...)
		ws        *eval.WorkspaceConfig
		imgDecl   *eval.ImageDecl
		aliases   map[string]string
		overrides []eval.OverrideRule
		env       = make(map[string]string)
		labels    = make(map[string]string)
	)
	if effectiveWS != "" {
		var err error
		ws, err = eval.EvalWorkspace(effectiveWS)
		if err != nil {
			return err
		}
		aliases = ws.Aliases()
		overrides = ws.Overrides

		// Select image(...), falling back to shell(...), then system(...).
		name := *declName
		if name != "" {
			if id, ok := ws.Images[name]; ok {
				cp := id
				imgDecl = &cp
			} else if sh, ok := ws.Shells[name]; ok && len(refs) == 0 {
				refs = append(refs, sh.Packages...)
				for k, v := range sh.Env {
					env[k] = v
				}
			} else if len(refs) == 0 {
				return fmt.Errorf("workspace %s has no image or shell %q", effectiveWS, name)
			}
		} else {
			if len(ws.Images) == 1 {
				for _, id := range ws.Images {
					cp := id
					imgDecl = &cp
				}
			} else if id, ok := ws.Images["default"]; ok {
				cp := id
				imgDecl = &cp
			} else if len(refs) == 0 {
				if len(ws.Shells) == 1 {
					for _, sh := range ws.Shells {
						refs = append(refs, sh.Packages...)
						for k, v := range sh.Env {
							env[k] = v
						}
					}
				} else if sh, ok := ws.Shells["dev"]; ok {
					refs = append(refs, sh.Packages...)
					for k, v := range sh.Env {
						env[k] = v
					}
				} else if ws.System != nil {
					refs = append(refs, ws.System.Packages...)
					for k, v := range ws.System.Env {
						env[k] = v
					}
				} else if len(ws.Images) > 1 {
					return fmt.Errorf("workspace %s defines multiple images (%s); pass --name",
						effectiveWS, strings.Join(ws.SortedImageNames(), ", "))
				} else {
					return fmt.Errorf("workspace %s defines no image, shell, or system packages", effectiveWS)
				}
			}
		}
		if imgDecl != nil && len(refs) == 0 {
			refs = append(refs, imgDecl.Packages...)
		}
	}

	if len(refs) == 0 {
		return fmt.Errorf("usage: bomtree oci [flags] [ref]... (or define image(...) in bomtree.bt)")
	}

	// Merge ImageDecl defaults with explicit CLI overrides.
	tag := *tagFlag
	outputs := parseCSVFlag(*outputsFlag)
	targets := parseCSVFlag(*targetFlag)
	overlay := *overlayDir
	work := *workDir
	user := *userFlag
	var entrypoint, cmd, exposed []string

	if imgDecl != nil {
		if !setFlags["tag"] && imgDecl.Tag != "" {
			tag = imgDecl.Tag
		}
		if !setFlags["outputs"] && len(imgDecl.Outputs) > 0 {
			outputs = append([]string(nil), imgDecl.Outputs...)
		}
		if !setFlags["target"] && len(imgDecl.Targets) > 0 {
			targets = append([]string(nil), imgDecl.Targets...)
		}
		if !setFlags["overlay"] && imgDecl.Overlay != "" {
			if filepath.IsAbs(imgDecl.Overlay) {
				overlay = imgDecl.Overlay
			} else {
				overlay = filepath.Join(filepath.Dir(effectiveWS), imgDecl.Overlay)
			}
		}
		if !setFlags["workdir"] && imgDecl.WorkingDir != "" {
			work = imgDecl.WorkingDir
		}
		if !setFlags["user"] && imgDecl.User != "" {
			user = imgDecl.User
		}
		entrypoint = append([]string(nil), imgDecl.Entrypoint...)
		cmd = append([]string(nil), imgDecl.Cmd...)
		exposed = append([]string(nil), imgDecl.ExposedPorts...)
		for k, v := range imgDecl.Env {
			env[k] = v
		}
		for k, v := range imgDecl.Labels {
			labels[k] = v
		}
	}

	if len(outputs) == 0 {
		outputs = []string{"out"}
	}
	if setFlags["entrypoint"] {
		entrypoint = append([]string(nil), entrypointFlags...)
	}
	if setFlags["cmd"] {
		cmd = append([]string(nil), cmdFlags...)
	}
	if setFlags["expose"] {
		exposed = append([]string(nil), exposeFlags...)
	}

	cliEnv, err := parseKeyValueFlags(envFlags)
	if err != nil {
		return err
	}
	for k, v := range cliEnv {
		env[k] = v
	}
	cliLabels, err := parseKeyValueFlags(labelFlags)
	if err != nil {
		return err
	}
	for k, v := range cliLabels {
		labels[k] = v
	}

	created, err := parseCreatedFlag(*createdFlag)
	if err != nil {
		return err
	}

	host := eval.HostPlatform()
	if len(targets) == 0 {
		targets = []string{host.Arch}
	}
	var targetPlatforms []eval.Platform
	seenArch := make(map[string]bool)
	for _, t := range targets {
		tp, err := eval.ParseArch(t)
		if err != nil {
			return err
		}
		if seenArch[tp.Arch] {
			continue
		}
		seenArch[tp.Arch] = true
		targetPlatforms = append(targetPlatforms, tp)
	}

	// Optional remote binary cache.
	var remote *cache.Client
	var policy *cache.TrustPolicy
	if *cacheURL != "" {
		if *keysFile == "" {
			return fmt.Errorf("--keys <keys.bt> is required when --cache is specified")
		}
		remote, err = cache.NewClient(*cacheURL)
		if err != nil {
			return err
		}
		policy, err = cache.EvalTrustPolicy(*keysFile)
		if err != nil {
			return err
		}
	}

	mgr := repo.NewManager(*storeDir, aliases)
	pins := make(map[string]repo.ResolvedRepo)
	if ws != nil {
		pins, err = resolveWorkspaceRepos(ctx, mgr, ws)
		if err != nil {
			return err
		}
	}

	st := store.New(*storeDir)
	b := builder.New(st, builder.Options{
		AllowHostUsr:     *hostToolchain,
		HostProvidedPkgs: parseHostPkgs(*hostToolchain, *hostPkgs),
		RemoteCache:      remote,
		TrustPolicy:      policy,
	})

	var (
		platInputs  []oci.PlatformInput
		pinClosures []string
		pinHashes   []string
	)
	for _, target := range targetPlatforms {
		ev := eval.NewEvaluator(mgr, host, target, overrides, pins)
		g, err := ev.EvalRefs(ctx, refs)
		if err != nil {
			return err
		}
		bres, err := b.BuildGraph(ctx, g)
		if err != nil {
			return err
		}
		rc, err := builder.CollectRuntimeClosure(g, bres, st, builder.RuntimeClosureOptions{
			Outputs:                outputs,
			AllowIncompleteClosure: *allowIncomplete,
		})
		if err != nil {
			return err
		}
		if len(rc.Manifests) == 0 {
			return fmt.Errorf("no package manifests produced for target %s", target.Arch)
		}

		var sbomBytes []byte
		if *sbomFmt != "" {
			switch strings.ToLower(*sbomFmt) {
			case "spdx", "spdx3":
				sbomBytes, err = sbom.ExportSPDX3(g, st, sbom.Options{})
			case "cyclonedx", "cdx":
				sbomBytes, err = sbom.ExportCycloneDX(g, st, sbom.Options{})
			default:
				return fmt.Errorf("unsupported --sbom format %q (expected spdx or cyclonedx)", *sbomFmt)
			}
			if err != nil {
				return fmt.Errorf("generating %s SBOM for %s: %w", *sbomFmt, target.Arch, err)
			}
		}

		if *pinName != "" {
			pinClosures = append(pinClosures, composefs.ClosureHash(rc.Manifests))
			pinHashes = append(pinHashes, rc.PkgHashes...)
		}

		platInputs = append(platInputs, oci.PlatformInput{
			Arch:      target.Arch,
			Manifests: rc.Manifests,
			Packages:  rc.Packages,
			SBOMBytes: sbomBytes,
		})
	}

	if *pinName != "" {
		if _, err := gc.RegisterPin(st.Root, gc.RootRecord{
			Name:      *pinName,
			Kind:      "pin",
			Closures:  pinClosures,
			PkgHashes: pinHashes,
		}); err != nil {
			return fmt.Errorf("pinning image %q: %w", *pinName, err)
		}
	}

	shouldLoad := *loadFlag
	if !setFlags["load"] && *outPath == "" {
		shouldLoad = true
	}

	res, err := oci.Build(ctx, oci.BuildOptions{
		Store:        st,
		Platforms:    platInputs,
		Tag:          tag,
		Format:       *formatFlag,
		Compression:  *compFlag,
		LayerMode:    *layersFlag,
		OverlayDir:   overlay,
		Entrypoint:   entrypoint,
		Cmd:          cmd,
		Env:          env,
		WorkingDir:   work,
		User:         user,
		ExposedPorts: exposed,
		Labels:       labels,
		Created:      created,
		OutputPath:   *outPath,
		Load:         shouldLoad,
		RuntimeBin:   *runtimeBin,
	})
	if err != nil {
		return err
	}

	if *asJSON {
		return printJSON(res)
	}
	var archList []string
	for _, p := range res.Platforms {
		archList = append(archList, p.OCIArch)
	}
	fmt.Printf("Image %s (%s)\n", res.Tag, res.ImageDigest)
	fmt.Printf("  format=%s compression=%s layers=%s platforms=%s\n",
		res.Format, res.Compression, res.LayerMode, strings.Join(archList, ","))
	if res.OutputPath != "" {
		fmt.Printf("  wrote %s", res.OutputPath)
		if res.SizeBytes > 0 {
			fmt.Printf(" (%d bytes)", res.SizeBytes)
		}
		fmt.Println()
	}
	if res.Loaded {
		fmt.Printf("  loaded via %s", res.Runtime)
		if res.LoadOutput != "" {
			fmt.Printf(": %s", res.LoadOutput)
		}
		fmt.Println()
	}
	return nil
}
