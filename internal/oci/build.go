package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/bomtree/bomtree-system/internal/composefs"
	"github.com/bomtree/bomtree-system/internal/store"
)

const (
	FormatOCIArchive    = "oci-archive"
	FormatDockerArchive = "docker-archive"
	FormatOCIDir        = "oci-dir"

	CompressionGzip = "gzip"
	CompressionZstd = "zstd"
	CompressionNone = "none"

	LayerModeSingle  = "single"
	LayerModePackage = "package"
)

// PlatformInput provides the built runtime closure manifests for one target architecture.
type PlatformInput struct {
	Arch      string            // Bomtree arch ("x86_64" or "aarch64")
	Manifests []*store.Manifest // Runtime closure manifests for this arch
	Packages  []string          // Sorted pkg:version strings for provenance label
	SBOMBytes []byte            // Optional embedded SBOM JSON bytes
}

// BuildOptions configures building an OCI/Docker image from Bomtree closures.
type BuildOptions struct {
	Store        *store.Store
	Platforms    []PlatformInput
	Tag          string // Optional; auto-generated from digest if empty
	Format       string // oci-archive (default), docker-archive, oci-dir
	Compression  string // gzip (default), zstd, none
	LayerMode    string // single (default), package
	OverlayDir   string
	Entrypoint   []string
	Cmd          []string
	Env          map[string]string
	WorkingDir   string
	User         string
	ExposedPorts []string
	Labels       map[string]string
	Created      time.Time // Zero -> Unix epoch (1970-01-01T00:00:00Z)
	OutputPath   string    // Optional when Load is true
	Load         bool
	RuntimeBin   string
}

// PlatformResult summarizes a single built platform manifest.
type PlatformResult struct {
	Arch           string   `json:"arch"`
	OCIArch        string   `json:"oci_arch"`
	ClosureHash    string   `json:"closure_hash"`
	ManifestDigest string   `json:"manifest_digest"`
	ConfigDigest   string   `json:"config_digest"`
	LayerDigests   []string `json:"layer_digests"`
	DiffIDs        []string `json:"diff_ids"`
	Packages       []string `json:"packages"`
}

// BuildResult summarizes the completed OCI build/export/load operation.
type BuildResult struct {
	Tag         string           `json:"tag"`
	IndexDigest string           `json:"index_digest,omitempty"`
	ImageDigest string           `json:"image_digest"`
	Format      string           `json:"format"`
	Compression string           `json:"compression"`
	LayerMode   string           `json:"layer_mode"`
	Platforms   []PlatformResult `json:"platforms"`
	OutputPath  string           `json:"output_path,omitempty"`
	Loaded      bool             `json:"loaded,omitempty"`
	Runtime     string           `json:"runtime,omitempty"`
	LoadOutput  string           `json:"load_output,omitempty"`
	SizeBytes   int64            `json:"size_bytes,omitempty"`
}

type stagedBlob struct {
	digest string // "sha256:<hex>"
	hex    string
	size   int64
	path   string
}

type stagedStore struct {
	dir   string
	blobs map[string]stagedBlob // hex -> stagedBlob
}

func newStagedStore(dir string) *stagedStore {
	return &stagedStore{
		dir:   dir,
		blobs: make(map[string]stagedBlob),
	}
}

func (bs *stagedStore) putBytes(data []byte) (stagedBlob, error) {
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	if existing, ok := bs.blobs[hexSum]; ok {
		return existing, nil
	}
	p := filepath.Join(bs.dir, hexSum)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return stagedBlob{}, err
	}
	b := stagedBlob{
		digest: "sha256:" + hexSum,
		hex:    hexSum,
		size:   int64(len(data)),
		path:   p,
	}
	bs.blobs[hexSum] = b
	return b, nil
}

func (bs *stagedStore) putTempFile(tmpPath, hexSum string, size int64) (stagedBlob, error) {
	if existing, ok := bs.blobs[hexSum]; ok {
		_ = os.Remove(tmpPath)
		return existing, nil
	}
	dst := filepath.Join(bs.dir, hexSum)
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return stagedBlob{}, err
	}
	b := stagedBlob{
		digest: "sha256:" + hexSum,
		hex:    hexSum,
		size:   size,
		path:   dst,
	}
	bs.blobs[hexSum] = b
	return b, nil
}

func (bs *stagedStore) sortedHexKeys() []string {
	keys := make([]string, 0, len(bs.blobs))
	for k := range bs.blobs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Build materializes one or more platform closures into a deterministic OCI Image Layout,
// optionally writes it to disk (oci-archive, docker-archive, or oci-dir), and optionally
// streams it into docker/podman load.
func Build(ctx context.Context, opts BuildOptions) (*BuildResult, error) {
	if opts.Store == nil {
		return nil, fmt.Errorf("oci.Build: Store is required")
	}
	if len(opts.Platforms) == 0 {
		return nil, fmt.Errorf("oci.Build: at least one platform is required")
	}

	format := opts.Format
	if format == "" {
		format = FormatOCIArchive
	}
	switch format {
	case FormatOCIArchive, FormatDockerArchive, FormatOCIDir:
	default:
		return nil, fmt.Errorf("unsupported format %q (expected oci-archive, docker-archive, or oci-dir)", format)
	}

	compression := opts.Compression
	if compression == "" {
		compression = CompressionGzip
	}
	switch compression {
	case CompressionGzip, CompressionZstd, CompressionNone:
	default:
		return nil, fmt.Errorf("unsupported compression %q (expected gzip, zstd, or none)", compression)
	}

	layerMode := opts.LayerMode
	if layerMode == "" {
		layerMode = LayerModeSingle
	}
	switch layerMode {
	case LayerModeSingle, LayerModePackage:
	default:
		return nil, fmt.Errorf("unsupported layer mode %q (expected single or package)", layerMode)
	}

	if format == FormatDockerArchive && len(opts.Platforms) > 1 {
		return nil, fmt.Errorf("format docker-archive only supports single-platform images (got %d targets); use --format oci-archive or --format oci-dir for multi-arch", len(opts.Platforms))
	}
	if format == FormatOCIDir && opts.OutputPath == "" {
		return nil, fmt.Errorf("format oci-dir requires an output path (-o DIR)")
	}
	if !opts.Load && opts.OutputPath == "" {
		return nil, fmt.Errorf("oci.Build: either OutputPath or Load must be set")
	}

	workingDir := opts.WorkingDir
	if workingDir == "" {
		workingDir = "/"
	}

	created := opts.Created.UTC()
	if opts.Created.IsZero() {
		created = time.Unix(0, 0).UTC()
	}

	if err := opts.Store.EnsureDirs(); err != nil {
		return nil, err
	}
	stageDir, err := os.MkdirTemp(filepath.Join(opts.Store.Root, "tmp"), "oci-build-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	blobsDir := filepath.Join(stageDir, "blobs")
	if err := os.MkdirAll(blobsDir, 0o755); err != nil {
		return nil, err
	}
	bs := newStagedStore(blobsDir)

	var (
		platformResults []PlatformResult
		platformDescs   []Descriptor
		dockerCompat    *dockerManifestItem
		lastConfigHex   string
	)

	for _, p := range opts.Platforms {
		ociArch, err := OCIArch(p.Arch)
		if err != nil {
			return nil, err
		}
		tree, err := composefs.MergeManifests(p.Manifests)
		if err != nil {
			return nil, fmt.Errorf("merging manifests for %s: %w", p.Arch, err)
		}

		rfOpts := RootfsOptions{
			OverlayDir: opts.OverlayDir,
			SBOMBytes:  p.SBOMBytes,
		}

		var (
			layers   [][]RootEntry
			comments []string
		)
		switch layerMode {
		case LayerModeSingle:
			single, err := BuildSingleLayerRootfs(opts.Store, tree, rfOpts)
			if err != nil {
				return nil, fmt.Errorf("building rootfs for %s: %w", p.Arch, err)
			}
			layers = [][]RootEntry{single}
			comments = []string{fmt.Sprintf("bomtree closure %s", tree.ClosureHash)}
		case LayerModePackage:
			pkgLayers, glue, cmt, err := BuildPackageLayersRootfs(opts.Store, p.Manifests, tree, rfOpts)
			if err != nil {
				return nil, fmt.Errorf("building package layers for %s: %w", p.Arch, err)
			}
			layers = append(pkgLayers, glue)
			comments = cmt
		}

		// Inspect effective rootfs presence for defaults (bash/sh, ca-certificates).
		hasBash := false
		hasSh := false
		hasCA := false
		for _, layer := range layers {
			for _, e := range layer {
				switch e.Path {
				case "usr/bin/bash", "bin/bash":
					hasBash = true
				case "usr/bin/sh", "bin/sh":
					hasSh = true
				case "etc/ssl/certs/ca-certificates.crt":
					hasCA = true
				}
			}
		}

		layerMT := layerMediaType(compression)
		var (
			layerDescs   []Descriptor
			layerDigests []string
			layerHexes   []string
			diffIDs      []string
			history      []History
		)
		for i, entries := range layers {
			blob, diffID, err := writeLayerBlob(bs, stageDir, entries, compression, created)
			if err != nil {
				return nil, fmt.Errorf("writing layer %d for %s: %w", i, p.Arch, err)
			}
			layerDescs = append(layerDescs, Descriptor{
				MediaType: layerMT,
				Digest:    blob.digest,
				Size:      blob.size,
			})
			layerDigests = append(layerDigests, blob.digest)
			layerHexes = append(layerHexes, blob.hex)
			diffIDs = append(diffIDs, diffID)
			cTime := created
			history = append(history, History{
				Created:   &cTime,
				CreatedBy: comments[i],
			})
		}

		envList := buildContainerEnv(tree.ClosureHash, hasCA, opts.Env)
		entrypoint := append([]string(nil), opts.Entrypoint...)
		cmd := append([]string(nil), opts.Cmd...)
		if len(entrypoint) == 0 && len(cmd) == 0 {
			if hasBash {
				cmd = []string{"/bin/bash"}
			} else if hasSh {
				cmd = []string{"/bin/sh"}
			}
		}

		labels := make(map[string]string, len(opts.Labels)+2)
		for k, v := range opts.Labels {
			labels[k] = v
		}
		labels["org.bomtree.closure"] = tree.ClosureHash
		pkgs := append([]string(nil), p.Packages...)
		sort.Strings(pkgs)
		if len(pkgs) > 0 {
			labels["org.bomtree.packages"] = strings.Join(pkgs, ",")
		}

		var exposed map[string]struct{}
		if len(opts.ExposedPorts) > 0 {
			exposed = make(map[string]struct{}, len(opts.ExposedPorts))
			for _, port := range opts.ExposedPorts {
				port = strings.TrimSpace(port)
				if port == "" {
					continue
				}
				if !strings.Contains(port, "/") {
					port += "/tcp"
				}
				exposed[port] = struct{}{}
			}
		}

		cTime := created
		imgCfg := ImageConfig{
			Created:      &cTime,
			Architecture: ociArch,
			OS:           "linux",
			Config: ContainerConfig{
				User:         opts.User,
				ExposedPorts: exposed,
				Env:          envList,
				Entrypoint:   entrypoint,
				Cmd:          cmd,
				WorkingDir:   workingDir,
				Labels:       labels,
			},
			RootFS: RootFS{
				Type:    "layers",
				DiffIDs: diffIDs,
			},
			History: history,
		}
		cfgBytes, err := json.Marshal(imgCfg)
		if err != nil {
			return nil, err
		}
		cfgBlob, err := bs.putBytes(cfgBytes)
		if err != nil {
			return nil, err
		}
		lastConfigHex = cfgBlob.hex

		mf := Manifest{
			SchemaVersion: 2,
			MediaType:     MediaTypeImageManifest,
			Config: Descriptor{
				MediaType: MediaTypeImageConfig,
				Digest:    cfgBlob.digest,
				Size:      cfgBlob.size,
			},
			Layers: layerDescs,
			Annotations: map[string]string{
				AnnotationCreated: created.Format(time.RFC3339),
			},
		}
		mfBytes, err := json.Marshal(mf)
		if err != nil {
			return nil, err
		}
		mfBlob, err := bs.putBytes(mfBytes)
		if err != nil {
			return nil, err
		}

		plat := &Platform{
			Architecture: ociArch,
			OS:           "linux",
		}
		platformDescs = append(platformDescs, Descriptor{
			MediaType: MediaTypeImageManifest,
			Digest:    mfBlob.digest,
			Size:      mfBlob.size,
			Platform:  plat,
		})
		platformResults = append(platformResults, PlatformResult{
			Arch:           p.Arch,
			OCIArch:        ociArch,
			ClosureHash:    tree.ClosureHash,
			ManifestDigest: mfBlob.digest,
			ConfigDigest:   cfgBlob.digest,
			LayerDigests:   layerDigests,
			DiffIDs:        diffIDs,
			Packages:       pkgs,
		})

		if len(opts.Platforms) == 1 {
			dockerLayers := make([]string, len(layerHexes))
			for i, h := range layerHexes {
				dockerLayers[i] = "blobs/sha256/" + h
			}
			dockerCompat = &dockerManifestItem{
				Config: "blobs/sha256/" + cfgBlob.hex,
				Layers: dockerLayers,
			}
		}
	}

	var (
		imageDigest string
		indexDigest string
		topDesc     Descriptor
	)
	if len(platformDescs) == 1 {
		imageDigest = platformDescs[0].Digest
		topDesc = platformDescs[0]
	} else {
		innerIdx := Index{
			SchemaVersion: 2,
			MediaType:     MediaTypeImageIndex,
			Manifests:     platformDescs,
		}
		innerBytes, err := json.Marshal(innerIdx)
		if err != nil {
			return nil, err
		}
		innerBlob, err := bs.putBytes(innerBytes)
		if err != nil {
			return nil, err
		}
		indexDigest = innerBlob.digest
		imageDigest = innerBlob.digest
		topDesc = Descriptor{
			MediaType: MediaTypeImageIndex,
			Digest:    innerBlob.digest,
			Size:      innerBlob.size,
		}
	}

	tag := strings.TrimSpace(opts.Tag)
	if tag == "" {
		short := store.TrimHashPrefix(imageDigest)
		if len(short) > 12 {
			short = short[:12]
		}
		tag = "bomtree-image:" + short
	}
	topDesc.Annotations = map[string]string{
		AnnotationRefName: NormalizeOCIRef(tag),
	}

	layoutBytes, err := json.Marshal(ImageLayout{ImageLayoutVersion: ImageLayoutVersion})
	if err != nil {
		return nil, err
	}
	topIndexBytes, err := json.Marshal(Index{
		SchemaVersion: 2,
		MediaType:     MediaTypeImageIndex,
		Manifests:     []Descriptor{topDesc},
	})
	if err != nil {
		return nil, err
	}

	var dockerManifestBytes, dockerReposBytes []byte
	if format == FormatDockerArchive && dockerCompat != nil {
		dockerCompat.RepoTags = []string{tag}
		dockerManifestBytes, err = json.Marshal([]dockerManifestItem{*dockerCompat})
		if err != nil {
			return nil, err
		}
		repo, ref := SplitTag(tag)
		repos := map[string]map[string]string{
			repo: {ref: lastConfigHex},
		}
		dockerReposBytes, err = json.Marshal(repos)
		if err != nil {
			return nil, err
		}
	}

	res := &BuildResult{
		Tag:         tag,
		IndexDigest: indexDigest,
		ImageDigest: imageDigest,
		Format:      format,
		Compression: compression,
		LayerMode:   layerMode,
		Platforms:   platformResults,
		OutputPath:  opts.OutputPath,
	}

	if opts.OutputPath != "" {
		if format == FormatOCIDir {
			if err := writeOCIDirAtomic(opts.OutputPath, bs, layoutBytes, topIndexBytes); err != nil {
				return nil, err
			}
		} else {
			size, err := writeArchiveAtomic(opts.OutputPath, bs, layoutBytes, topIndexBytes, dockerManifestBytes, dockerReposBytes)
			if err != nil {
				return nil, err
			}
			res.SizeBytes = size
		}
	}

	if opts.Load {
		isMulti := len(platformDescs) > 1
		var (
			loadOut string
			rt      string
			loadErr error
		)
		if opts.OutputPath != "" && format != FormatOCIDir {
			f, err := os.Open(opts.OutputPath)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			loadOut, rt, loadErr = LoadIntoDaemon(ctx, opts.RuntimeBin, f, isMulti)
		} else {
			pr, pw := io.Pipe()
			errCh := make(chan error, 1)
			go func() {
				// Always emit pure oci-archive when streaming directly for --load (or oci-dir + --load).
				errCh <- writeArchive(pw, bs, layoutBytes, topIndexBytes, nil, nil)
				_ = pw.Close()
			}()
			loadOut, rt, loadErr = LoadIntoDaemon(ctx, opts.RuntimeBin, pr, isMulti)
			_ = pr.Close()
			if werr := <-errCh; werr != nil && loadErr == nil {
				loadErr = werr
			}
		}
		if loadErr != nil {
			return nil, loadErr
		}
		res.Loaded = true
		res.Runtime = rt
		res.LoadOutput = loadOut
	}

	return res, nil
}

func layerMediaType(compression string) string {
	switch compression {
	case CompressionNone:
		return MediaTypeLayerTar
	case CompressionZstd:
		return MediaTypeLayerTarZstd
	default:
		return MediaTypeLayerTarGzip
	}
}

func writeLayerBlob(bs *stagedStore, stageDir string, entries []RootEntry, compression string, created time.Time) (stagedBlob, string, error) {
	tmpFile, err := os.CreateTemp(stageDir, "layer-*")
	if err != nil {
		return stagedBlob{}, "", err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	blobHasher := sha256.New()
	countW := &countingWriter{w: io.MultiWriter(blobHasher, tmpFile)}

	var (
		compCloser io.Closer
		compW      io.Writer = countW
	)
	switch compression {
	case CompressionNone:
		compW = countW
	case CompressionGzip:
		gw, err := gzip.NewWriterLevel(countW, gzip.DefaultCompression)
		if err != nil {
			return stagedBlob{}, "", err
		}
		gw.Header.ModTime = time.Unix(0, 0).UTC()
		gw.Header.OS = 255
		compW = gw
		compCloser = gw
	case CompressionZstd:
		zw, err := zstd.NewWriter(countW, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault))
		if err != nil {
			return stagedBlob{}, "", err
		}
		compW = zw
		compCloser = zw
	default:
		return stagedBlob{}, "", fmt.Errorf("unsupported compression %q", compression)
	}

	diffHasher := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(diffHasher, compW))

	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.Path,
			Format:   tar.FormatPAX,
			Uid:      0,
			Gid:      0,
			Uname:    "root",
			Gname:    "root",
			ModTime:  created,
			Mode:     int64(e.Mode & 0o7777),
			Typeflag: tar.TypeReg,
		}
		switch e.Type {
		case "dir":
			hdr.Typeflag = tar.TypeDir
			hdr.Name = strings.TrimSuffix(e.Path, "/") + "/"
			hdr.Size = 0
			if err := tw.WriteHeader(hdr); err != nil {
				return stagedBlob{}, "", err
			}
		case "symlink":
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = e.Target
			hdr.Size = 0
			if err := tw.WriteHeader(hdr); err != nil {
				return stagedBlob{}, "", err
			}
		case "reg":
			hdr.Typeflag = tar.TypeReg
			if e.ObjectPath != "" {
				info, err := os.Stat(e.ObjectPath)
				if err != nil {
					return stagedBlob{}, "", err
				}
				hdr.Size = info.Size()
				if err := tw.WriteHeader(hdr); err != nil {
					return stagedBlob{}, "", err
				}
				f, err := os.Open(e.ObjectPath)
				if err != nil {
					return stagedBlob{}, "", err
				}
				_, copyErr := io.Copy(tw, f)
				_ = f.Close()
				if copyErr != nil {
					return stagedBlob{}, "", copyErr
				}
			} else {
				hdr.Size = int64(len(e.InlineData))
				if err := tw.WriteHeader(hdr); err != nil {
					return stagedBlob{}, "", err
				}
				if _, err := tw.Write(e.InlineData); err != nil {
					return stagedBlob{}, "", err
				}
			}
		default:
			return stagedBlob{}, "", fmt.Errorf("unsupported rootfs entry type %q for %q", e.Type, e.Path)
		}
	}

	if err := tw.Close(); err != nil {
		return stagedBlob{}, "", err
	}
	if compCloser != nil {
		if err := compCloser.Close(); err != nil {
			return stagedBlob{}, "", err
		}
	}
	if err := tmpFile.Close(); err != nil {
		return stagedBlob{}, "", err
	}

	blobHex := hex.EncodeToString(blobHasher.Sum(nil))
	diffID := "sha256:" + hex.EncodeToString(diffHasher.Sum(nil))
	blob, err := bs.putTempFile(tmpPath, blobHex, countW.n)
	if err != nil {
		return stagedBlob{}, "", err
	}
	cleanup = false
	return blob, diffID, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func buildContainerEnv(closureHash string, hasCA bool, extra map[string]string) []string {
	merged := map[string]string{
		"PATH":            "/usr/sbin:/usr/bin:/sbin:/bin",
		"BOMTREE_CLOSURE": closureHash,
	}
	if hasCA {
		merged["SSL_CERT_FILE"] = "/etc/ssl/certs/ca-certificates.crt"
	}
	for k, v := range extra {
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func writeOCIDirAtomic(dstDir string, bs *stagedStore, layoutBytes, indexBytes []byte) error {
	parent := filepath.Dir(dstDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(parent, ".bomtree-oci-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	blobOut := filepath.Join(tmpDir, "blobs", "sha256")
	if err := os.MkdirAll(blobOut, 0o755); err != nil {
		return err
	}
	for _, h := range bs.sortedHexKeys() {
		b := bs.blobs[h]
		if err := copyBlobFile(b.path, filepath.Join(blobOut, h)); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "oci-layout"), layoutBytes, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "index.json"), indexBytes, 0o644); err != nil {
		return err
	}

	if err := os.RemoveAll(dstDir); err != nil {
		return err
	}
	if err := os.Rename(tmpDir, dstDir); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeArchiveAtomic(dstPath string, bs *stagedStore, layoutBytes, indexBytes, dockerManifestBytes, dockerReposBytes []byte) (int64, error) {
	parent := filepath.Dir(dstPath)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return 0, err
	}
	tmpFile, err := os.CreateTemp(parent, ".bomtree-oci-*.tar")
	if err != nil {
		return 0, err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	cw := &countingWriter{w: tmpFile}
	if err := writeArchive(cw, bs, layoutBytes, indexBytes, dockerManifestBytes, dockerReposBytes); err != nil {
		return 0, err
	}
	if err := tmpFile.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return 0, err
	}
	cleanup = false
	return cw.n, nil
}

func writeArchive(w io.Writer, bs *stagedStore, layoutBytes, indexBytes, dockerManifestBytes, dockerReposBytes []byte) error {
	type archEntry struct {
		name string
		data []byte
		path string
		size int64
	}
	var items []archEntry
	for _, h := range bs.sortedHexKeys() {
		b := bs.blobs[h]
		items = append(items, archEntry{
			name: "blobs/sha256/" + h,
			path: b.path,
			size: b.size,
		})
	}
	items = append(items,
		archEntry{name: "index.json", data: indexBytes, size: int64(len(indexBytes))},
		archEntry{name: "oci-layout", data: layoutBytes, size: int64(len(layoutBytes))},
	)
	if len(dockerManifestBytes) > 0 {
		items = append(items, archEntry{
			name: "manifest.json",
			data: dockerManifestBytes,
			size: int64(len(dockerManifestBytes)),
		})
	}
	if len(dockerReposBytes) > 0 {
		items = append(items, archEntry{
			name: "repositories",
			data: dockerReposBytes,
			size: int64(len(dockerReposBytes)),
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].name < items[j].name
	})

	epoch := time.Unix(0, 0).UTC()
	tw := tar.NewWriter(w)
	for _, it := range items {
		hdr := &tar.Header{
			Name:     it.name,
			Format:   tar.FormatPAX,
			Mode:     0o644,
			Uid:      0,
			Gid:      0,
			Uname:    "root",
			Gname:    "root",
			ModTime:  epoch,
			Size:     it.size,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if it.path != "" {
			f, err := os.Open(it.path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			_ = f.Close()
			if copyErr != nil {
				return copyErr
			}
		} else {
			if _, err := io.Copy(tw, bytes.NewReader(it.data)); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

func copyBlobFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
