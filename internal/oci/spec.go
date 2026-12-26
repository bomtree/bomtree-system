package oci

import (
	"fmt"
	"strings"
	"time"
)

const (
	ImageLayoutVersion = "1.0.0"

	MediaTypeImageIndex    = "application/vnd.oci.image.index.v1+json"
	MediaTypeImageManifest = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeImageConfig   = "application/vnd.oci.image.config.v1+json"
	MediaTypeLayerTar      = "application/vnd.oci.image.layer.v1.tar"
	MediaTypeLayerTarGzip  = "application/vnd.oci.image.layer.v1.tar+gzip"
	MediaTypeLayerTarZstd  = "application/vnd.oci.image.layer.v1.tar+zstd"

	AnnotationRefName        = "org.opencontainers.image.ref.name"
	AnnotationContainerdName = "io.containerd.image.name"
	AnnotationCreated        = "org.opencontainers.image.created"
)

// ImageLayout represents the oci-layout JSON file in an OCI Image Layout.
type ImageLayout struct {
	ImageLayoutVersion string `json:"imageLayoutVersion"`
}

// Index represents an OCI Image Index (application/vnd.oci.image.index.v1+json).
type Index struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	Manifests     []Descriptor      `json:"manifests"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// Manifest represents an OCI Image Manifest (application/vnd.oci.image.manifest.v1+json).
type Manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	Config        Descriptor        `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// Descriptor describes a content-addressed OCI blob.
type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *Platform         `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Platform identifies the target OS and CPU architecture for an image manifest.
type Platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

// ImageConfig represents an OCI Image Config JSON document.
type ImageConfig struct {
	Created      *time.Time      `json:"created,omitempty"`
	Architecture string          `json:"architecture"`
	OS           string          `json:"os"`
	Config       ContainerConfig `json:"config"`
	RootFS       RootFS          `json:"rootfs"`
	History      []History       `json:"history,omitempty"`
}

// ContainerConfig holds runtime execution parameters for an OCI container.
type ContainerConfig struct {
	User         string              `json:"User,omitempty"`
	ExposedPorts map[string]struct{} `json:"ExposedPorts,omitempty"`
	Env          []string            `json:"Env,omitempty"`
	Entrypoint   []string            `json:"Entrypoint,omitempty"`
	Cmd          []string            `json:"Cmd,omitempty"`
	WorkingDir   string              `json:"WorkingDir,omitempty"`
	Labels       map[string]string   `json:"Labels,omitempty"`
}

// RootFS describes the ordered uncompressed layer diff IDs.
type RootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

// History records a single layer's provenance metadata.
type History struct {
	Created    *time.Time `json:"created,omitempty"`
	CreatedBy  string     `json:"created_by,omitempty"`
	Comment    string     `json:"comment,omitempty"`
	EmptyLayer bool       `json:"empty_layer,omitempty"`
}

// dockerManifestItem represents an entry in legacy Docker archive manifest.json.
type dockerManifestItem struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

// OCIArch maps Bomtree/Go architecture identifiers to OCI platform architecture names.
func OCIArch(arch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported OCI architecture %q (supported: x86_64, amd64, aarch64, arm64)", arch)
	}
}

// SplitTag splits an image reference into repository and tag, defaulting tag to "latest"
// and handling registry ports such as "localhost:5000/app:v1" accurately.
func SplitTag(tag string) (repo, ref string) {
	tag = strings.TrimSpace(tag)
	lastSlash := strings.LastIndex(tag, "/")
	lastColon := strings.LastIndex(tag, ":")
	if lastColon > lastSlash {
		return tag[:lastColon], tag[lastColon+1:]
	}
	return tag, "latest"
}

// NormalizeOCIRef qualifies short image references (e.g. "my-app:v1" -> "docker.io/library/my-app:v1"
// and "org/app:v1" -> "docker.io/org/app:v1") so containerd-backed Docker image stores resolve them
// cleanly on `docker load`, `docker inspect`, and `docker run`.
func NormalizeOCIRef(tag string) string {
	repo, ref := SplitTag(tag)
	if repo == "" {
		return tag
	}
	if !strings.Contains(repo, "/") {
		return "docker.io/library/" + repo + ":" + ref
	}
	first, _, _ := strings.Cut(repo, "/")
	if !strings.Contains(first, ".") && !strings.Contains(first, ":") && first != "localhost" {
		return "docker.io/" + repo + ":" + ref
	}
	return repo + ":" + ref
}
