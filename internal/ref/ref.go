package ref

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	featureNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	outputNameRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	hexSHARe      = regexp.MustCompile(`^[0-9a-f]{4,40}$`)
	pkgCharRe     = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)
)

// FeatureMod represents enabling or disabling a single package feature flag.
type FeatureMod struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// Ref represents a parsed Bomtree package reference:
// <repo>[@<rev>[@<commit-prefix>]]#<package>[:<version>][[feat1,-feat2,...]][^<output>]
type Ref struct {
	Repo         string       `json:"repo"`
	Rev          string       `json:"rev,omitempty"`
	CommitPrefix string       `json:"commit_prefix,omitempty"`
	Package      string       `json:"package"`
	Version      string       `json:"version,omitempty"`
	Features     []FeatureMod `json:"features,omitempty"`
	Output       string       `json:"output,omitempty"`
}

// Label represents a parsed intra-repo Starlark label:
// //<path>[:<version>][[feat1,-feat2,...]][^<output>]
type Label struct {
	Path     string       `json:"path"`
	Package  string       `json:"package"`
	Version  string       `json:"version,omitempty"`
	Features []FeatureMod `json:"features,omitempty"`
	Output   string       `json:"output,omitempty"`
}

// IsHexSHA reports whether s is a valid 4-to-40-character lowercase hex SHA prefix or full SHA.
func IsHexSHA(s string) bool {
	return hexSHARe.MatchString(s)
}

// ParseRevAndPrefix parses a revision string that may contain an inline commit prefix:
// "<rev>@<commit-prefix>" or "<rev>".
func ParseRevAndPrefix(raw string) (rev, commitPrefix string, err error) {
	if raw == "" {
		return "", "", nil
	}
	parts := strings.Split(raw, "@")
	switch len(parts) {
	case 1:
		if parts[0] == "" {
			return "", "", fmt.Errorf("empty revision")
		}
		return parts[0], "", nil
	case 2:
		if parts[0] == "" {
			return "", "", fmt.Errorf("empty revision before '@'")
		}
		if !IsHexSHA(parts[1]) {
			return "", "", fmt.Errorf("invalid commit prefix %q: must be 4-40 lowercase hex chars", parts[1])
		}
		return parts[0], parts[1], nil
	default:
		return "", "", fmt.Errorf("invalid revision %q: too many '@' separators", raw)
	}
}

// Parse parses a Bomtree package reference string.
func Parse(raw string) (Ref, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Ref{}, fmt.Errorf("empty reference")
	}

	hashIdx := strings.IndexByte(raw, '#')
	if hashIdx < 0 {
		return Ref{}, fmt.Errorf("invalid reference %q: missing '#' package separator", raw)
	}

	left := raw[:hashIdx]
	right := raw[hashIdx+1:]
	if left == "" {
		return Ref{}, fmt.Errorf("invalid reference %q: empty repository part", raw)
	}
	if right == "" {
		return Ref{}, fmt.Errorf("invalid reference %q: empty package part", raw)
	}

	repo, rev, commitPrefix, err := parseRepoAndRev(left)
	if err != nil {
		return Ref{}, fmt.Errorf("invalid reference %q: %w", raw, err)
	}

	withoutOut, output, err := parseOutput(right)
	if err != nil {
		return Ref{}, fmt.Errorf("invalid reference %q: %w", raw, err)
	}

	pkgAndVer, features, err := parseFeatures(withoutOut)
	if err != nil {
		return Ref{}, fmt.Errorf("invalid reference %q: %w", raw, err)
	}

	pkg, version, err := parsePackageAndVersion(pkgAndVer)
	if err != nil {
		return Ref{}, fmt.Errorf("invalid reference %q: %w", raw, err)
	}

	return Ref{
		Repo:         repo,
		Rev:          rev,
		CommitPrefix: commitPrefix,
		Package:      pkg,
		Version:      version,
		Features:     features,
		Output:       output,
	}, nil
}

// parseRepoAndRev splits <repo>[@<rev>[@<commit-prefix>]] while ignoring '@' in URL authority
// (e.g. ssh://git@github.com/acme/pkgs@v1.0).
func parseRepoAndRev(left string) (repo, rev, commitPrefix string, err error) {
	searchStart := 0
	if schemeIdx := strings.Index(left, "://"); schemeIdx >= 0 {
		afterScheme := left[schemeIdx+3:]
		slashIdx := strings.IndexByte(afterScheme, '/')
		if slashIdx < 0 {
			return "", "", "", fmt.Errorf("repository URL %q missing path", left)
		}
		searchStart = schemeIdx + 3 + slashIdx
	}

	atIdx := strings.IndexByte(left[searchStart:], '@')
	if atIdx < 0 {
		return left, "", "", nil
	}
	atIdx += searchStart

	repo = left[:atIdx]
	if repo == "" {
		return "", "", "", fmt.Errorf("empty repository name")
	}

	revPart := left[atIdx+1:]
	if revPart == "" {
		return "", "", "", fmt.Errorf("empty revision after '@'")
	}

	rev, commitPrefix, err = ParseRevAndPrefix(revPart)
	if err != nil {
		return "", "", "", err
	}
	return repo, rev, commitPrefix, nil
}

func parseFeatures(s string) (rest string, features []FeatureMod, err error) {
	if !strings.HasSuffix(s, "]") {
		if strings.ContainsAny(s, "[]") {
			return "", nil, fmt.Errorf("malformed feature brackets in %q", s)
		}
		return s, nil, nil
	}

	openIdx := strings.IndexByte(s, '[')
	if openIdx < 0 {
		return "", nil, fmt.Errorf("unmatched ']' in %q", s)
	}
	if strings.ContainsAny(s[:openIdx], "[]") {
		return "", nil, fmt.Errorf("malformed feature brackets in %q", s)
	}

	rest = s[:openIdx]
	inside := s[openIdx+1 : len(s)-1]
	if strings.ContainsAny(inside, "[]") {
		return "", nil, fmt.Errorf("nested feature brackets in %q", s)
	}
	if inside == "" {
		return "", nil, fmt.Errorf("empty feature list '[]'")
	}

	seen := make(map[string]bool)
	tokens := strings.Split(inside, ",")
	for _, tok := range tokens {
		if tok == "" {
			return "", nil, fmt.Errorf("empty feature token in %q", inside)
		}
		enabled := true
		name := tok
		if strings.HasPrefix(tok, "-") {
			enabled = false
			name = tok[1:]
		}
		if !featureNameRe.MatchString(name) {
			return "", nil, fmt.Errorf("invalid feature name %q", name)
		}
		if _, dup := seen[name]; dup {
			return "", nil, fmt.Errorf("duplicate or conflicting feature %q", name)
		}
		seen[name] = enabled
		features = append(features, FeatureMod{Name: name, Enabled: enabled})
	}
	return rest, features, nil
}

func parsePackageAndVersion(s string) (pkg, version string, err error) {
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 1:
		pkg = parts[0]
	case 2:
		pkg = parts[0]
		version = parts[1]
		if version == "" {
			return "", "", fmt.Errorf("empty version after ':'")
		}
	default:
		return "", "", fmt.Errorf("multiple ':' version separators in %q", s)
	}

	if err := ValidatePackageName(pkg); err != nil {
		return "", "", err
	}
	return pkg, version, nil
}

// ValidatePackageName checks that a package identifier is safe and well-formed.
func ValidatePackageName(pkg string) error {
	if pkg == "" {
		return fmt.Errorf("empty package name")
	}
	if strings.HasPrefix(pkg, "/") || strings.HasSuffix(pkg, "/") {
		return fmt.Errorf("invalid package name %q: must not start or end with '/'", pkg)
	}
	if !pkgCharRe.MatchString(pkg) {
		return fmt.Errorf("invalid package name %q: disallowed characters", pkg)
	}
	for _, seg := range strings.Split(pkg, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid package name %q: invalid path segment %q", pkg, seg)
		}
	}
	return nil
}

// ValidateOutputName checks that a binary package output name is safe and well-formed.
// The reserved source output name "src" is rejected.
func ValidateOutputName(name string) error {
	if name == "" {
		return fmt.Errorf("empty output name")
	}
	if name == "src" {
		return fmt.Errorf("invalid output name %q: reserved for source packages", name)
	}
	if !outputNameRe.MatchString(name) {
		return fmt.Errorf("invalid output name %q: must match %s", name, outputNameRe.String())
	}
	return nil
}

// ParseSiblingOutput parses a sibling output reference of the form "^<output>".
// If raw does not start with '^', it returns ("", false, nil).
func ParseSiblingOutput(raw string) (string, bool, error) {
	if !strings.HasPrefix(raw, "^") {
		return "", false, nil
	}
	name := raw[1:]
	if strings.Contains(name, "^") {
		return "", true, fmt.Errorf("multiple '^' output separators in %q", raw)
	}
	if err := ValidateOutputName(name); err != nil {
		return "", true, err
	}
	return name, true, nil
}

func parseOutput(s string) (rest, output string, err error) {
	idx := strings.IndexByte(s, '^')
	if idx < 0 {
		return s, "", nil
	}
	if strings.IndexByte(s[idx+1:], '^') >= 0 {
		return "", "", fmt.Errorf("multiple '^' output separators in %q", s)
	}
	rest = s[:idx]
	output = s[idx+1:]
	if err := ValidateOutputName(output); err != nil {
		return "", "", err
	}
	return rest, output, nil
}

// String formats a Ref back into its canonical string representation.
func (r Ref) String() string {
	var b strings.Builder
	b.WriteString(r.Repo)
	if r.Rev != "" {
		b.WriteByte('@')
		b.WriteString(r.Rev)
	}
	if r.CommitPrefix != "" {
		b.WriteByte('@')
		b.WriteString(r.CommitPrefix)
	}
	b.WriteByte('#')
	b.WriteString(r.Package)
	if r.Version != "" {
		b.WriteByte(':')
		b.WriteString(r.Version)
	}
	if len(r.Features) > 0 {
		b.WriteByte('[')
		for i, f := range r.Features {
			if i > 0 {
				b.WriteByte(',')
			}
			if !f.Enabled {
				b.WriteByte('-')
			}
			b.WriteString(f.Name)
		}
		b.WriteByte(']')
	}
	if r.Output != "" {
		b.WriteByte('^')
		b.WriteString(r.Output)
	}
	return b.String()
}

// FormatFeatures returns a canonical sorted bracket string for enabled features (e.g. "[geoip,http3]").
// Returns "" if no features are enabled.
func FormatEnabledFeatures(features map[string]bool) string {
	var enabled []string
	for k, v := range features {
		if v {
			enabled = append(enabled, k)
		}
	}
	if len(enabled) == 0 {
		return ""
	}
	sort.Strings(enabled)
	return "[" + strings.Join(enabled, ",") + "]"
}

// ParseLabel parses an intra-repo label of the form:
// //<path>[:<version>][[feat1,-feat2,...]][^<output>]
func ParseLabel(raw string) (Label, error) {
	if !strings.HasPrefix(raw, "//") {
		return Label{}, fmt.Errorf("invalid label %q: must start with '//'", raw)
	}
	rest := raw[2:]
	if rest == "" {
		return Label{}, fmt.Errorf("invalid label %q: empty path", raw)
	}

	withoutOut, output, err := parseOutput(rest)
	if err != nil {
		return Label{}, fmt.Errorf("invalid label %q: %w", raw, err)
	}

	pathAndVer, features, err := parseFeatures(withoutOut)
	if err != nil {
		return Label{}, fmt.Errorf("invalid label %q: %w", raw, err)
	}

	labelPath, version, err := parsePackageAndVersion(pathAndVer)
	if err != nil {
		return Label{}, fmt.Errorf("invalid label %q: %w", raw, err)
	}

	var pkg string
	switch {
	case strings.HasPrefix(labelPath, "pkgs/"):
		segs := strings.Split(labelPath, "/")
		if len(segs) != 3 {
			return Label{}, fmt.Errorf("invalid label %q: expected //pkgs/<shard>/<name>", raw)
		}
		pkg = segs[2]
	case strings.HasPrefix(labelPath, "sources/"):
		pkg = strings.TrimPrefix(labelPath, "sources/")
		if pkg == "" {
			return Label{}, fmt.Errorf("invalid label %q: empty source package name", raw)
		}
	default:
		return Label{}, fmt.Errorf("invalid label %q: must start with //pkgs/ or //sources/", raw)
	}

	return Label{
		Path:     labelPath,
		Package:  pkg,
		Version:  version,
		Features: features,
		Output:   output,
	}, nil
}

// FilePath returns the repository-relative Starlark file path for the label.
func (l Label) FilePath() (string, error) {
	return PackageToFilePath(l.Package)
}

// CargoCrateFilePath maps a crates.io crate name to its sharded repository-relative
// Starlark source path: sources/cargo/<c>/<cc>/<crate>.bt (lowercase shard directories).
// For 1-character crate names, <cc> equals <c> (e.g., sources/cargo/a/a/a.bt).
func CargoCrateFilePath(crate string) string {
	lower := strings.ToLower(crate)
	c := lower[:1]
	cc := lower
	if len(lower) >= 2 {
		cc = lower[:2]
	}
	return "sources/cargo/" + c + "/" + cc + "/" + crate + ".bt"
}

// PackageToFilePath maps a package identifier to its repository-relative Starlark file path.
// Single-segment names map to pkgs/<lowercase-first-char>/<pkg>/BUILD.bt;
// cargo/<crate> names map to sources/cargo/<c>/<cc>/<crate>.bt;
// other names containing '/' map to sources/<pkg>.bt.
func PackageToFilePath(pkg string) (string, error) {
	if err := ValidatePackageName(pkg); err != nil {
		return "", err
	}
	if strings.HasPrefix(pkg, "cargo/") {
		crate := strings.TrimPrefix(pkg, "cargo/")
		if crate != "" && !strings.Contains(crate, "/") {
			return CargoCrateFilePath(crate), nil
		}
	}
	if strings.Contains(pkg, "/") {
		return "sources/" + pkg + ".bt", nil
	}
	shard := strings.ToLower(pkg[:1])
	return "pkgs/" + shard + "/" + pkg + "/BUILD.bt", nil
}
