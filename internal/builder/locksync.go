package builder

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const cratesIORegistryURL = "registry+https://github.com/rust-lang/crates.io-index"

// extractGoModuleZip extracts a Go module zip archive into extractDir, stripping
// the leading "<modPath>@<ver>/" prefix (or a shared "<any>@<ver>/" prefix).
// Zip-slip paths and escaping symlinks are rejected, and extracted files are
// ensured owner-writable so ApplyPatches can modify them cleanly.
func extractGoModuleZip(zipPath, extractDir, modPath, rawVer string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	verWithV := rawVer
	if !strings.HasPrefix(verWithV, "v") {
		verWithV = "v" + verWithV
	}
	expectedPrefix := modPath + "@" + verWithV + "/"

	prefix := expectedPrefix
	allMatchExpected := true
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if !strings.HasPrefix(f.Name, expectedPrefix) {
			allMatchExpected = false
			break
		}
	}
	if !allMatchExpected {
		commonPrefix := ""
		okCommon := true
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			idx := strings.Index(f.Name, "/")
			if idx <= 0 {
				okCommon = false
				break
			}
			cand := f.Name[:idx+1]
			if !strings.Contains(cand, "@") {
				okCommon = false
				break
			}
			if commonPrefix == "" {
				commonPrefix = cand
			} else if commonPrefix != cand {
				okCommon = false
				break
			}
		}
		if okCommon && commonPrefix != "" {
			prefix = commonPrefix
		} else {
			prefix = ""
		}
	}

	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		return err
	}
	cleanRoot, err := filepath.Abs(extractDir)
	if err != nil {
		return err
	}

	for _, f := range zr.File {
		name := filepath.ToSlash(f.Name)
		if prefix != "" {
			if !strings.HasPrefix(name, prefix) {
				if f.FileInfo().IsDir() && strings.HasPrefix(prefix, strings.TrimSuffix(name, "/")+"/") {
					continue
				}
				return fmt.Errorf("zip entry %q does not match expected prefix %q", f.Name, prefix)
			}
			name = strings.TrimPrefix(name, prefix)
		}
		if name == "" || name == "." {
			continue
		}
		if strings.HasPrefix(name, "/") {
			return fmt.Errorf("unsafe absolute zip path %q", f.Name)
		}
		cleaned := path.Clean(name)
		if cleaned == "." || cleaned == "" {
			continue
		}
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
			return fmt.Errorf("unsafe zip path %q", f.Name)
		}
		target := filepath.Join(cleanRoot, filepath.FromSlash(cleaned))
		rel, err := filepath.Rel(cleanRoot, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("zip entry escapes destination: %q", f.Name)
		}

		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			linkBytes, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil {
				return readErr
			}
			linkTarget := string(linkBytes)
			if filepath.IsAbs(linkTarget) {
				return fmt.Errorf("unsafe absolute symlink in zip %q -> %q", f.Name, linkTarget)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(target), linkTarget))
			relLink, err := filepath.Rel(cleanRoot, resolved)
			if err != nil || relLink == ".." || strings.HasPrefix(relLink, ".."+string(os.PathSeparator)) {
				return fmt.Errorf("unsafe escaping symlink in zip %q -> %q", f.Name, linkTarget)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(linkTarget, target); err != nil {
				return err
			}
			continue
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		perm := (mode.Perm() & 0o777) | 0o600
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		closeRcErr := rc.Close()
		closeOutErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeRcErr != nil {
			return closeRcErr
		}
		if closeOutErr != nil {
			return closeOutErr
		}
	}
	return nil
}

// dirhashH1 computes a Go module "h1:" directory hash identical to
// golang.org/x/mod/sumdb/dirhash.Hash1 using only the Go standard library.
func dirhashH1(files []string, open func(string) (io.ReadCloser, error)) (string, error) {
	sorted := append([]string(nil), files...)
	sort.Strings(sorted)
	h := sha256.New()
	for _, name := range sorted {
		if strings.Contains(name, "\n") {
			return "", fmt.Errorf("dirhash: filename contains newline: %q", name)
		}
		rc, err := open(name)
		if err != nil {
			return "", err
		}
		fh := sha256.New()
		_, copyErr := io.Copy(fh, rc)
		closeErr := rc.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		fmt.Fprintf(h, "%x  %s\n", fh.Sum(nil), name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

func hashGoModZip(zipPath string) (string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer zr.Close()

	byName := make(map[string]*zip.File, len(zr.File))
	files := make([]string, 0, len(zr.File))
	for _, f := range zr.File {
		files = append(files, f.Name)
		byName[f.Name] = f
	}
	return dirhashH1(files, func(name string) (io.ReadCloser, error) {
		f, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("file %q missing from zip", name)
		}
		return f.Open()
	})
}

func hashGoModFile(modBytes []byte) string {
	h, _ := dirhashH1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(modBytes)), nil
	})
	return h
}

// SyncBuildLockfiles deterministically reconciles staged go.mod/go.sum and Cargo.lock
// files inside srcMainDir against the offline language bridges prepared in bridgesDir.
// Files are rewritten atomically only when their contents actually change.
func SyncBuildLockfiles(srcMainDir, bridgesDir string, srcDeps map[string]string, srcHashes map[string]string) error {
	hasGo := false
	hasCargo := false
	for k := range srcDeps {
		switch {
		case strings.HasPrefix(k, "go-mod/"):
			hasGo = true
		case strings.HasPrefix(k, "cargo/"):
			hasCargo = true
		}
	}
	if hasGo {
		if err := syncGoLockfiles(srcMainDir, filepath.Join(bridgesDir, "goproxy"), srcDeps); err != nil {
			return err
		}
	}
	if hasCargo {
		if err := syncCargoLockfiles(srcMainDir, srcDeps, srcHashes); err != nil {
			return err
		}
	}
	return nil
}

type stagedGoMod struct {
	modPath  string
	rawVer   string
	verWithV string
	zipH1    string
	modH1    string
	modBytes []byte
}

type goRequireEdge struct {
	mod string
	ver string
}

func syncGoLockfiles(srcMainDir, goproxyRoot string, srcDeps map[string]string) error {
	staged := make(map[string][]stagedGoMod)
	stagedByModVer := make(map[string]map[string]stagedGoMod)

	var goKeys []string
	for k := range srcDeps {
		if strings.HasPrefix(k, "go-mod/") {
			goKeys = append(goKeys, k)
		}
	}
	sort.Strings(goKeys)

	var transitiveRequires []goRequireEdge
	for _, k := range goKeys {
		modPath, rawVer, ok := splitDepKey(strings.TrimPrefix(k, "go-mod/"))
		if !ok {
			continue
		}
		verWithV := rawVer
		if !strings.HasPrefix(verWithV, "v") {
			verWithV = "v" + verWithV
		}
		vDir := filepath.Join(goproxyRoot, filepath.FromSlash(escapeGoModulePath(modPath)), "@v")
		escapedVer := escapeGoModulePath(verWithV)
		zipPath := filepath.Join(vDir, escapedVer+".zip")
		modFilePath := filepath.Join(vDir, escapedVer+".mod")

		zipH1, err := hashGoModZip(zipPath)
		if err != nil {
			return fmt.Errorf("hashing staged go module %s@%s zip: %w", modPath, verWithV, err)
		}
		modBytes, err := os.ReadFile(modFilePath)
		if err != nil {
			return fmt.Errorf("reading staged go module %s@%s go.mod: %w", modPath, verWithV, err)
		}
		modH1 := hashGoModFile(modBytes)
		sm := stagedGoMod{
			modPath:  modPath,
			rawVer:   rawVer,
			verWithV: verWithV,
			zipH1:    zipH1,
			modH1:    modH1,
			modBytes: modBytes,
		}
		staged[modPath] = append(staged[modPath], sm)
		if stagedByModVer[modPath] == nil {
			stagedByModVer[modPath] = make(map[string]stagedGoMod)
		}
		stagedByModVer[modPath][verWithV] = sm

		reqs, _, _ := parseGoModDirectives(string(modBytes))
		transitiveRequires = append(transitiveRequires, reqs...)
	}

	var goModPaths []string
	err := filepath.WalkDir(srcMainDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			goModPaths = append(goModPaths, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(goModPaths)

	for _, modPath := range goModPaths {
		if err := syncSingleGoModAndSum(modPath, staged, stagedByModVer, transitiveRequires); err != nil {
			return err
		}
	}
	return nil
}

func syncSingleGoModAndSum(
	goModFile string,
	staged map[string][]stagedGoMod,
	stagedByModVer map[string]map[string]stagedGoMod,
	transitiveRequires []goRequireEdge,
) error {
	origMod, err := os.ReadFile(goModFile)
	if err != nil {
		return err
	}

	newModBytes, modChanged, activeModVers := rewriteGoMod(origMod, staged, stagedByModVer, transitiveRequires)
	if modChanged {
		if err := writeFileAtomic(goModFile, newModBytes, 0o644); err != nil {
			return err
		}
	}

	goSumFile := filepath.Join(filepath.Dir(goModFile), "go.sum")
	origSum, sumErr := os.ReadFile(goSumFile)
	if sumErr != nil {
		if !os.IsNotExist(sumErr) {
			return sumErr
		}
		if !modChanged {
			return nil
		}
		origSum = nil
	}

	newSumBytes, sumChanged := rewriteGoSum(origSum, staged, stagedByModVer, activeModVers)
	if sumChanged && len(newSumBytes) > 0 {
		if err := writeFileAtomic(goSumFile, newSumBytes, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func parseGoModDirectives(content string) (reqs []goRequireEdge, localReplaces map[string]bool, selfMod string) {
	localReplaces = make(map[string]bool)
	lines := strings.Split(content, "\n")
	block := ""
	for _, rawLine := range lines {
		code, _ := splitGoModComment(rawLine)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		if block != "" {
			if trimmed == ")" {
				block = ""
				continue
			}
			fields := goModFields(trimmed)
			switch block {
			case "require":
				if len(fields) >= 2 {
					reqs = append(reqs, goRequireEdge{mod: unquoteGoModToken(fields[0]), ver: fields[1]})
				}
			case "replace":
				if mod, isLocal := parseGoModReplace(fields); isLocal && mod != "" {
					localReplaces[mod] = true
				}
			}
			continue
		}
		fields := goModFields(trimmed)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "module":
			if len(fields) >= 2 {
				selfMod = unquoteGoModToken(fields[1])
			}
		case "require":
			if len(fields) == 2 && fields[1] == "(" {
				block = "require"
			} else if len(fields) >= 3 {
				reqs = append(reqs, goRequireEdge{mod: unquoteGoModToken(fields[1]), ver: fields[2]})
			}
		case "replace":
			if len(fields) == 2 && fields[1] == "(" {
				block = "replace"
			} else if len(fields) >= 4 {
				if mod, isLocal := parseGoModReplace(fields[1:]); isLocal && mod != "" {
					localReplaces[mod] = true
				}
			}
		}
	}
	return reqs, localReplaces, selfMod
}

func parseGoModReplace(fields []string) (mod string, isLocal bool) {
	arrowIdx := -1
	for i, f := range fields {
		if f == "=>" {
			arrowIdx = i
			break
		}
	}
	if arrowIdx <= 0 || arrowIdx+1 >= len(fields) {
		return "", false
	}
	mod = unquoteGoModToken(fields[0])
	target := unquoteGoModToken(fields[arrowIdx+1])
	if arrowIdx+1 == len(fields)-1 {
		if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") || strings.HasPrefix(target, "/") || target == "." || target == ".." {
			return mod, true
		}
	}
	return mod, false
}

func splitGoModComment(line string) (code, comment string) {
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' && (i == 0 || line[i-1] != '\\') {
			inQuote = !inQuote
		}
		if !inQuote && c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i], line[i:]
		}
	}
	return line, ""
}

func goModFields(s string) []string {
	var fields []string
	var cur strings.Builder
	inQuote := false
	inTok := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inQuote = !inQuote
			inTok = true
			cur.WriteByte(c)
			continue
		}
		if !inQuote && (c == ' ' || c == '\t' || c == '\r') {
			if inTok {
				fields = append(fields, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		inTok = true
		cur.WriteByte(c)
	}
	if inTok {
		fields = append(fields, cur.String())
	}
	return fields
}

func unquoteGoModToken(tok string) string {
	if len(tok) >= 2 && tok[0] == '"' && tok[len(tok)-1] == '"' {
		if u, err := strconv.Unquote(tok); err == nil {
			return u
		}
	}
	return tok
}

func rewriteGoMod(
	orig []byte,
	staged map[string][]stagedGoMod,
	stagedByModVer map[string]map[string]stagedGoMod,
	transitiveRequires []goRequireEdge,
) ([]byte, bool, []goRequireEdge) {
	origStr := string(orig)
	_, localReplaces, selfMod := parseGoModDirectives(origStr)

	hasTrailingNewline := strings.HasSuffix(origStr, "\n")
	lines := strings.Split(origStr, "\n")
	if hasTrailingNewline && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	changed := false
	inRequireBlock := false
	inReplaceBlock := false
	reqVerByMod := make(map[string]string)
	var neededSum []goRequireEdge
	seenSum := make(map[goRequireEdge]bool)
	recordSum := func(mod, ver string) {
		e := goRequireEdge{mod: mod, ver: ver}
		if !seenSum[e] {
			seenSum[e] = true
			neededSum = append(neededSum, e)
		}
	}

	for i, rawLine := range lines {
		code, comment := splitGoModComment(rawLine)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		if inReplaceBlock {
			if trimmed == ")" {
				inReplaceBlock = false
			}
			continue
		}
		if inRequireBlock {
			if trimmed == ")" {
				inRequireBlock = false
				continue
			}
			fields := goModFields(trimmed)
			if len(fields) >= 2 {
				modTok := fields[0]
				mod := unquoteGoModToken(modTok)
				verTok := fields[1]
				if newVer, ok := maybeReplaceGoModVer(mod, verTok, staged, stagedByModVer, localReplaces); ok {
					lines[i] = replaceNthToken(code, modTok, verTok, newVer) + comment
					changed = true
					reqVerByMod[mod] = newVer
					recordSum(mod, newVer)
				} else {
					reqVerByMod[mod] = verTok
				}
			}
			continue
		}
		fields := goModFields(trimmed)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "replace":
			if len(fields) == 2 && fields[1] == "(" {
				inReplaceBlock = true
			}
		case "require":
			if len(fields) == 2 && fields[1] == "(" {
				inRequireBlock = true
				continue
			}
			if len(fields) >= 3 {
				modTok := fields[1]
				mod := unquoteGoModToken(modTok)
				verTok := fields[2]
				if newVer, ok := maybeReplaceGoModVer(mod, verTok, staged, stagedByModVer, localReplaces); ok {
					lines[i] = replaceNthToken(code, modTok, verTok, newVer) + comment
					changed = true
					reqVerByMod[mod] = newVer
					recordSum(mod, newVer)
				} else {
					reqVerByMod[mod] = verTok
				}
			}
		}
	}

	// Ensure any transitive module require whose old version is absent from goproxy
	// and has a single staged replacement gets pinned in root go.mod so MVS selects it.
	toInsert := make(map[string]string)
	for _, tr := range transitiveRequires {
		if tr.mod == selfMod || localReplaces[tr.mod] {
			continue
		}
		if curVer, has := reqVerByMod[tr.mod]; has {
			if _, ok := stagedByModVer[tr.mod][curVer]; ok {
				continue
			}
		}
		if newVer, ok := maybeReplaceGoModVer(tr.mod, tr.ver, staged, stagedByModVer, localReplaces); ok {
			if reqVerByMod[tr.mod] != newVer {
				toInsert[tr.mod] = newVer
			}
		}
	}
	if len(toInsert) > 0 {
		var mods []string
		for m := range toInsert {
			mods = append(mods, m)
		}
		sort.Strings(mods)
		for _, m := range mods {
			v := toInsert[m]
			lines = append(lines, fmt.Sprintf("require %s %s // indirect", m, v))
			changed = true
			recordSum(m, v)
		}
	}

	if !changed {
		return orig, false, neededSum
	}
	out := strings.Join(lines, "\n") + "\n"
	return []byte(out), true, neededSum
}

func maybeReplaceGoModVer(
	mod, oldVer string,
	staged map[string][]stagedGoMod,
	stagedByModVer map[string]map[string]stagedGoMod,
	localReplaces map[string]bool,
) (string, bool) {
	if localReplaces[mod] {
		return "", false
	}
	versions, ok := staged[mod]
	if !ok || len(versions) != 1 {
		return "", false
	}
	if _, exact := stagedByModVer[mod][oldVer]; exact {
		return "", false
	}
	return versions[0].verWithV, true
}

// replaceNthToken replaces the occurrence of verTok that follows modTok inside code.
func replaceNthToken(code, modTok, verTok, newVer string) string {
	modIdx := strings.Index(code, modTok)
	if modIdx < 0 {
		return code
	}
	rest := code[modIdx+len(modTok):]
	verIdx := strings.Index(rest, verTok)
	if verIdx < 0 {
		return code
	}
	return code[:modIdx+len(modTok)+verIdx] + newVer + rest[verIdx+len(verTok):]
}

func rewriteGoSum(
	orig []byte,
	staged map[string][]stagedGoMod,
	stagedByModVer map[string]map[string]stagedGoMod,
	neededSum []goRequireEdge,
) ([]byte, bool) {
	type sumKey struct {
		mod string
		ver string // includes "/go.mod" suffix when applicable
	}
	origStr := string(orig)
	var origLines []string
	if len(orig) > 0 {
		origLines = strings.Split(origStr, "\n")
		if strings.HasSuffix(origStr, "\n") && len(origLines) > 0 && origLines[len(origLines)-1] == "" {
			origLines = origLines[:len(origLines)-1]
		}
	}

	changed := false
	seen := make(map[sumKey]bool)
	var outLines []string

	for _, rawLine := range origLines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			outLines = append(outLines, rawLine)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			outLines = append(outLines, rawLine)
			continue
		}
		mod := fields[0]
		verField := fields[1]
		hashField := fields[2]
		isGoMod := strings.HasSuffix(verField, "/go.mod")
		ver := strings.TrimSuffix(verField, "/go.mod")

		newVer := ver
		newHash := hashField
		if versions, ok := staged[mod]; ok {
			var sm stagedGoMod
			var matched bool
			if exact, okExact := stagedByModVer[mod][ver]; okExact {
				sm = exact
				matched = true
			} else if len(versions) == 1 {
				sm = versions[0]
				newVer = sm.verWithV
				matched = true
			}
			if matched {
				if isGoMod {
					newHash = sm.modH1
				} else {
					newHash = sm.zipH1
				}
			}
		}

		newVerField := newVer
		if isGoMod {
			newVerField += "/go.mod"
		}
		k := sumKey{mod: mod, ver: newVerField}
		if seen[k] {
			changed = true
			continue
		}
		seen[k] = true
		if newVerField != verField || newHash != hashField {
			outLines = append(outLines, fmt.Sprintf("%s %s %s", mod, newVerField, newHash))
			changed = true
		} else {
			outLines = append(outLines, rawLine)
		}
	}

	for _, need := range neededSum {
		sm, ok := stagedByModVer[need.mod][need.ver]
		if !ok {
			continue
		}
		kZip := sumKey{mod: need.mod, ver: sm.verWithV}
		if !seen[kZip] {
			seen[kZip] = true
			outLines = append(outLines, fmt.Sprintf("%s %s %s", need.mod, sm.verWithV, sm.zipH1))
			changed = true
		}
		kMod := sumKey{mod: need.mod, ver: sm.verWithV + "/go.mod"}
		if !seen[kMod] {
			seen[kMod] = true
			outLines = append(outLines, fmt.Sprintf("%s %s/go.mod %s", need.mod, sm.verWithV, sm.modH1))
			changed = true
		}
	}

	if !changed {
		return orig, false
	}
	return []byte(strings.Join(outLines, "\n") + "\n"), true
}

type stagedCrate struct {
	ver      string
	checksum string
}

func syncCargoLockfiles(srcMainDir string, srcDeps map[string]string, srcHashes map[string]string) error {
	staged := make(map[string][]stagedCrate)
	stagedByNameVer := make(map[string]map[string]stagedCrate)

	var cargoKeys []string
	for k := range srcDeps {
		if strings.HasPrefix(k, "cargo/") {
			cargoKeys = append(cargoKeys, k)
		}
	}
	sort.Strings(cargoKeys)

	for _, k := range cargoKeys {
		name, ver, ok := splitDepKey(strings.TrimPrefix(k, "cargo/"))
		if !ok {
			continue
		}
		sc := stagedCrate{
			ver:      ver,
			checksum: extractSHA256Hex(srcHashes[k]),
		}
		staged[name] = append(staged[name], sc)
		if stagedByNameVer[name] == nil {
			stagedByNameVer[name] = make(map[string]stagedCrate)
		}
		stagedByNameVer[name][ver] = sc
	}

	var lockPaths []string
	err := filepath.WalkDir(srcMainDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "target":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "Cargo.lock" {
			lockPaths = append(lockPaths, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(lockPaths)

	for _, lp := range lockPaths {
		orig, err := os.ReadFile(lp)
		if err != nil {
			return err
		}
		updated, changed := rewriteCargoLock(orig, staged, stagedByNameVer)
		if changed {
			if err := writeFileAtomic(lp, updated, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

type cargoLockReplacement struct {
	name        string
	oldVer      string
	newVer      string
	newChecksum string
}

func rewriteCargoLock(
	orig []byte,
	staged map[string][]stagedCrate,
	stagedByNameVer map[string]map[string]stagedCrate,
) ([]byte, bool) {
	origStr := string(orig)
	hasTrailingNewline := strings.HasSuffix(origStr, "\n")
	lines := strings.Split(origStr, "\n")
	if hasTrailingNewline && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	type pkgBlock struct {
		start  int // line index of [[package]]
		end    int // exclusive end index
		name   string
		ver    string
		source string
	}
	var blocks []pkgBlock
	curStart := -1
	var cur pkgBlock
	flush := func(end int) {
		if curStart >= 0 {
			cur.end = end
			blocks = append(blocks, cur)
			curStart = -1
		}
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "[[package]]" {
			flush(i)
			curStart = i
			cur = pkgBlock{start: i}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && curStart >= 0 {
			flush(i)
			continue
		}
		if curStart < 0 {
			continue
		}
		if key, val, ok := parseTOMLStringKV(trimmed); ok {
			switch key {
			case "name":
				cur.name = val
			case "version":
				cur.ver = val
			case "source":
				cur.source = val
			}
		}
	}
	flush(len(lines))

	replByBlock := make(map[int]cargoLockReplacement)
	replByNameOldVer := make(map[string]string) // "<name> <oldVer>" -> "<newVer>"
	for bi, b := range blocks {
		if b.source != cratesIORegistryURL || b.name == "" || b.ver == "" {
			continue
		}
		versions, ok := staged[b.name]
		if !ok || len(versions) != 1 {
			continue
		}
		if _, exact := stagedByNameVer[b.name][b.ver]; exact {
			continue
		}
		sc := versions[0]
		replByBlock[bi] = cargoLockReplacement{
			name:        b.name,
			oldVer:      b.ver,
			newVer:      sc.ver,
			newChecksum: sc.checksum,
		}
		replByNameOldVer[b.name+" "+b.ver] = sc.ver
	}
	if len(replByBlock) == 0 {
		return orig, false
	}

	changed := false
	for bi, b := range blocks {
		repl, isReplaced := replByBlock[bi]
		inDeps := false
		for i := b.start + 1; i < b.end; i++ {
			trimmed := strings.TrimSpace(lines[i])
			if isReplaced {
				if key, _, ok := parseTOMLStringKV(trimmed); ok {
					if key == "version" {
						lines[i] = fmt.Sprintf("version = %s", strconv.Quote(repl.newVer))
						changed = true
						continue
					}
					if key == "checksum" && repl.newChecksum != "" {
						lines[i] = fmt.Sprintf("checksum = %s", strconv.Quote(repl.newChecksum))
						changed = true
						continue
					}
				}
			}
			if strings.HasPrefix(trimmed, "dependencies") {
				if eqIdx := strings.IndexByte(trimmed, '='); eqIdx >= 0 && strings.TrimSpace(trimmed[:eqIdx]) == "dependencies" {
					rhs := strings.TrimSpace(trimmed[eqIdx+1:])
					if strings.HasPrefix(rhs, "[") {
						newLine, lineChanged := rewriteCargoDepStringsInLine(lines[i], replByNameOldVer)
						if lineChanged {
							lines[i] = newLine
							changed = true
						}
						if !strings.Contains(rhs, "]") {
							inDeps = true
						}
						continue
					}
				}
			}
			if inDeps {
				newLine, lineChanged := rewriteCargoDepStringsInLine(lines[i], replByNameOldVer)
				if lineChanged {
					lines[i] = newLine
					changed = true
				}
				if strings.Contains(trimmed, "]") {
					inDeps = false
				}
			}
		}
	}

	if !changed {
		return orig, false
	}
	return []byte(strings.Join(lines, "\n") + "\n"), true
}

func rewriteCargoDepStringsInLine(line string, replByNameOldVer map[string]string) (string, bool) {
	var out strings.Builder
	changed := false
	i := 0
	for i < len(line) {
		qStart := strings.IndexByte(line[i:], '"')
		if qStart < 0 {
			out.WriteString(line[i:])
			break
		}
		qStart += i
		qEndRel := strings.IndexByte(line[qStart+1:], '"')
		if qEndRel < 0 {
			out.WriteString(line[i:])
			break
		}
		qEnd := qStart + 1 + qEndRel
		out.WriteString(line[i:qStart])
		val := line[qStart+1 : qEnd]
		newVal := val
		for prefix, newVer := range replByNameOldVer {
			if val == prefix {
				space := strings.IndexByte(prefix, ' ')
				newVal = prefix[:space+1] + newVer
				break
			}
			if strings.HasPrefix(val, prefix+" (") {
				space := strings.IndexByte(prefix, ' ')
				newVal = prefix[:space+1] + newVer + val[len(prefix):]
				break
			}
		}
		if newVal != val {
			changed = true
		}
		out.WriteByte('"')
		out.WriteString(newVal)
		out.WriteByte('"')
		i = qEnd + 1
	}
	return out.String(), changed
}

func parseTOMLStringKV(trimmed string) (key, val string, ok bool) {
	eqIdx := strings.IndexByte(trimmed, '=')
	if eqIdx <= 0 {
		return "", "", false
	}
	key = strings.TrimSpace(trimmed[:eqIdx])
	rawVal := strings.TrimSpace(trimmed[eqIdx+1:])
	if len(rawVal) < 2 || rawVal[0] != '"' {
		return "", "", false
	}
	end := strings.IndexByte(rawVal[1:], '"')
	if end < 0 {
		return "", "", false
	}
	unq, err := strconv.Unquote(rawVal[:end+2])
	if err != nil {
		return "", "", false
	}
	return key, unq, true
}
