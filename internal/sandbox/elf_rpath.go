package sandbox

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/store"
)

func finalizeLinuxELFArtifacts(outDir, pkgName string, depLibDirs []string) error {
	if pkgName == "" || pkgName == "glibc" || pkgName == "gcc" {
		return nil
	}
	placeholder := SelfLibDirPlaceholder(pkgName)
	selfLibDir := findRealSelfLibDir(outDir, pkgName, placeholder, depLibDirs)

	return filepath.WalkDir(outDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if !hasELFMagic(p) {
			return nil
		}
		if _, err := patchELFSelfRunpath(p, placeholder, selfLibDir); err != nil {
			return fmt.Errorf("patching DT_RUNPATH in %s: %w", p, err)
		}
		return nil
	})
}

func finalizeLinuxELFSplitArtifacts(splitDir string, placeholderToReal map[string]string) error {
	if len(placeholderToReal) == 0 {
		return nil
	}
	placeholders := make([]string, 0, len(placeholderToReal))
	for ph := range placeholderToReal {
		if ph != "" {
			placeholders = append(placeholders, ph)
		}
	}
	sort.Strings(placeholders)
	if len(placeholders) == 0 {
		return nil
	}

	return filepath.WalkDir(splitDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if !hasELFMagic(p) {
			return nil
		}
		for _, ph := range placeholders {
			if _, err := patchELFSelfRunpath(p, ph, placeholderToReal[ph]); err != nil {
				return fmt.Errorf("patching DT_RUNPATH (%s) in %s: %w", ph, p, err)
			}
		}
		return nil
	})
}

func findRealSelfLibDir(outDir, pkgName, placeholder string, depLibDirs []string) string {
	prefix := "/usr/lib/bomtree/" + store.SafeName(pkgName) + "-"
	for i := len(depLibDirs) - 1; i >= 0; i-- {
		d := strings.TrimSpace(depLibDirs[i])
		if !strings.HasPrefix(d, prefix) || len(d) != len(placeholder) || d == placeholder {
			continue
		}
		diskPath := filepath.Join(outDir, filepath.FromSlash(strings.TrimPrefix(d, "/")))
		if info, err := os.Lstat(diskPath); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return d
		}
	}
	return ""
}

func hasELFMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F'
}

func patchELFSelfRunpath(path, placeholder, selfLibDir string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("refusing non-regular or symlinked ELF file %s", path)
	}
	origPerm := info.Mode().Perm() | (info.Mode() & os.ModeSetuid)

	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		// Not a valid ELF object (e.g. coincidental magic bytes in data file).
		return false, nil
	}
	defer ef.Close()

	if ef.Class != elf.ELFCLASS64 && ef.Class != elf.ELFCLASS32 {
		return false, nil
	}
	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return false, nil
	}
	if ef.OSABI == elf.ELFOSABI_STANDALONE {
		// Standalone/VM ELF containers (e.g. GNU Guile .go bytecode objects)
		// use their own loader and custom .dynamic sections without OS RUNPATHs.
		return false, nil
	}
	if selfLibDir != "" && len(selfLibDir) != len(placeholder) {
		return false, fmt.Errorf("self libDir %q length %d != placeholder %q length %d", selfLibDir, len(selfLibDir), placeholder, len(placeholder))
	}

	var dynSec *elf.Section
	for _, sec := range ef.Sections {
		if sec.Type == elf.SHT_DYNAMIC {
			dynSec = sec
			break
		}
	}
	if dynSec == nil {
		return false, nil
	}
	if dynSec.Offset > uint64(len(data)) || dynSec.Size > uint64(len(data))-dynSec.Offset {
		return false, fmt.Errorf("corrupt .dynamic section bounds")
	}

	bo := ef.ByteOrder
	var entrySize uint64 = 16
	var valOff uint64 = 8
	if ef.Class == elf.ELFCLASS32 {
		entrySize = 8
		valOff = 4
	}
	if dynSec.Size%entrySize != 0 {
		return false, fmt.Errorf("misaligned .dynamic section size %d", dynSec.Size)
	}

	readEntry := func(idx uint64) (tag int64, val uint64) {
		off := dynSec.Offset + idx*entrySize
		if ef.Class == elf.ELFCLASS64 {
			tag = int64(bo.Uint64(data[off : off+8]))
			val = bo.Uint64(data[off+8 : off+16])
		} else {
			tag = int64(int32(bo.Uint32(data[off : off+4])))
			val = uint64(bo.Uint32(data[off+4 : off+8]))
		}
		return tag, val
	}
	writeVal := func(idx uint64, val uint64) {
		off := dynSec.Offset + idx*entrySize + valOff
		if ef.Class == elf.ELFCLASS64 {
			bo.PutUint64(data[off:off+8], val)
		} else {
			bo.PutUint32(data[off:off+4], uint32(val))
		}
	}

	var dynstrSec *elf.Section
	var dynstrIdx int
	numEntries := dynSec.Size / entrySize
	modified := false
	for idx := uint64(0); idx < numEntries; {
		tag, val := readEntry(idx)
		if tag == int64(elf.DT_NULL) {
			break
		}
		if tag != int64(elf.DT_RUNPATH) && tag != int64(elf.DT_RPATH) {
			idx++
			continue
		}
		if dynstrSec == nil {
			dynstrIdx = int(dynSec.Link)
			if dynstrIdx <= 0 || dynstrIdx >= len(ef.Sections) {
				return false, fmt.Errorf("invalid .dynamic string table link index %d", dynstrIdx)
			}
			dynstrSec = ef.Sections[dynstrIdx]
			if dynstrSec.Type != elf.SHT_STRTAB {
				return false, fmt.Errorf("linked section %d is not SHT_STRTAB", dynstrIdx)
			}
			if dynstrSec.Offset > uint64(len(data)) || dynstrSec.Size > uint64(len(data))-dynstrSec.Offset {
				return false, fmt.Errorf("corrupt .dynstr section bounds")
			}
		}
		if val >= dynstrSec.Size {
			return false, fmt.Errorf("invalid DT_RUNPATH/DT_RPATH string offset %d (size %d)", val, dynstrSec.Size)
		}

		dynstrStart := dynstrSec.Offset + val
		dynstrEnd := dynstrSec.Offset + dynstrSec.Size
		nulIdx := bytes.IndexByte(data[dynstrStart:dynstrEnd], 0)
		if nulIdx < 0 {
			return false, fmt.Errorf("unterminated DT_RUNPATH/DT_RPATH string at offset %d", val)
		}
		oldStr := string(data[dynstrStart : dynstrStart+uint64(nulIdx)])
		start, end, ok := findColonEntry(oldStr, placeholder)
		if !ok {
			idx++
			continue
		}

		if selfLibDir != "" {
			// Case A: Exact-length in-place replacement of placeholder with real selfLibDir.
			// Refuse to overwrite if another .dynstr reference overlaps [val, val+end).
			if hasDynstrRefsOverlapping(ef, data, dynstrIdx, val, val+uint64(end), true) {
				return false, fmt.Errorf("refusing to overwrite DT_RUNPATH placeholder in %s: overlapping .dynstr reference in [%d, %d)", path, val, val+uint64(end))
			}
			copy(data[dynstrStart+uint64(start):dynstrStart+uint64(end)], selfLibDir)
			modified = true
			idx++
			continue
		}

		// Case B: Package has no relocated shared libraries — remove placeholder.
		if start == 0 && end < len(oldStr) && oldStr[end] == ':' {
			// Subcase B1: Advance d_val past "<placeholder>:" without touching .dynstr bytes.
			writeVal(idx, val+uint64(end)+1)
			modified = true
			idx++
			continue
		}
		if start == 0 && end == len(oldStr) {
			// Subcase B2: Sole entry — shift remaining .dynamic entries left (including DT_NULL)
			// and zero the vacated slot at the end.
			shiftStart := dynSec.Offset + idx*entrySize
			shiftEnd := dynSec.Offset + numEntries*entrySize
			copy(data[shiftStart:shiftEnd-entrySize], data[shiftStart+entrySize:shiftEnd])
			clear(data[shiftEnd-entrySize : shiftEnd])
			modified = true
			// Do not increment idx; inspect the entry shifted into slot idx.
			continue
		}

		// Subcase B3: Placeholder is not at index 0.
		if hasDynstrRefsOverlapping(ef, data, dynstrIdx, val, val+uint64(len(oldStr))+1, true) {
			// Tail-merge into this string: only safe to replace in-place with an equal-length
			// benign POSIX path when no reference overlaps [val, val+end).
			if hasDynstrRefsOverlapping(ef, data, dynstrIdx, val, val+uint64(end), true) {
				return false, fmt.Errorf("refusing to replace DT_RUNPATH placeholder in %s: overlapping .dynstr reference in [%d, %d)", path, val, val+uint64(end))
			}
			replacement := "/usr/lib" + strings.Repeat("/", len(placeholder)-len("/usr/lib"))
			copy(data[dynstrStart+uint64(start):dynstrStart+uint64(end)], replacement)
		} else {
			newStr := removeColonEntry(oldStr, start, end)
			copy(data[dynstrStart:dynstrStart+uint64(len(newStr))], newStr)
			clear(data[dynstrStart+uint64(len(newStr)) : dynstrStart+uint64(len(oldStr))])
		}
		modified = true
		idx++
	}

	if !modified {
		return false, nil
	}

	if err := writeFileAtomic(path, data, origPerm); err != nil {
		return false, err
	}
	return true, nil
}

func findColonEntry(s, target string) (start, end int, ok bool) {
	offset := 0
	for {
		idx := strings.Index(s[offset:], target)
		if idx < 0 {
			return 0, 0, false
		}
		st := offset + idx
		en := st + len(target)
		leftOK := st == 0 || s[st-1] == ':'
		rightOK := en == len(s) || s[en] == ':'
		if leftOK && rightOK {
			return st, en, true
		}
		offset = st + 1
	}
}

func removeColonEntry(s string, start, end int) string {
	switch {
	case start == 0 && end == len(s):
		return ""
	case start == 0 && end < len(s) && s[end] == ':':
		return s[end+1:]
	case start > 0 && s[start-1] == ':':
		return s[:start-1] + s[end:]
	default:
		return s[:start] + s[end:]
	}
}

// hasDynstrRefsOverlapping reports whether any reference into dynstrIdx overlaps
// the byte range [strOff, mutEnd), ignoring DT_RPATH/DT_RUNPATH entries pointing
// at the exact start strOff when allowExactRpath is true.
func hasDynstrRefsOverlapping(ef *elf.File, data []byte, dynstrIdx int, strOff, mutEnd uint64, allowExactRpath bool) bool {
	overlaps := func(off uint64, isRpath bool) bool {
		if off > strOff && off < mutEnd {
			return true
		}
		if off == strOff && (!isRpath || !allowExactRpath) {
			return true
		}
		return false
	}
	bo := ef.ByteOrder

	for _, sec := range ef.Sections {
		if int(sec.Link) != dynstrIdx || sec.Offset+sec.Size > uint64(len(data)) {
			continue
		}
		switch sec.Type {
		case elf.SHT_DYNSYM:
			var entSize uint64 = 24
			if ef.Class == elf.ELFCLASS32 {
				entSize = 16
			}
			for off := uint64(0); off+entSize <= sec.Size; off += entSize {
				nameOff := uint64(bo.Uint32(data[sec.Offset+off : sec.Offset+off+4]))
				if overlaps(nameOff, false) {
					return true
				}
			}
		case elf.SHT_DYNAMIC:
			var entSize uint64 = 16
			var valOff uint64 = 8
			if ef.Class == elf.ELFCLASS32 {
				entSize = 8
				valOff = 4
			}
			for off := uint64(0); off+entSize <= sec.Size; off += entSize {
				var tag int64
				var val uint64
				if ef.Class == elf.ELFCLASS64 {
					tag = int64(bo.Uint64(data[sec.Offset+off : sec.Offset+off+8]))
					val = bo.Uint64(data[sec.Offset+off+valOff : sec.Offset+off+entSize])
				} else {
					tag = int64(int32(bo.Uint32(data[sec.Offset+off : sec.Offset+off+4])))
					val = uint64(bo.Uint32(data[sec.Offset+off+valOff : sec.Offset+off+entSize]))
				}
				if tag == int64(elf.DT_NULL) {
					break
				}
				switch elf.DynTag(tag) {
				case elf.DT_RPATH, elf.DT_RUNPATH:
					if overlaps(val, true) {
						return true
					}
				case elf.DT_NEEDED, elf.DT_SONAME, elf.DT_AUXILIARY, elf.DT_FILTER, elf.DT_AUDIT, elf.DT_DEPAUDIT, elf.DT_CONFIG, elf.DT_USED:
					if overlaps(val, false) {
						return true
					}
				}
			}
		case elf.SHT_GNU_VERNEED:
			// Elf{32,64}_Verneed: 16 bytes; vn_file at +4, vn_aux at +8, vn_next at +12.
			for vnOff := uint64(0); vnOff+16 <= sec.Size; {
				base := sec.Offset + vnOff
				vnFile := uint64(bo.Uint32(data[base+4 : base+8]))
				if overlaps(vnFile, false) {
					return true
				}
				vnAux := uint64(bo.Uint32(data[base+8 : base+12]))
				vnNext := uint64(bo.Uint32(data[base+12 : base+16]))
				// Elf{32,64}_Vernaux: 16 bytes; vna_name at +8, vna_next at +12.
				for auxOff := vnOff + vnAux; vnAux != 0 && auxOff+16 <= sec.Size; {
					ab := sec.Offset + auxOff
					vnaName := uint64(bo.Uint32(data[ab+8 : ab+12]))
					if overlaps(vnaName, false) {
						return true
					}
					vnaNext := uint64(bo.Uint32(data[ab+12 : ab+16]))
					if vnaNext == 0 {
						break
					}
					auxOff += vnaNext
				}
				if vnNext == 0 {
					break
				}
				vnOff += vnNext
			}
		case elf.SHT_GNU_VERDEF:
			// Elf{32,64}_Verdef: 20 bytes; vd_aux at +12, vd_next at +16.
			for vdOff := uint64(0); vdOff+20 <= sec.Size; {
				base := sec.Offset + vdOff
				vdAux := uint64(bo.Uint32(data[base+12 : base+16]))
				vdNext := uint64(bo.Uint32(data[base+16 : base+20]))
				// Elf{32,64}_Verdaux: 8 bytes; vda_name at +0, vda_next at +4.
				for auxOff := vdOff + vdAux; vdAux != 0 && auxOff+8 <= sec.Size; {
					ab := sec.Offset + auxOff
					vdaName := uint64(bo.Uint32(data[ab : ab+4]))
					if overlaps(vdaName, false) {
						return true
					}
					vdaNext := uint64(bo.Uint32(data[ab+4 : ab+8]))
					if vdaNext == 0 {
						break
					}
					auxOff += vdaNext
				}
				if vdNext == 0 {
					break
				}
				vdOff += vdNext
			}
		}
	}
	return false
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".bomtree-elf-*")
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
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ELFRPathIssue reports a DT_NEEDED shared library provided by a relocated
// /usr/lib/bomtree/<pkg>-<hash> directory that is not reachable via the ELF's
// DT_RUNPATH/DT_RPATH (meaning it may break under multi-version coexistence
// when /usr/lib/<soname> symlinks are omitted).
type ELFRPathIssue struct {
	BinaryPath   string
	Needed       string
	ProviderDirs []string
}

// AuditELFRPATH inspects regular ELF ET_EXEC/ET_DYN files under outDir and
// reports any DT_NEEDED soname provided by a relocated /usr/lib/bomtree/*
// directory (in outDir or stagedUsrDirs) that cannot be resolved through
// DT_RUNPATH (or DT_RPATH when DT_RUNPATH is absent), excluding fallback system
// directories (/usr/lib, /usr/lib64, /lib, /lib64).
func AuditELFRPATH(outDir string, stagedUsrDirs ...string) ([]ELFRPathIssue, error) {
	sonameSets := make(map[string]map[string]bool)
	if err := collectBomtreeSonames(filepath.Join(outDir, "usr", "lib", "bomtree"), sonameSets); err != nil {
		return nil, err
	}
	for _, usrDir := range stagedUsrDirs {
		if strings.TrimSpace(usrDir) == "" {
			continue
		}
		if err := collectBomtreeSonames(filepath.Join(usrDir, "lib", "bomtree"), sonameSets); err != nil {
			return nil, err
		}
	}
	if len(sonameSets) == 0 {
		return nil, nil
	}

	sonameToDirs := make(map[string][]string, len(sonameSets))
	for soname, set := range sonameSets {
		dirs := make([]string, 0, len(set))
		for d := range set {
			dirs = append(dirs, d)
		}
		sort.Strings(dirs)
		sonameToDirs[soname] = dirs
	}

	var issues []ELFRPathIssue
	err := filepath.WalkDir(outDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if !hasELFMagic(p) {
			return nil
		}
		ef, err := elf.Open(p)
		if err != nil {
			// Skip unparseable/corrupt ELF fixtures.
			return nil
		}
		defer ef.Close()
		if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
			return nil
		}
		if ef.OSABI == elf.ELFOSABI_STANDALONE {
			return nil
		}
		neededLibs, err := ef.ImportedLibraries()
		if err != nil || len(neededLibs) == 0 {
			return nil
		}

		rel, err := filepath.Rel(outDir, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		origin := "/" + path.Dir(relSlash)

		searchDirs := extractELFSearchDirs(ef, origin)
		for _, needed := range neededLibs {
			if strings.Contains(needed, "/") {
				continue
			}
			providers, ok := sonameToDirs[needed]
			if !ok {
				continue
			}
			if isNeededResolvedBySearchDirs(needed, providers, searchDirs, outDir, stagedUsrDirs) {
				continue
			}
			issues = append(issues, ELFRPathIssue{
				BinaryPath:   relSlash,
				Needed:       needed,
				ProviderDirs: providers,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(issues, func(i, j int) bool {
		if issues[i].BinaryPath != issues[j].BinaryPath {
			return issues[i].BinaryPath < issues[j].BinaryPath
		}
		return issues[i].Needed < issues[j].Needed
	})
	return issues, nil
}

func collectBomtreeSonames(bomtreeDir string, sonameSets map[string]map[string]bool) error {
	info, err := os.Lstat(bomtreeDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil
	}
	pkgDirs, err := os.ReadDir(bomtreeDir)
	if err != nil {
		return err
	}
	for _, pd := range pkgDirs {
		pkgPath := filepath.Join(bomtreeDir, pd.Name())
		pinfo, err := os.Lstat(pkgPath)
		if err != nil || pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.IsDir() {
			continue
		}
		entries, err := os.ReadDir(pkgPath)
		if err != nil {
			return err
		}
		virtDir := "/usr/lib/bomtree/" + pd.Name()
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".so") && !strings.Contains(name, ".so.") {
				continue
			}
			einfo, err := os.Lstat(filepath.Join(pkgPath, name))
			if err != nil || einfo.IsDir() {
				continue
			}
			set := sonameSets[name]
			if set == nil {
				set = make(map[string]bool)
				sonameSets[name] = set
			}
			set[virtDir] = true
		}
	}
	return nil
}

func extractELFSearchDirs(ef *elf.File, origin string) []string {
	raw, err := ef.DynString(elf.DT_RUNPATH)
	if err != nil || len(raw) == 0 {
		raw, err = ef.DynString(elf.DT_RPATH)
		if err != nil || len(raw) == 0 {
			return nil
		}
	}
	seen := make(map[string]bool)
	var dirs []string
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ":") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			expanded := expandELFOrigin(part, origin)
			if !strings.HasPrefix(expanded, "/") {
				continue
			}
			cleaned := path.Clean(expanded)
			switch cleaned {
			case "/usr/lib", "/usr/lib64", "/lib", "/lib64":
				continue
			}
			if !seen[cleaned] {
				seen[cleaned] = true
				dirs = append(dirs, cleaned)
			}
		}
	}
	return dirs
}

func expandELFOrigin(p, origin string) string {
	p = strings.ReplaceAll(p, "${ORIGIN}", origin)
	if p == "$ORIGIN" {
		return origin
	}
	if strings.HasPrefix(p, "$ORIGIN/") {
		return origin + p[len("$ORIGIN"):]
	}
	return strings.ReplaceAll(p, "$ORIGIN/", origin+"/")
}

func isNeededResolvedBySearchDirs(needed string, providers, searchDirs []string, outDir string, stagedUsrDirs []string) bool {
	providerSet := make(map[string]bool, len(providers))
	for _, p := range providers {
		providerSet[p] = true
	}
	for _, dir := range searchDirs {
		if providerSet[dir] {
			return true
		}
		if info, err := os.Lstat(filepath.Join(outDir, filepath.FromSlash(strings.TrimPrefix(dir, "/")), needed)); err == nil && !info.IsDir() {
			return true
		}
		if strings.HasPrefix(dir, "/usr/") {
			relUsr := filepath.FromSlash(strings.TrimPrefix(dir, "/usr/"))
			for _, usrDir := range stagedUsrDirs {
				if strings.TrimSpace(usrDir) == "" {
					continue
				}
				if info, err := os.Lstat(filepath.Join(usrDir, relUsr, needed)); err == nil && !info.IsDir() {
					return true
				}
			}
		}
	}
	return false
}
