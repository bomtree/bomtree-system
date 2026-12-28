package composefs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/store"
)

const (
	erofsBlockSize      = 4096
	erofsBlkSzBits      = 12
	erofsSuperOffset    = 1024
	erofsSuperMagicV1   = 0xE0F5E1E2
	erofsMetaBlkAddr    = 1
	erofsInodeSlotSize  = 32
	erofsNullAddr       = 0xFFFFFFFF
	erofsDirentSize     = 12
	erofsXattrHdrSize   = 12
	erofsXattrIdxTrust  = 4 // EROFS_XATTR_INDEX_TRUSTED
	erofsLayoutPlain    = 0 // EROFS_INODE_FLAT_PLAIN
	erofsLayoutInline   = 2 // EROFS_INODE_FLAT_INLINE

	erofsFTReg     = 1
	erofsFTDir     = 2
	erofsFTSymlink = 7

	posixSIFDIR = 0o040000
	posixSIFREG = 0o100000
	posixSIFLNK = 0o120000
)

type xattrKV struct {
	index uint8
	name  string // name without prefix (e.g. "overlay.redirect")
	value []byte
}

func encodeXattrs(attrs []xattrKV) []byte {
	if len(attrs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	var hdr [erofsXattrHdrSize]byte
	buf.Write(hdr[:])

	for _, a := range attrs {
		var eh [4]byte
		eh[0] = uint8(len(a.name))
		eh[1] = a.index
		binary.LittleEndian.PutUint16(eh[2:4], uint16(len(a.value)))
		buf.Write(eh[:])
		buf.WriteString(a.name)
		buf.Write(a.value)
		for buf.Len()%4 != 0 {
			buf.WriteByte(0)
		}
	}
	return buf.Bytes()
}

func xattrICount(xattrBytes int) uint16 {
	if xattrBytes == 0 {
		return 0
	}
	return uint16(1 + (xattrBytes-erofsXattrHdrSize)/4)
}

type fsNode struct {
	name     string
	fullPath string
	entry    store.Entry
	children []*fsNode
	nid      uint64
	ino      uint32
	xattrs   []byte
	dataBlks uint32 // starting block addr for FLAT_PLAIN
	dataSize uint32
	inline   []byte // inline tail for FLAT_INLINE (e.g. symlink target)
	layout   uint16
}

// CompileOrGet returns the cached <st.Root>/env/<closure-hash>.cfs image if present,
// otherwise merges manifests in memory and compiles a new deterministic EROFS metadata image.
func CompileOrGet(st *store.Store, manifests []*store.Manifest) (cfsPath string, tree *MergedTree, cacheHit bool, err error) {
	tree, err = MergeManifests(manifests)
	if err != nil {
		return "", nil, false, err
	}
	envDir := filepath.Join(st.Root, "env")
	if err := os.MkdirAll(envDir, 0o755); err != nil {
		return "", nil, false, err
	}
	cfsPath = filepath.Join(envDir, store.TrimHashPrefix(tree.ClosureHash)+".cfs")
	if info, statErr := os.Stat(cfsPath); statErr == nil && info.Mode().IsRegular() {
		return cfsPath, tree, true, nil
	}
	if err := CompileEROFS(tree, cfsPath); err != nil {
		return "", nil, false, err
	}
	return cfsPath, tree, false, nil
}

// CompileEROFS compiles tree into a deterministic, kernel-compatible Linux EROFS v1
// composefs metadata image at outPath. Every regular file uses trusted.overlay.redirect
// pointing into /<sha256[:2]>/<sha256> and trusted.overlay.metacopy="".
func CompileEROFS(tree *MergedTree, outPath string) error {
	if tree == nil {
		return fmt.Errorf("cannot compile nil MergedTree")
	}

	// Build in-memory directory tree rooted at the /usr subtree (so composefs mounts directly at /usr).
	root := &fsNode{
		name:     "",
		fullPath: "",
		entry:    store.Entry{Path: "", Type: "dir", Mode: 0o755},
	}
	nodesByPath := map[string]*fsNode{"": root}

	ensureDir := func(p string) *fsNode {
		if n, ok := nodesByPath[p]; ok {
			return n
		}
		parentPath := path.Dir(p)
		if parentPath == "." {
			parentPath = ""
		}
		parent := nodesByPath[parentPath]
		if parent == nil {
			// Recursively ensure ancestors.
			var ancestors []string
			for cur := parentPath; cur != ""; cur = func() string {
				d := path.Dir(cur)
				if d == "." {
					return ""
				}
				return d
			}() {
				if _, ok := nodesByPath[cur]; ok {
					break
				}
				ancestors = append(ancestors, cur)
			}
			for i := len(ancestors) - 1; i >= 0; i-- {
				ap := ancestors[i]
				pp := path.Dir(ap)
				if pp == "." {
					pp = ""
				}
				dn := &fsNode{
					name:     path.Base(ap),
					fullPath: ap,
					entry:    store.Entry{Path: ap, Type: "dir", Mode: 0o755},
				}
				nodesByPath[ap] = dn
				nodesByPath[pp].children = append(nodesByPath[pp].children, dn)
			}
			parent = nodesByPath[parentPath]
		}
		dn := &fsNode{
			name:     path.Base(p),
			fullPath: p,
			entry:    store.Entry{Path: p, Type: "dir", Mode: 0o755},
		}
		nodesByPath[p] = dn
		parent.children = append(parent.children, dn)
		return dn
	}

	// Include entries under "usr/" with the leading "usr/" stripped.
	for _, e := range tree.Entries {
		if e.Path == "usr" {
			continue
		}
		rel := e.Path
		if strings.HasPrefix(rel, "usr/") {
			rel = strings.TrimPrefix(rel, "usr/")
		} else {
			// Non-/usr entries are not part of the /usr composefs view.
			continue
		}
		if e.Type == "dir" {
			ensureDir(rel)
			continue
		}
		parentPath := path.Dir(rel)
		if parentPath == "." {
			parentPath = ""
		}
		parent := ensureDir(parentPath)
		n := &fsNode{
			name:     path.Base(rel),
			fullPath: rel,
			entry:    e,
		}
		nodesByPath[rel] = n
		parent.children = append(parent.children, n)
	}

	// Flatten nodes deterministically (root first, then sorted DFS).
	var allNodes []*fsNode
	var flatten func(n *fsNode)
	flatten = func(n *fsNode) {
		sort.Slice(n.children, func(i, j int) bool {
			return n.children[i].name < n.children[j].name
		})
		allNodes = append(allNodes, n)
		for _, c := range n.children {
			flatten(c)
		}
	}
	flatten(root)

	// Prepare inline xattrs, inline data, and assign metadata NIDs respecting 4096-byte block boundaries.
	var metaBuf bytes.Buffer
	padToBlock := func(b *bytes.Buffer) {
		if rem := b.Len() % erofsBlockSize; rem != 0 {
			b.Write(make([]byte, erofsBlockSize-rem))
		}
	}
	padTo32 := func(b *bytes.Buffer) {
		if rem := b.Len() % erofsInodeSlotSize; rem != 0 {
			b.Write(make([]byte, erofsInodeSlotSize-rem))
		}
	}

	var plainNodes []*fsNode // nodes needing dedicated 4096-byte data blocks (dirs + large symlinks)
	for i, n := range allNodes {
		n.ino = uint32(i + 1)

		switch n.entry.Type {
		case "reg":
			h := store.TrimHashPrefix(n.entry.SHA256)
			if len(h) != 64 {
				return fmt.Errorf("entry %q has invalid sha256 %q", n.fullPath, n.entry.SHA256)
			}
			redirect := "/" + h[:2] + "/" + h
			n.xattrs = encodeXattrs([]xattrKV{
				{index: erofsXattrIdxTrust, name: "overlay.metacopy", value: nil},
				{index: erofsXattrIdxTrust, name: "overlay.redirect", value: []byte(redirect)},
			})
			// Use FLAT_PLAIN + EROFS_NULL_ADDR with the real file size so overlayfs
			// metacopy reports accurate st_size (systemd treats 0-byte unit files as masked).
			n.layout = erofsLayoutPlain
			n.dataSize = uint32(n.entry.Size)
			n.dataBlks = erofsNullAddr

		case "dir":
			n.xattrs = encodeXattrs([]xattrKV{
				{index: erofsXattrIdxTrust, name: "overlay.opaque", value: []byte("y")},
			})
			n.layout = erofsLayoutPlain
			plainNodes = append(plainNodes, n)

		case "symlink":
			tgt := []byte(n.entry.Target)
			n.dataSize = uint32(len(tgt))
			if erofsInodeSlotSize+len(n.xattrs)+len(tgt) <= erofsBlockSize {
				n.layout = erofsLayoutInline
				n.inline = tgt
				n.dataBlks = erofsNullAddr
			} else {
				n.layout = erofsLayoutPlain
				plainNodes = append(plainNodes, n)
			}
		default:
			return fmt.Errorf("unsupported entry type %q for %q", n.entry.Type, n.fullPath)
		}

		total := erofsInodeSlotSize + len(n.xattrs) + len(n.inline)
		rem := erofsBlockSize - (metaBuf.Len() % erofsBlockSize)
		if metaBuf.Len()%erofsBlockSize != 0 && total > rem {
			padToBlock(&metaBuf)
		}
		if total > erofsBlockSize {
			return fmt.Errorf("inode %q metadata (%d bytes) exceeds block size", n.fullPath, total)
		}
		n.nid = uint64(metaBuf.Len() / erofsInodeSlotSize)
		// Reserve space now; fill bytes after plain data blocks are laid out.
		metaBuf.Write(make([]byte, total))
		padTo32(&metaBuf)
	}
	padToBlock(&metaBuf)
	metaBlocks := uint32(metaBuf.Len() / erofsBlockSize)
	dataStartBlk := uint32(erofsMetaBlkAddr) + metaBlocks

	// Emit directory blocks and large symlink data blocks.
	var dataBuf bytes.Buffer
	parentMap := make(map[*fsNode]*fsNode, len(allNodes))
	parentMap[root] = root
	for _, n := range allNodes {
		for _, c := range n.children {
			parentMap[c] = n
		}
	}

	for _, n := range plainNodes {
		n.dataBlks = dataStartBlk + uint32(dataBuf.Len()/erofsBlockSize)
		if n.entry.Type == "symlink" {
			dataBuf.Write([]byte(n.entry.Target))
			padToBlock(&dataBuf)
			continue
		}

		// Build sorted dirent list: ".", "..", and all direct children.
		type dirEnt struct {
			name     string
			nid      uint64
			fileType uint8
		}
		dents := make([]dirEnt, 0, len(n.children)+2)
		dents = append(dents,
			dirEnt{name: ".", nid: n.nid, fileType: erofsFTDir},
			dirEnt{name: "..", nid: parentMap[n].nid, fileType: erofsFTDir},
		)
		for _, c := range n.children {
			var ft uint8 = erofsFTReg
			switch c.entry.Type {
			case "dir":
				ft = erofsFTDir
			case "symlink":
				ft = erofsFTSymlink
			}
			dents = append(dents, dirEnt{name: c.name, nid: c.nid, fileType: ft})
		}
		// Kernel erofs_namei uses unsigned-byte lexicographical binary search.
		sort.Slice(dents, func(i, j int) bool {
			return dents[i].name < dents[j].name
		})

		// Pack dirents into 4096-byte blocks.
		startLen := dataBuf.Len()
		var lastUsed int
		idx := 0
		for idx < len(dents) {
			end := idx
			namesLen := 0
			for end < len(dents) {
				nextCount := end - idx + 1
				nextNames := namesLen + len(dents[end].name)
				if nextCount*erofsDirentSize+nextNames > erofsBlockSize {
					break
				}
				namesLen = nextNames
				end++
			}
			if end == idx {
				return fmt.Errorf("directory entry name %q exceeds EROFS block size", dents[idx].name)
			}
			block := make([]byte, erofsBlockSize)
			nameOff := (end - idx) * erofsDirentSize
			for j := idx; j < end; j++ {
				off := (j - idx) * erofsDirentSize
				binary.LittleEndian.PutUint64(block[off:off+8], dents[j].nid)
				binary.LittleEndian.PutUint16(block[off+8:off+10], uint16(nameOff))
				block[off+10] = dents[j].fileType
				block[off+11] = 0
				copy(block[nameOff:], dents[j].name)
				nameOff += len(dents[j].name)
			}
			dataBuf.Write(block)
			lastUsed = nameOff
			idx = end
		}
		totalDirBytes := dataBuf.Len() - startLen
		if totalDirBytes > 0 {
			n.dataSize = uint32(totalDirBytes - erofsBlockSize + lastUsed)
		} else {
			n.dataSize = 0
		}
	}

	// Write actual compact inodes + inline xattrs + inline data into metaBytes.
	metaBytes := metaBuf.Bytes()
	for _, n := range allNodes {
		off := int(n.nid) * erofsInodeSlotSize
		var iMode uint16
		var iNlink uint16 = 1
		switch n.entry.Type {
		case "reg":
			perm := uint16(0o644)
			if n.entry.Mode&0o111 != 0 {
				perm = 0o755
				if n.entry.Mode&0o4000 != 0 {
					perm |= 0o4000
				}
			}
			iMode = posixSIFREG | perm
		case "dir":
			iMode = posixSIFDIR | 0o755
			subdirs := uint16(0)
			for _, c := range n.children {
				if c.entry.Type == "dir" {
					subdirs++
				}
			}
			iNlink = 2 + subdirs
		case "symlink":
			iMode = posixSIFLNK | 0o777
		}

		iFormat := n.layout << 1 // bit 0 == 0 (compact 32-byte inode)
		binary.LittleEndian.PutUint16(metaBytes[off+0:off+2], iFormat)
		binary.LittleEndian.PutUint16(metaBytes[off+2:off+4], xattrICount(len(n.xattrs)))
		binary.LittleEndian.PutUint16(metaBytes[off+4:off+6], iMode)
		binary.LittleEndian.PutUint16(metaBytes[off+6:off+8], iNlink)
		binary.LittleEndian.PutUint32(metaBytes[off+8:off+12], n.dataSize)
		binary.LittleEndian.PutUint32(metaBytes[off+12:off+16], 0)
		binary.LittleEndian.PutUint32(metaBytes[off+16:off+20], n.dataBlks)
		binary.LittleEndian.PutUint32(metaBytes[off+20:off+24], n.ino)
		binary.LittleEndian.PutUint16(metaBytes[off+24:off+26], 0) // uid
		binary.LittleEndian.PutUint16(metaBytes[off+26:off+28], 0) // gid
		binary.LittleEndian.PutUint32(metaBytes[off+28:off+32], 0)

		pos := off + erofsInodeSlotSize
		copy(metaBytes[pos:], n.xattrs)
		pos += len(n.xattrs)
		copy(metaBytes[pos:], n.inline)
	}

	totalBlocks := uint32(erofsMetaBlkAddr) + metaBlocks + uint32(dataBuf.Len()/erofsBlockSize)

	// Build superblock block (block 0).
	blk0 := make([]byte, erofsBlockSize)
	sb := blk0[erofsSuperOffset:]
	binary.LittleEndian.PutUint32(sb[0:4], erofsSuperMagicV1)
	binary.LittleEndian.PutUint32(sb[4:8], 0) // checksum
	binary.LittleEndian.PutUint32(sb[8:12], 0) // feature_compat
	sb[12] = erofsBlkSzBits
	sb[13] = 0 // sb_extslots
	binary.LittleEndian.PutUint16(sb[14:16], uint16(root.nid))
	binary.LittleEndian.PutUint64(sb[16:24], uint64(len(allNodes)))
	binary.LittleEndian.PutUint64(sb[24:32], 0) // build_time (deterministic)
	binary.LittleEndian.PutUint32(sb[32:36], 0) // build_time_nsec
	binary.LittleEndian.PutUint32(sb[36:40], totalBlocks)
	binary.LittleEndian.PutUint32(sb[40:44], erofsMetaBlkAddr)
	binary.LittleEndian.PutUint32(sb[44:48], 0) // xattr_blkaddr
	uuidSum := sha256.Sum256([]byte(tree.ClosureHash))
	copy(sb[48:64], uuidSum[:16])
	copy(sb[64:80], "bomtree-cfs")
	binary.LittleEndian.PutUint32(sb[80:84], 0) // feature_incompat

	// Write atomically via temp file + rename.
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(outPath), ".cfs-*")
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

	if _, err := tmp.Write(blk0); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(metaBytes); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(dataBuf.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// EROFSNodeInfo summarizes an entry extracted by InspectEROFS.
type EROFSNodeInfo struct {
	Path     string            `json:"path"`
	Mode     uint16            `json:"mode"`
	Size     uint32            `json:"size"`
	Target   string            `json:"target,omitempty"`
	Xattrs   map[string]string `json:"xattrs,omitempty"`
}

// EROFSInfo summarizes a verified EROFS .cfs metadata image.
type EROFSInfo struct {
	RootNID    uint16
	InodeCount uint64
	Blocks     uint32
	VolumeName string
	Nodes      map[string]EROFSNodeInfo
}

// InspectEROFS parses and validates an EROFS v1 .cfs image purely in Go,
// verifying superblock magic, block bounds, lexicographical dirent sorting,
// and extracting modes, symlink targets, and trusted.overlay.* xattrs.
func InspectEROFS(cfsPath string) (*EROFSInfo, error) {
	raw, err := os.ReadFile(cfsPath)
	if err != nil {
		return nil, err
	}
	if len(raw) < erofsBlockSize*2 {
		return nil, fmt.Errorf("EROFS image too small (%d bytes)", len(raw))
	}
	sb := raw[erofsSuperOffset : erofsSuperOffset+128]
	magic := binary.LittleEndian.Uint32(sb[0:4])
	if magic != erofsSuperMagicV1 {
		return nil, fmt.Errorf("invalid EROFS magic 0x%x (want 0x%x)", magic, erofsSuperMagicV1)
	}
	if sb[12] != erofsBlkSzBits {
		return nil, fmt.Errorf("unsupported blkszbits %d (want %d)", sb[12], erofsBlkSzBits)
	}
	rootNID := binary.LittleEndian.Uint16(sb[14:16])
	inos := binary.LittleEndian.Uint64(sb[16:24])
	blocks := binary.LittleEndian.Uint32(sb[36:40])
	metaBlk := binary.LittleEndian.Uint32(sb[40:44])
	volName := strings.TrimRight(string(sb[64:80]), "\x00")
	if int(blocks)*erofsBlockSize != len(raw) {
		return nil, fmt.Errorf("EROFS block count mismatch: header says %d blocks (%d bytes), file is %d bytes",
			blocks, int(blocks)*erofsBlockSize, len(raw))
	}

	metaStart := int(metaBlk) * erofsBlockSize
	info := &EROFSInfo{
		RootNID:    rootNID,
		InodeCount: inos,
		Blocks:     blocks,
		VolumeName: volName,
		Nodes:      make(map[string]EROFSNodeInfo),
	}

	var walk func(nid uint64, curPath string) error
	visited := make(map[uint64]bool)
	walk = func(nid uint64, curPath string) error {
		if visited[nid] {
			return nil
		}
		visited[nid] = true

		off := metaStart + int(nid)*erofsInodeSlotSize
		if off+erofsInodeSlotSize > len(raw) {
			return fmt.Errorf("nid %d out of bounds", nid)
		}
		iFormat := binary.LittleEndian.Uint16(raw[off : off+2])
		if iFormat&1 != 0 {
			return fmt.Errorf("unsupported extended inode at nid %d", nid)
		}
		layout := (iFormat >> 1) & 0x7
		icount := binary.LittleEndian.Uint16(raw[off+2 : off+4])
		iMode := binary.LittleEndian.Uint16(raw[off+4 : off+6])
		iSize := binary.LittleEndian.Uint32(raw[off+8 : off+12])
		rawBlk := binary.LittleEndian.Uint32(raw[off+16 : off+20])

		xattrBytes := 0
		if icount > 0 {
			xattrBytes = erofsXattrHdrSize + int(icount-1)*4
		}
		xattrs := make(map[string]string)
		if xattrBytes > 0 {
			xStart := off + erofsInodeSlotSize
			xEnd := xStart + xattrBytes
			if xEnd > len(raw) {
				return fmt.Errorf("xattrs out of bounds at nid %d", nid)
			}
			pos := xStart + erofsXattrHdrSize
			for pos+4 <= xEnd {
				nLen := int(raw[pos])
				idx := raw[pos+1]
				vLen := int(binary.LittleEndian.Uint16(raw[pos+2 : pos+4]))
				pos += 4
				if pos+nLen+vLen > xEnd {
					return fmt.Errorf("truncated xattr entry at nid %d", nid)
				}
				name := string(raw[pos : pos+nLen])
				val := string(raw[pos+nLen : pos+nLen+vLen])
				pos += nLen + vLen
				for pos%4 != 0 {
					pos++
				}
				if idx == erofsXattrIdxTrust {
					xattrs["trusted."+name] = val
				}
			}
		}

		nodeInfo := EROFSNodeInfo{
			Path:   curPath,
			Mode:   iMode,
			Size:   iSize,
			Xattrs: xattrs,
		}

		ftype := iMode & 0o170000
		if ftype == posixSIFLNK {
			if layout == erofsLayoutInline {
				tStart := off + erofsInodeSlotSize + xattrBytes
				nodeInfo.Target = string(raw[tStart : tStart+int(iSize)])
			} else {
				dStart := int(rawBlk) * erofsBlockSize
				nodeInfo.Target = string(raw[dStart : dStart+int(iSize)])
			}
		}
		info.Nodes[curPath] = nodeInfo

		if ftype == posixSIFDIR {
			nBlocks := (int(iSize) + erofsBlockSize - 1) / erofsBlockSize
			for bi := 0; bi < nBlocks; bi++ {
				bStart := (int(rawBlk) + bi) * erofsBlockSize
				if bStart+erofsBlockSize > len(raw) {
					return fmt.Errorf("dir block out of bounds for %q", curPath)
				}
				blk := raw[bStart : bStart+erofsBlockSize]
				nameOff0 := int(binary.LittleEndian.Uint16(blk[8:10]))
				if nameOff0%erofsDirentSize != 0 || nameOff0 == 0 {
					return fmt.Errorf("invalid nameoff0 %d in dir %q", nameOff0, curPath)
				}
				nEnts := nameOff0 / erofsDirentSize
				blockEnd := erofsBlockSize
				if bi == nBlocks-1 {
					rem := int(iSize) % erofsBlockSize
					if rem != 0 {
						blockEnd = rem
					}
				}
				prevName := ""
				for ei := 0; ei < nEnts; ei++ {
					eo := ei * erofsDirentSize
					childNID := binary.LittleEndian.Uint64(blk[eo : eo+8])
					nStart := int(binary.LittleEndian.Uint16(blk[eo+8 : eo+10]))
					nEnd := blockEnd
					if ei+1 < nEnts {
						nEnd = int(binary.LittleEndian.Uint16(blk[(ei+1)*erofsDirentSize+8 : (ei+1)*erofsDirentSize+10]))
					}
					if nStart > nEnd || nEnd > erofsBlockSize {
						return fmt.Errorf("invalid dirent bounds in %q", curPath)
					}
					nameBytes := blk[nStart:nEnd]
					if nul := bytes.IndexByte(nameBytes, 0); nul >= 0 {
						nameBytes = nameBytes[:nul]
					}
					name := string(nameBytes)
					if ei > 0 && name <= prevName {
						return fmt.Errorf("unsorted dirent in %q: %q after %q", curPath, name, prevName)
					}
					prevName = name
					if name == "." || name == ".." {
						continue
					}
					childPath := name
					if curPath != "" {
						childPath = curPath + "/" + name
					}
					if err := walk(childNID, childPath); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	if err := walk(uint64(rootNID), ""); err != nil {
		return nil, err
	}
	return info, nil
}
