package fetch

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"

	"github.com/ulikunitz/xz/lzma"
)

const (
	lzipHeaderSize  = 6
	lzipTrailerSize = 20
	lzipMinDictSize = uint32(1 << 12) // 4 KiB
	lzipMaxDictSize = uint32(1 << 29) // 512 MiB
)

// countingByteReader wraps a *bufio.Reader and implements both io.Reader and
// io.ByteReader so lzma.NewReader reads byte-by-byte without inserting an extra
// bufio layer that would read past the end of an lzip member.
type countingByteReader struct {
	r     *bufio.Reader
	count uint64
}

func (c *countingByteReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.count += uint64(n)
	return n, err
}

func (c *countingByteReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.count++
	}
	return b, err
}

// prefixedByteReader serves a fixed header prefix via both Read and ReadByte
// before delegating directly to the underlying countingByteReader.
type prefixedByteReader struct {
	prefix []byte
	pos    int
	r      *countingByteReader
}

func (p *prefixedByteReader) Read(dst []byte) (int, error) {
	if p.pos < len(p.prefix) {
		n := copy(dst, p.prefix[p.pos:])
		p.pos += n
		return n, nil
	}
	return p.r.Read(dst)
}

func (p *prefixedByteReader) ReadByte() (byte, error) {
	if p.pos < len(p.prefix) {
		b := p.prefix[p.pos]
		p.pos++
		return b, nil
	}
	return p.r.ReadByte()
}

// lzipReader is a streaming multi-member lzip v1 decompressor that strictly
// verifies each member's CRC-32, uncompressed data size, and member size trailer.
type lzipReader struct {
	cr       *countingByteReader
	dec      *lzma.Reader
	crc      uint32
	dataSize uint64
	err      error
}

func newLzipReader(r io.Reader) (*lzipReader, error) {
	z := &lzipReader{
		cr: &countingByteReader{r: bufio.NewReader(r)},
	}
	if err := z.nextMember(true); err != nil {
		return nil, err
	}
	return z, nil
}

func (z *lzipReader) nextMember(first bool) error {
	z.cr.count = 0
	z.crc = 0
	z.dataSize = 0

	var hdr [lzipHeaderSize]byte
	if _, err := io.ReadFull(z.cr, hdr[:]); err != nil {
		if !first && errors.Is(err, io.EOF) {
			return io.EOF
		}
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}

	if hdr[0] != 'L' || hdr[1] != 'Z' || hdr[2] != 'I' || hdr[3] != 'P' {
		return fmt.Errorf("lzip: invalid magic %q", hdr[:4])
	}
	if hdr[4] != 1 {
		return fmt.Errorf("lzip: unsupported version %d (want 1)", hdr[4])
	}

	ds := hdr[5]
	base := uint32(1) << (ds & 0x1f)
	dictSize := base - (base/16)*uint32((ds>>5)&0x07)
	if dictSize < lzipMinDictSize || dictSize > lzipMaxDictSize {
		return fmt.Errorf("lzip: dictionary size %d out of range [%d, %d]", dictSize, lzipMinDictSize, lzipMaxDictSize)
	}

	var lzmaHdr [lzma.HeaderLen]byte
	lzmaHdr[0] = lzma.Properties{LC: 3, LP: 0, PB: 2}.Code()
	binary.LittleEndian.PutUint32(lzmaHdr[1:5], dictSize)
	// lzip relies on the LZMA end-of-stream marker rather than an upfront size.
	binary.LittleEndian.PutUint64(lzmaHdr[5:], math.MaxUint64)

	dec, err := lzma.ReaderConfig{DictCap: int(dictSize)}.NewReader(&prefixedByteReader{
		prefix: lzmaHdr[:],
		r:      z.cr,
	})
	if err != nil {
		return fmt.Errorf("lzip: initializing lzma reader: %w", err)
	}
	z.dec = dec
	return nil
}

func (z *lzipReader) verifyTrailer() error {
	var tr [lzipTrailerSize]byte
	if _, err := io.ReadFull(z.cr, tr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	wantCRC := binary.LittleEndian.Uint32(tr[0:4])
	if wantCRC != z.crc {
		return fmt.Errorf("lzip: CRC-32 mismatch: got 0x%08x, want 0x%08x", z.crc, wantCRC)
	}
	wantDataSize := binary.LittleEndian.Uint64(tr[4:12])
	if wantDataSize != z.dataSize {
		return fmt.Errorf("lzip: uncompressed size mismatch: got %d, want %d", z.dataSize, wantDataSize)
	}
	wantMemberSize := binary.LittleEndian.Uint64(tr[12:20])
	if wantMemberSize != z.cr.count {
		return fmt.Errorf("lzip: member size mismatch: got %d, want %d", z.cr.count, wantMemberSize)
	}
	return nil
}

func (z *lzipReader) Read(p []byte) (int, error) {
	if z.err != nil {
		return 0, z.err
	}
	for {
		n, err := z.dec.Read(p)
		if n > 0 {
			z.crc = crc32.Update(z.crc, crc32.IEEETable, p[:n])
			z.dataSize += uint64(n)
			return n, nil
		}
		if errors.Is(err, io.EOF) {
			if err = z.verifyTrailer(); err == nil {
				err = z.nextMember(false)
			}
		}
		if err != nil {
			z.err = err
			return 0, err
		}
	}
}
