package measure

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
)

// Compressed reports whether b, the start of a file, is data compressed in a form
// the standard library can read (gzip, zlib, bzip2, or a deflated entry at the
// start of a zip), and what it decompresses to is not random. Compressed data
// looks random and is not ciphertext; ciphertext dressed in a gzip header fails to
// decode, and ciphertext wrapped in stored, uncompressed blocks decodes to
// something random. Either is not called compressed.
func Compressed(b []byte) bool {
	var r io.Reader
	var err error
	switch {
	case len(b) >= 10 && b[0] == 0x1f && b[1] == 0x8b:
		r, err = gzip.NewReader(bytes.NewReader(b))
	case len(b) >= 2 && b[0]&0x0f == 8 && (uint16(b[0])<<8|uint16(b[1]))%31 == 0:
		r, err = zlib.NewReader(bytes.NewReader(b))
	case len(b) >= 4 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h' && b[3] >= '1' && b[3] <= '9':
		r = bzip2.NewReader(bytes.NewReader(b))
	case len(b) >= 30 && binary.LittleEndian.Uint32(b) == 0x04034b50 && binary.LittleEndian.Uint16(b[8:]) == 8:
		start := 30 + int(binary.LittleEndian.Uint16(b[26:])) + int(binary.LittleEndian.Uint16(b[28:]))
		if start >= len(b) {
			return false
		}
		r = flate.NewReader(bytes.NewReader(b[start:]))
	default:
		return false
	}
	if err != nil {
		return false
	}
	out, err := io.ReadAll(io.LimitReader(r, Sample))
	// The sample is the start of a file, so the stream ends early.
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return false
	}
	if len(out) < min(len(b)/2, 1024) {
		return false
	}
	return !Random(out)
}
