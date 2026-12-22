package measure

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
)

// maxInflate is how far a sample is decompressed, at most: 64 times its size.
const maxInflate = 64 * Sample

// Compressed reports whether b, the start of a file, is data compressed in a form
// the standard library can read (gzip, zlib or bzip2), and nothing else. It must
// be one stream from its first byte to its last, into something that is not
// random.
//
// Each of those closes a way to dress ciphertext up as compression: a gzip header
// in front of ciphertext fails to decode; a small compressed stream with
// ciphertext after it, or one that inflates to more zeros than are read before its
// ciphertext, leaves bytes that are not taken; ciphertext in deflate's stored
// blocks decompresses to something random.
func Compressed(b []byte) bool {
	src := bytes.NewReader(b)
	var r io.Reader
	var err error
	switch {
	case len(b) >= 10 && b[0] == 0x1f && b[1] == 0x8b:
		r, err = gzip.NewReader(src)
	case len(b) >= 2 && b[0]&0x0f == 8 && (uint16(b[0])<<8|uint16(b[1]))%31 == 0:
		r, err = zlib.NewReader(src)
	case len(b) >= 4 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h' && b[3] >= '1' && b[3] <= '9':
		r = bzip2.NewReader(src)
	default:
		return false
	}
	if err != nil {
		return false
	}
	out, err := io.ReadAll(io.LimitReader(r, maxInflate))
	// The sample is the start of a file, so the stream may end early.
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return false
	}
	// Input not taken: after the stream's end, or past what was decompressed.
	if src.Len() > 16 {
		return false
	}
	return !Random(out)
}
