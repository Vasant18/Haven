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

// window is the length of each part of the output judged on its own, half
// overlapping the next.
const window = 4 << 10

// Compressed reports whether b, the start of a file, is data compressed in a form
// the standard library can read (gzip, zlib or bzip2), and nothing else. It must
// be one stream from its first byte to its last, into something that is not
// random.
//
// Each of those closes a way to dress ciphertext up as compression: a gzip header
// in front of ciphertext fails to decode; a small compressed stream with
// ciphertext after it, a second gzip member, or a stream that inflates to more
// zeros than are read before its ciphertext, leaves bytes that are not taken;
// ciphertext in deflate's stored blocks or literals decompresses to something
// random. That is judged over every window of the output, not only the whole, so
// that megabytes of zeros cannot thin out a block of ciphertext beside them.
//
// Ciphertext interleaved finely with filler is not random in any window; written
// out raw it is not random either. That is the analyzer's stated limit: encryption
// into contents with structure.
func Compressed(b []byte) bool {
	src := bytes.NewReader(b)
	var r io.Reader
	var err error
	switch {
	case len(b) >= 10 && b[0] == 0x1f && b[1] == 0x8b:
		var z *gzip.Reader
		if z, err = gzip.NewReader(src); err == nil {
			z.Multistream(false)
			r = z
		}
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
	if Random(out) {
		return false
	}
	for at := 0; at+window <= len(out); at += window / 2 {
		if Random(out[at : at+window]) {
			return false
		}
	}
	return true
}
