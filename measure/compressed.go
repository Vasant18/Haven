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

// window is the length of each part of the output judged on its own, each a
// quarter of its length from the one before; those at the end are shorter.
const window = 1 << 10

// withoutRuns is b without its runs of one byte value longer than 64, which are
// filler, and say nothing about what is between them.
func withoutRuns(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		j := i
		for j < len(b) && b[j] == b[i] {
			j++
		}
		if j-i <= 64 {
			out = append(out, b[i:j]...)
		}
		i = j
	}
	return out
}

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
// random. That is judged over every kilobyte of the output, and over the whole with
// its runs of filler cut out, so that zeros cannot thin out a block of ciphertext
// beside them; and a gzip header with fields that could carry data is not taken.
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
			// The header's own fields could carry what the stream does not.
			if len(z.Header.Extra) > 0 || len(z.Header.Name) > 256 || len(z.Header.Comment) > 256 {
				return false
			}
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
	if Random(out) || Random(withoutRuns(out)) {
		return false
	}
	for at := 0; at < len(out); at += window / 4 {
		if Random(out[at:min(at+window, len(out))]) {
			return false
		}
	}
	return true
}
