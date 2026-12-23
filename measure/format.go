package measure

import "bytes"

// formats are file signatures: what a file of each kind starts with.
var formats = []struct {
	name  string
	at    int
	magic []byte
}{
	{"jpeg", 0, []byte{0xff, 0xd8, 0xff}},
	{"png", 0, []byte("\x89PNG\r\n\x1a\n")},
	{"gif", 0, []byte("GIF8")},
	{"webp", 8, []byte("WEBP")},
	{"tiff", 0, []byte("II*\x00")},
	{"tiff", 0, []byte("MM\x00*")},
	{"heic", 4, []byte("ftypheic")},
	{"mp4", 4, []byte("ftyp")},
	{"pdf", 0, []byte("%PDF-")},
	{"zip", 0, []byte("PK\x03\x04")},
	{"gzip", 0, []byte{0x1f, 0x8b}},
	{"7z", 0, []byte("7z\xbc\xaf\x27\x1c")},
	{"rar", 0, []byte("Rar!\x1a\x07")},
	{"xz", 0, []byte("\xfd7zXZ\x00")},
	{"zstd", 0, []byte{0x28, 0xb5, 0x2f, 0xfd}},
	{"bzip2", 0, []byte("BZh")},
	{"sqlite", 0, []byte("SQLite format 3\x00")},
	{"git-pack", 0, []byte("PACK")},
	{"ole", 0, []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}},
	{"elf", 0, []byte("\x7fELF")},
	{"macho", 0, []byte{0xcf, 0xfa, 0xed, 0xfe}},
	{"macho", 0, []byte{0xce, 0xfa, 0xed, 0xfe}},
	{"macho", 0, []byte{0xfe, 0xed, 0xfa, 0xcf}},
	{"macho", 0, []byte{0xca, 0xfe, 0xba, 0xbe}},
	{"pe", 0, []byte("MZ")},
	{"script", 0, []byte("#!")},
	{"mp3", 0, []byte("ID3")},
	{"flac", 0, []byte("fLaC")},
	{"ogg", 0, []byte("OggS")},
	{"wav", 8, []byte("WAVE")},
}

// Format names the kind of file b starts as, by its signature, or is "" for none
// known. A photo, an archive or a document of a known kind keeps its signature
// when it is saved again; encrypted, it loses it.
func Format(b []byte) string {
	for _, f := range formats {
		if len(b) >= f.at+len(f.magic) && bytes.Equal(b[f.at:f.at+len(f.magic)], f.magic) {
			return f.name
		}
	}
	return ""
}

// Program says whether a format is one of a file that runs.
func Program(format string) bool {
	switch format {
	case "elf", "pe", "macho", "script", "ole":
		return true
	}
	return false
}

// families are the kinds of file a program converts between: a photo into another
// photo, a recording into another, an archive into another. A file that changes
// within one was converted; across them, it was not.
var families = map[string]string{
	"jpeg": "image", "png": "image", "gif": "image", "webp": "image", "tiff": "image", "heic": "image",
	"mp4": "video",
	"mp3": "audio", "flac": "audio", "ogg": "audio", "wav": "audio",
	"zip": "archive", "gzip": "archive", "7z": "archive", "rar": "archive", "xz": "archive", "zstd": "archive", "bzip2": "archive",
}

// Family is the family a format belongs to: its own name if it has none, and ""
// for no format.
func Family(format string) string {
	if f, ok := families[format]; ok {
		return f
	}
	return format
}
