package api

import (
	"bytes"
	"log"
	"os"
	"testing"
	"unicode"
	"unicode/utf8"
)

// A file name that would move a terminal's cursor, colour what follows, or turn
// what is shown around prints as plain characters.
func TestPrintableLeavesNothingToActOn(t *testing.T) {
	for in, want := range map[string]string{
		"report.txt":                    "report.txt",
		"a\x1b[2Jb":                     "a?[2Jb",
		"a\xc2\x9b31mb":                 "a?31mb",          // a C1 control sequence introducer
		"invoice\xe2\x80\xaetxt.exe":    "invoice?txt.exe", // a right-to-left override
		"line\nbreak\r":                 "line?break?",
		"bad\xffutf8":                   "bad?utf8",
		"zero\xe2\x80\x8bwidth":         "zero?width", // a zero-width space
		"para\xe2\x80\xa9graph":         "para?graph", // a paragraph separator
		"na\xc3\xafve, \xe6\x97\xa5 ok": "na\xc3\xafve, \xe6\x97\xa5 ok",
	} {
		if got := Printable(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func FuzzPrintable(f *testing.F) {
	for _, s := range []string{"report.txt", "a\x1b[2Jb", "a\xc2\x9b31mb", "invoice\xe2\x80\xaetxt.exe", "bad\xffutf8"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Printable(s)
		if !utf8.ValidString(out) {
			t.Fatalf("%q is not UTF-8", out)
		}
		for _, r := range out {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
				t.Fatalf("%q holds %U", out, r)
			}
		}
	})
}

// Characters that draw nothing, or that a reader cannot tell from nothing,
// must not survive: they let a file name or a reason hide part of itself.
func TestPrintableReplacesEveryHiddenCharacter(t *testing.T) {
	for name, r := range map[string]rune{
		"braille blank": 0x2800, "null notehead": 0x1d159, "zero width space": 0x200b,
		"zero width joiner": 0x200d, "left-to-right mark": 0x200e, "right-to-left mark": 0x200f,
		"embedding": 0x202a, "override": 0x202e, "isolate": 0x2066, "pop isolate": 0x2069,
		"line separator": 0x2028, "paragraph separator": 0x2029, "next line": 0x85,
		"byte order mark": 0xfeff, "hangul filler": 0x3164, "variation selector": 0xfe0f,
		"tag": 0xe0041, "private use": 0xe000, "unassigned": 0x378, "carriage return": '\r',
		"escape": 0x1b, "nul": 0, "delete": 0x7f,
	} {
		in := "a" + string(r) + "b"
		if got := Printable(in); got != "a?b" {
			t.Errorf("%s (U+%04X): %q, want %q", name, r, got, "a?b")
		}
	}
	if got := Printable("\x1b[31mred\x00"); got != "?[31mred?" {
		t.Errorf("escape sequence: %q", got)
	}
}

func TestLogfPrintsOneSafeLine(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer log.SetOutput(os.Stderr)
	Logf("asset %s: the agent said %s", "a", "x\r\x1b[2Ky\u202ez\u2800")
	if got, want := buf.String(), "asset a: the agent said x??[2Ky?z?\n"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
