package api

import (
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
