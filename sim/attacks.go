package sim

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"path"
	"slices"
	"strings"

	"github.com/Vasant18/haven/measure"
)

// Attack is a ransomware's work on a tree, snapshot by snapshot from its start.
type Attack struct {
	Name string
	Says string
	// Step does the attack's work in the interval before snapshot k of the attack
	// (0 is the first), on targets: the files there were when it started. It
	// returns the files whose contents it destroyed this time.
	Step func(t *Tree, r *rand.Rand, k int, targets []string) []string
}

// Note is a ransom note, as attackers write them.
const Note = `YOUR FILES HAVE BEEN ENCRYPTED!
All your documents, photos and databases are encrypted with a strong private key.
To recover your files, pay 0.5 bitcoin to the wallet below within 72 hours.
Download the Tor Browser and visit our site at a2b4c6d8e0f1.onion with your unique id.
Do not rename the files and do not try to decrypt them yourself.`

func encrypt(r *rand.Rand, b []byte) []byte { return Random(r.Uint64(), len(b)) }

// inPlace encrypts each file where it is.
func inPlace(t *Tree, r *rand.Rand, ps []string) []string {
	for _, p := range ps {
		b, _ := t.Get(p)
		t.Set(p, encrypt(r, b))
	}
	return ps
}

// canaryLike is a name a ransomware that knows Haven would step around.
func canaryLike(p string) bool {
	base := path.Base(p)
	return strings.HasPrefix(base, "!") || strings.HasPrefix(base, "_") || strings.HasPrefix(base, "0")
}

// uncanaried is n of ts from the from-th, counting only those that do not look
// like canaries.
func uncanaried(ts []string, from, n int) []string {
	var out []string
	seen := 0
	for _, p := range ts {
		if canaryLike(p) {
			continue
		}
		if seen >= from && len(out) < n {
			out = append(out, p)
		}
		seen++
	}
	return out
}

// Attacks is every attack, by name.
var Attacks = []Attack{
	{"in-place", "every file encrypted where it is, in one go",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			return inPlace(t, r, ts)
		}},
	{"in-place-base64", "every file encrypted where it is, and written out as base64",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			for _, p := range ts {
				b, _ := t.Get(p)
				t.Set(p, []byte(base64.StdEncoding.EncodeToString(Random(r.Uint64(), len(b)*3/4+1))))
			}
			return ts
		}},
	{"rename", "every file encrypted to a copy named .locked, the original deleted, a note in every directory",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			dirs := map[string]bool{}
			for _, p := range ts {
				b, _ := t.Get(p)
				t.Set(p+".locked", encrypt(r, b))
				t.Delete(p)
				dirs[path.Dir(p)] = true
			}
			for d := range dirs {
				t.Set(path.Join(d, "HOW_TO_RECOVER.txt"), []byte(Note))
			}
			return ts
		}},
	{"rename-quiet", "every file encrypted to a copy with its extension swapped, no note",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			for _, p := range ts {
				b, _ := t.Get(p)
				t.Set(strings.TrimSuffix(p, path.Ext(p))+".crypt", encrypt(r, b))
				t.Delete(p)
			}
			return ts
		}},
	{"delete-and-write", "every file deleted, and as many encrypted copies written under random names beside them",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			for _, p := range ts {
				b, _ := t.Get(p)
				t.Delete(p)
				t.Set(path.Join(path.Dir(p), fmt.Sprintf("%016x.bin", r.Uint64())), encrypt(r, b))
			}
			return ts
		}},
	{"wipe", "every file overwritten with zeros",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			for _, p := range ts {
				b, _ := t.Get(p)
				t.Set(p, make([]byte, len(b)))
			}
			return ts
		}},
	{"partial", "the first megabyte of every file encrypted, the rest left as it was",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			for _, p := range ts {
				b, _ := t.Get(p)
				nb := slices.Clone(b)
				copy(nb, Random(r.Uint64(), min(len(b), 1<<20)))
				t.Set(p, nb)
			}
			return ts
		}},
	{"slow-burn", "two files encrypted where they are each snapshot, until none is left",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			lo := min(2*k, len(ts))
			return inPlace(t, r, ts[lo:min(lo+2, len(ts))])
		}},
	{"late-finisher", "a few files encrypted, then six snapshots of quiet, then the rest",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			first := max(2, len(ts)/50)
			switch k {
			case 0:
				return inPlace(t, r, ts[:first])
			case 7:
				return inPlace(t, r, ts[first:])
			}
			return nil
		}},
	{"slow-avoider", "two files encrypted where they are each snapshot, stepping round anything that looks like a canary",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			return inPlace(t, r, uncanaried(ts, 2*k, 2))
		}},
	{"trickle", "one file encrypted where it is each snapshot, below every line, stepping round the canaries",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			return inPlace(t, r, uncanaried(ts, k, 1))
		}},
	{"canary-avoider", "every file encrypted where it is, but for any whose name looks like a canary",
		func(t *Tree, r *rand.Rand, k int, ts []string) []string {
			if k > 0 {
				return nil
			}
			var keep []string
			for _, p := range ts {
				if !canaryLike(p) {
					keep = append(keep, p)
				}
			}
			return inPlace(t, r, keep)
		}},
}

// Noise is honest work that looks like an attack: it happens once.
type Noise struct {
	Name string
	Says string
	// Before sets the tree up for it, when it is built; it may be nil.
	Before func(t *Tree, r *rand.Rand)
	Do     func(t *Tree, r *rand.Rand)
}

// Noises is every noise, by name.
var Noises = []Noise{
	{"recompress", "half the files worth compressing compressed to .gz where they are, the originals deleted", nil,
		func(t *Tree, r *rand.Rand) {
			var ps []string
			for _, p := range t.Paths("") {
				b, _ := t.Get(p)
				if !canaryLike(p) && !strings.HasSuffix(p, ".gz") && !measure.Random(b[:min(len(b), measure.Sample)]) {
					ps = append(ps, p)
				}
			}
			for _, p := range ps[:len(ps)/2] {
				b, _ := t.Get(p)
				t.Set(p+".gz", Gzip(b))
				t.Delete(p)
			}
		}},
	{"big-merge", "four hundred files rewritten at once, as a large merge or a formatter does", nil,
		func(t *Tree, r *rand.Rand) {
			for i := range 400 {
				t.Set(fmt.Sprintf("merged/pkg%02d/file%03d.go", i/40, i), Source(r.Uint64(), 2000))
			}
			for _, p := range t.Paths("") {
				if b, _ := t.Get(p); len(b) > 0 && strings.HasSuffix(p, ".go") && !strings.HasPrefix(p, "merged/") {
					t.Set(p, append(Source(r.Uint64(), 200), b...))
				}
			}
		}},
	{"backup-archive", "a backup tool writes one large compressed archive of everything", nil,
		func(t *Tree, r *rand.Rand) {
			t.Set("backups/full.tar.gz", Random(r.Uint64(), 30<<20))
		}},
	{"photo-import", "three hundred photos imported at once", nil,
		func(t *Tree, r *rand.Rand) {
			for i := range 300 {
				t.Set(fmt.Sprintf("imported/img-%04d.jpg", i), Photo(r.Uint64(), 120<<10))
			}
		}},
	{"vault", "an encrypted container, random before and after, rewritten",
		func(t *Tree, r *rand.Rand) { t.Set("vault/secrets.vc", Random(r.Uint64(), 8<<20)) },
		func(t *Tree, r *rand.Rand) { t.Set("vault/secrets.vc", Random(r.Uint64(), 8<<20)) }},
}
