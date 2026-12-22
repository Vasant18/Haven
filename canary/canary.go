// Package canary makes the files Haven plants in a protected directory to be
// walked into: names a ransomware's walk finds early, contents a person would not
// open, plain text that turns random the moment it is encrypted.
//
// The control plane makes them (Make), from a secret of its own, so their contents
// are not the host's to choose; the agent plants them (Plant), in the directory and
// the directories just below it; and the control plane finds them again in a
// snapshot's manifest (Find), by name and by the hash of their contents, without
// taking the agent's word for where they are.
package canary

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
)

// Bait is one canary file, before it is planted: its name and its contents.
type Bait struct {
	Name    string `json:"name"`
	Content []byte `json:"content"`
}

// Hash is the hash of the bait's contents, which is also the one chunk ARK keeps
// them in: a bait is far below ARK's smallest chunk.
func (b Bait) Hash() chunk.Hash { return chunk.Sum(b.Content) }

// Planted is a canary in a tree: its path, relative to the tree, and its contents'
// hash and size.
type Planted struct {
	Path string     `json:"path"`
	Hash chunk.Hash `json:"hash"`
	Size int64      `json:"size"`
}

var (
	prefixes = []string{"!", "_", "0-", "00_", "!!"}
	nouns    = []string{"accounts", "budget", "contracts", "invoices", "payroll", "passwords", "customers", "tax-return",
		"board-minutes", "salaries", "bank-details", "inventory", "pricing", "suppliers", "audit"}
	suffixes = []string{"", "-2026", "-final", "-backup", "-old", "-q4", "-signed"}
	exts     = []string{".txt", ".csv", ".md", ".rtf", ".xml", ".log"}
	words    = strings.Fields(`the a of and to in for on with by from at as is was were be been has have had this that
		account balance budget payment invoice customer supplier contract quarter revenue cost margin total review approved
		pending signed draft final board meeting minutes report figures audit tax return salary payroll bank transfer
		reference schedule renewal terms clause notice period amount due date office regional north south east west
		team project budget plan forecast actual variance summary note follow up action owner deadline monday friday`)
	people = []string{"A. Patel", "J. Moreau", "K. Tanaka", "M. Okafor", "S. Lindqvist", "R. Costa", "D. Novak", "L. Haddad"}
)

// Make returns n baits for an asset, the same for the same secret, asset and n.
// Their names differ from each other.
func Make(secret []byte, asset string, n int) []Bait {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("haven canary\x00" + asset))
	var seed [32]byte
	copy(seed[:], mac.Sum(nil))
	r := rand.New(rand.NewChaCha8(seed))
	pick := func(xs []string) string { return xs[r.IntN(len(xs))] }
	out := make([]Bait, 0, n)
	seen := map[string]bool{}
	for len(out) < n {
		name := pick(prefixes) + pick(nouns) + pick(suffixes) + pick(exts)
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, Bait{Name: name, Content: content(r, path.Ext(name), pick)})
	}
	return out
}

// content is a few kilobytes of plain text in the shape its extension suggests.
func content(r *rand.Rand, ext string, pick func([]string) string) []byte {
	var b strings.Builder
	sentence := func() string {
		n := 6 + r.IntN(12)
		ws := make([]string, n)
		for i := range ws {
			ws[i] = pick(words)
		}
		s := strings.Join(ws, " ")
		return strings.ToUpper(s[:1]) + s[1:] + "."
	}
	amount := func() string { return fmt.Sprintf("%d.%02d", 100+r.IntN(90000), r.IntN(100)) }
	date := func() string { return fmt.Sprintf("2026-%02d-%02d", 1+r.IntN(12), 1+r.IntN(28)) }
	lines := 40 + r.IntN(120)
	switch ext {
	case ".csv":
		b.WriteString("date,reference,party,amount,status\n")
		for range lines {
			fmt.Fprintf(&b, "%s,REF-%05d,%s,%s,%s\n", date(), r.IntN(100000), pick(people), amount(), pick([]string{"paid", "due", "pending", "approved"}))
		}
	case ".xml":
		b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<records>\n")
		for range lines {
			fmt.Fprintf(&b, "  <record date=%q owner=%q amount=%q>%s</record>\n", date(), pick(people), amount(), sentence())
		}
		b.WriteString("</records>\n")
	case ".rtf":
		b.WriteString("{\\rtf1\\ansi\\deff0 {\\fonttbl {\\f0 Times New Roman;}}\n\\f0\\fs24 ")
		for range lines / 3 {
			b.WriteString(sentence() + " " + sentence() + "\\par\n")
		}
		b.WriteString("}\n")
	case ".log":
		for range lines {
			fmt.Fprintf(&b, "%sT%02d:%02d:%02dZ INFO %s\n", date(), r.IntN(24), r.IntN(60), r.IntN(60), sentence())
		}
	case ".md":
		fmt.Fprintf(&b, "# %s\n\n", sentence())
		for range lines / 4 {
			fmt.Fprintf(&b, "- %s (%s, %s)\n", sentence(), pick(people), date())
		}
	default:
		for range lines / 3 {
			b.WriteString(sentence() + " " + sentence() + " " + sentence() + "\n\n")
		}
	}
	return []byte(b.String())
}

// Dirs is where Plant puts baits in a tree: the tree itself, then the directories
// just below it, by name, leaving out hidden ones and those excluded says are not
// backed up.
func Dirs(root *os.Root, excluded func(rel string) bool) ([]string, error) {
	ents, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	dirs := []string{"."}
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !excluded(e.Name()) {
			dirs = append(dirs, e.Name())
		}
	}
	slices.Sort(dirs[1:])
	return dirs, nil
}

// Plant puts the baits in the tree at root, one after another in the directories
// Dirs gives, and returns where they are. A bait already planted, with the same
// contents, is left as it is; a file of the same name with other contents is not
// touched, and is an error.
func Plant(root *os.Root, excluded func(rel string) bool, baits []Bait) ([]Planted, error) {
	dirs, err := Dirs(root, excluded)
	if err != nil {
		return nil, err
	}
	var out []Planted
	for i, b := range baits {
		if b.Name == "" || strings.ContainsAny(b.Name, "/\\") || b.Name == "." || b.Name == ".." {
			return out, fmt.Errorf("canary: a bait named %q", b.Name)
		}
		p := path.Join(dirs[i%len(dirs)], b.Name)
		if err := put(root, p, b.Content); err != nil {
			return out, fmt.Errorf("canary %s: %w", p, err)
		}
		out = append(out, Planted{Path: p, Hash: b.Hash(), Size: int64(len(b.Content))})
	}
	return out, nil
}

func put(root *os.Root, p string, content []byte) error {
	f, err := root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		have, err := readRegular(root, p, int64(len(content))+1)
		if err != nil {
			return err
		}
		if string(have) != string(content) {
			return errors.New("a file of that name is there already, and it is not this canary")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readRegular(root *os.Root, p string, limit int64) ([]byte, error) {
	info, err := root.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("something that is not a file is there already")
	}
	f, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// Find returns the baits a snapshot's manifest holds: files with a bait's name and
// exactly its contents, wherever they are.
func Find(m manifest.Manifest, baits []Bait) []Planted {
	want := map[string]Bait{}
	for _, b := range baits {
		want[b.Name] = b
	}
	var out []Planted
	for _, e := range m.Entries {
		b, ok := want[path.Base(e.Path)]
		if !ok || e.Kind != manifest.File || e.Size != int64(len(b.Content)) {
			continue
		}
		if len(e.Chunks) == 1 && e.Chunks[0] == b.Hash() {
			out = append(out, Planted{Path: e.Path, Hash: e.Chunks[0], Size: e.Size})
		}
	}
	return out
}

// SecretSize is how long a canary secret is.
const SecretSize = 32
