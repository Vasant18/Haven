// Package analyze judges a snapshot against the one before it, from ARK alone: it
// compares their manifests, measures a sample of the changed files' chunks, and
// holds what it found against rules whose lines are set by the asset's own clean
// history. Every verdict says why, and what it measured is kept as evidence.
//
// Nothing here trusts the host. The agent's report is compared with what ARK
// holds, and a report that does not match is itself a finding.
package analyze

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/measure"
	"github.com/Vasant18/haven/snapshot"
)

// Rules names this version of the rules. A verdict says which version made it.
const Rules = "haven-rules/1"

const (
	// MaxMeasured is how many changed files a snapshot's analysis measures; past
	// that, a sample of them, and the counts are scaled up.
	MaxMeasured = 1000
	// Learn is how many snapshots teach an asset's baseline before it is held to
	// it: until then only the rules that need no baseline can say infected.
	Learn = 12
	// window is how many of the latest teaching snapshots make the baseline.
	window = 48
	// The score at which a snapshot is infected, and suspect.
	infectedScore = 70
	suspectScore  = 30
	readers       = 16
)

// MaxRead is how much an analysis reads from ARK, at most; a variable so a test can
// make it small.
var MaxRead int64 = 1 << 30

// Snapshot is a snapshot to analyze: its id, when the catalog committed it, and
// its manifest.
type Snapshot struct {
	ID       chunk.Hash
	At       time.Time
	Manifest manifest.Manifest
}

// Input is everything one analysis looks at.
type Input struct {
	Asset asset.Asset
	// Prev is the snapshot before; nil for the first.
	Prev *Snapshot
	Cur  Snapshot
	// Chunks is ARK.
	Chunks Chunks
	Cache  *Cache
	// Canaries are where the asset's canaries were found planted.
	Canaries []canary.Planted
	// History is the asset's verdicts so far, oldest first.
	History []entry.Verdict
	// Report is the agent's report on Cur, if there is one.
	Report *snapshot.Report
}

// Evidence is what an analysis measured, kept with its verdict.
type Evidence struct {
	Rules      string       `json:"rules"`
	Files      []Measured   `json:"files,omitempty"`
	Notes      []NoteSeen   `json:"notes,omitempty"`
	Canaries   []CanarySeen `json:"canaries,omitempty"`
	Sampled    bool         `json:"sampled,omitempty"`
	Unmeasured int          `json:"unmeasured,omitempty"`
}

// Measured is one changed file, as measured.
type Measured struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	From string `json:"from,omitempty"`
	// Chunk is the chunk sampled: the first of the new contents that is new.
	Chunk      chunk.Hash `json:"chunk,omitzero"`
	Size       int64      `json:"size"`
	OldSize    int64      `json:"old_size,omitempty"`
	Entropy    float64    `json:"entropy"`
	OldEntropy float64    `json:"old_entropy,omitempty"`
	// Random is random and not compressed, as ciphertext is.
	Random     bool `json:"random,omitempty"`
	WasRandom  bool `json:"was_random,omitempty"`
	Compressed bool `json:"compressed,omitempty"`
	Zeroed     bool `json:"zeroed,omitempty"`
	// Zero is a sample of nothing but zeros, whatever there was before.
	Zero    bool `json:"zero,omitempty"`
	Partial bool `json:"partial,omitempty"`
	// Format and OldFormat are the kinds of file it started as, when its first
	// chunk changed; FormatLost is a file that was random and of a known kind, and
	// is now of no kind in the same family (a JPEG made a WebP was converted; one
	// made a zip, or nothing, was not).
	Format     string `json:"format,omitempty"`
	OldFormat  string `json:"old_format,omitempty"`
	FormatLost bool   `json:"format_lost,omitempty"`
	// Program: the file's first chunk, new or old, starts as a file that runs,
	// whichever chunk changed.
	Program bool `json:"program,omitempty"`
}

// NoteSeen is a ransom note, and where its copies are.
type NoteSeen struct {
	// Chunk holds the note: every copy is this one chunk.
	Chunk   chunk.Hash `json:"chunk"`
	Paths   []string   `json:"paths"`
	Copies  int        `json:"copies"`
	Excerpt string     `json:"excerpt"`
	// Alone is a note in fewer than three directories: not counted, as a person's
	// own text can say the same words, but kept, so a plan leaves it out.
	Alone bool `json:"alone,omitempty"`
}

// CanarySeen is a canary that is not as it was planted.
type CanarySeen struct {
	Path string `json:"path"`
	What string `json:"what"` // changed, moved, gone
	Now  string `json:"now,omitempty"`
}

// Analyze judges in.Cur against in.Prev.
func Analyze(ctx context.Context, in Input) (entry.Verdict, Evidence, error) {
	v := entry.Verdict{Snapshot: in.Cur.ID, At: in.Cur.At, Rules: Rules}
	ev := Evidence{Rules: Rules}
	cur := files(in.Cur.Manifest)
	v.Stats.Files = len(cur)
	if in.Prev == nil {
		v.Verdict, v.Learning, v.Note = entry.Clean, true, "the first snapshot: nothing to compare with"
		return v, ev, nil
	}
	v.Previous = in.Prev.ID
	a := &analysis{in: in, cur: cur, s: &sampler{cs: in.Chunks, cache: in.Cache, budget: MaxRead}}
	if err := a.run(ctx); err != nil {
		return v, ev, err
	}
	v.Stats = a.stats
	ev.Files, ev.Notes, ev.Canaries, ev.Unmeasured, ev.Sampled = a.measured, a.notes, a.canaries, a.unmeasured, a.sampled
	judge(&v, in, a)
	return v, ev, nil
}

type analysis struct {
	in  Input
	cur map[string]manifest.Entry
	s   *sampler

	stats      entry.Stats
	measured   []Measured
	notes      []NoteSeen
	canaries   []CanarySeen
	unmeasured int
	sampled    bool
	// Files each count is made of, for the findings.
	examples map[string][]string
	mismatch string
}

func (a *analysis) example(rule, p string) {
	if len(a.examples[rule]) < entry.MaxFindingFiles {
		a.examples[rule] = append(a.examples[rule], p)
	}
}

func (a *analysis) run(ctx context.Context) error {
	a.examples = map[string][]string{}
	changes := diff(a.in.Prev.Manifest, a.in.Cur.Manifest)
	var deleted []string
	for _, c := range changes {
		switch c.kind {
		case "added":
			a.stats.Added++
			a.stats.BytesChanged += c.new.Size
		case "modified":
			a.stats.Modified++
			a.stats.BytesChanged += c.new.Size
		case "deleted":
			a.stats.Deleted++
			deleted = append(deleted, c.path)
		case "moved":
			a.stats.Moved++
		}
	}
	a.stats.Changed = a.stats.Added + a.stats.Modified + a.stats.Deleted

	// Added files that are a deleted file under a new or extra extension, paired
	// once each, in order.
	st := indexStems(deleted)
	paired := map[string]string{}
	used := map[string]bool{}
	for _, c := range changes {
		if c.kind != "added" {
			continue
		}
		if from, ok := st.renamedFrom(c.path); ok && !used[from] {
			paired[c.path], used[from] = from, true
		}
	}
	before := files(a.in.Prev.Manifest)

	var todo []change
	for _, c := range changes {
		switch {
		case c.kind == "modified" && c.new.Size == 0 && c.old.Size > 0:
			a.stats.Zeroed++
			a.example("wipe", c.path)
		case c.kind == "modified" && !slices.Equal(c.old.Chunks, c.new.Chunks) && c.new.Size > 0:
			todo = append(todo, c)
		case c.kind == "added" && c.new.Size > 0:
			todo = append(todo, c)
		}
	}
	scale := 1.0
	if len(todo) > MaxMeasured {
		slices.SortFunc(todo, func(x, y change) int {
			hx, hy := sha256.Sum256([]byte(x.path)), sha256.Sum256([]byte(y.path))
			return strings.Compare(string(hx[:]), string(hy[:]))
		})
		scale = float64(len(todo)) / MaxMeasured
		todo = todo[:MaxMeasured]
		a.sampled = true
		slices.SortFunc(todo, func(x, y change) int { return strings.Compare(x.path, y.path) })
	}

	results := make([]Measured, len(todo))
	done := make([]bool, len(todo))
	errs := make([]error, len(todo))
	var wg sync.WaitGroup
	sem := make(chan struct{}, readers)
	for i, c := range todo {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			var old manifest.Entry
			if from, ok := paired[c.path]; ok {
				old = before[from]
			}
			m, err := a.measure(ctx, c, old, paired[c.path])
			if errors.Is(err, errBudget{}) {
				return
			}
			results[i], done[i], errs[i] = m, err == nil, err
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// A deleted file was replaced if a move took its place, or a copy under a new
	// or extra extension that is a plausible stand-in for it: a real compressed copy,
	// or one at least half its size. A token file in its place is not.
	replaced := map[string]bool{}
	for i, m := range results {
		if done[i] && m.From != "" && (m.Compressed || 2*m.Size >= m.OldSize) {
			replaced[m.From] = true
		}
	}
	lostFiles := map[string]bool{}
	for _, d := range deleted {
		if !replaced[d] {
			a.stats.Unreplaced++
			lostFiles[path.Dir(d)] = true
		}
	}
	var became, rewrote, renamed, newRandom, zeroed, partial, formatLost int
	for i, m := range results {
		if !done[i] {
			a.unmeasured++
			continue
		}
		a.stats.Measured++
		a.measured = append(a.measured, m)
		if m.FormatLost {
			formatLost++
			a.example("format-lost", m.Path)
		}
		switch {
		case m.Partial:
			partial++
			a.example("partial", m.Path)
		case m.Zeroed:
			zeroed++
			a.example("wipe", m.Path)
		case m.Kind == "modified" && m.Random && !m.WasRandom:
			became++
			a.example("encrypt-in-place", m.Path)
		case m.Kind == "modified" && m.Random && m.WasRandom:
			rewrote++
			a.example("rewrite-random", m.Path)
		case m.Kind == "added" && m.From != "" && m.Random && !m.WasRandom:
			renamed++
			a.example("encrypt-and-rename", m.Path)
		case m.Kind == "added" && m.From != "" && m.Random && m.WasRandom:
			rewrote++
			a.example("rewrite-random", m.Path)
		case m.Kind == "added" && m.From == "" && m.Random && lostFiles[path.Dir(m.Path)]:
			newRandom++
			a.example("delete-and-write", m.Path)
		}
	}
	up := func(n int) int { return int(math.Round(float64(n) * scale)) }
	a.stats.BecameRandom, a.stats.RenamedRandom, a.stats.NewRandom = up(became), up(renamed), up(newRandom)
	a.stats.RewroteRandom, a.stats.FormatLost = up(rewrote), up(formatLost)
	a.stats.Zeroed += up(zeroed)
	a.stats.Partial = up(partial)
	a.stats.Measured = len(a.measured)
	if err := a.findNotes(ctx, changes); err != nil {
		return err
	}
	a.checkCanaries()
	a.checkReport()
	return nil
}

// measure measures one changed file: the first chunk of its new contents that is
// new, against the old contents at the same place.
func (a *analysis) measure(ctx context.Context, c change, pairedOld manifest.Entry, pairedFrom string) (Measured, error) {
	m := Measured{Path: c.path, Kind: c.kind, Size: c.new.Size}
	if c.kind == "modified" {
		m.OldSize = c.old.Size
		oldSet := set(c.old.Chunks)
		newSet := set(c.new.Chunks)
		at := slices.IndexFunc(c.new.Chunks, func(h chunk.Hash) bool { return !oldSet[h] })
		if at < 0 {
			return m, nil
		}
		m.Chunk = c.new.Chunks[at]
		ns, err := a.s.measure(ctx, m.Chunk)
		if err != nil {
			return m, err
		}
		oldAt := -1
		if at < len(c.old.Chunks) && !newSet[c.old.Chunks[at]] {
			oldAt = at
		} else if i := slices.IndexFunc(c.old.Chunks, func(h chunk.Hash) bool { return !newSet[h] }); i >= 0 {
			oldAt = i
		} else if len(c.old.Chunks) > 0 {
			oldAt = 0
		}
		var os sample
		if oldAt >= 0 {
			if os, err = a.s.measure(ctx, c.old.Chunks[oldAt]); err != nil {
				return m, err
			}
		}
		kept := slices.ContainsFunc(c.new.Chunks, func(h chunk.Hash) bool { return oldSet[h] })
		m.Entropy, m.OldEntropy, m.Random, m.WasRandom, m.Compressed = round(ns.Entropy), round(os.Entropy), ns.Random, os.Random, ns.Compressed
		m.Zeroed, m.Zero = ns.Zero && !os.Zero, ns.Zero
		m.Partial = len(c.new.Chunks) >= 2 && kept && ns.Random && !os.Random
		if at == 0 && oldAt == 0 {
			m.Format, m.OldFormat = ns.Format, os.Format
			m.FormatLost = os.Random && os.Format != "" && measure.Family(ns.Format) != measure.Family(os.Format)
		}
		if m.Program, err = a.program(ctx, c.new.Chunks, c.old.Chunks); err != nil {
			return m, err
		}
		return m, nil
	}
	// Added.
	m.Chunk = c.new.Chunks[0]
	ns, err := a.s.measure(ctx, m.Chunk)
	if err != nil {
		return m, err
	}
	m.Entropy, m.Random, m.Compressed, m.Zero, m.Format = round(ns.Entropy), ns.Random, ns.Compressed, ns.Zero, ns.Format
	m.Program = measure.Program(ns.Format)
	if pairedFrom != "" {
		m.From, m.OldSize = pairedFrom, pairedOld.Size
		if len(pairedOld.Chunks) > 0 {
			os, err := a.s.measure(ctx, pairedOld.Chunks[0])
			if err != nil {
				return m, err
			}
			m.OldEntropy, m.WasRandom = round(os.Entropy), os.Random
			m.Format, m.OldFormat = ns.Format, os.Format
			m.FormatLost = os.Random && os.Format != "" && measure.Family(ns.Format) != measure.Family(os.Format)
		}
	}
	return m, nil
}

// program says whether either first chunk starts as a file that runs.
func (a *analysis) program(ctx context.Context, files ...[]chunk.Hash) (bool, error) {
	for _, hs := range files {
		if len(hs) == 0 {
			continue
		}
		s, err := a.s.measure(ctx, hs[0])
		if err != nil {
			return false, err
		}
		if measure.Program(s.Format) {
			return true, nil
		}
	}
	return false, nil
}

func set(hs []chunk.Hash) map[chunk.Hash]bool {
	out := make(map[chunk.Hash]bool, len(hs))
	for _, h := range hs {
		out[h] = true
	}
	return out
}

func round(x float64) float64 { return math.Round(x*1000) / 1000 }

// findNotes looks for the same small file added in several directories, and
// reads what it says.
func (a *analysis) findNotes(ctx context.Context, changes []change) error {
	type group struct {
		h     chunk.Hash
		paths []string
		dirs  map[string]bool
	}
	groups := map[chunk.Hash]*group{}
	for _, c := range changes {
		if c.kind != "added" || len(c.new.Chunks) != 1 || c.new.Size > measure.Sample {
			continue
		}
		h := c.new.Chunks[0]
		g := groups[h]
		if g == nil {
			g = &group{h: h, dirs: map[string]bool{}}
			groups[h] = g
		}
		g.paths = append(g.paths, c.path)
		g.dirs[path.Dir(c.path)] = true
	}
	var many, alone []*group
	for _, g := range groups {
		if len(g.dirs) >= 3 {
			many = append(many, g)
		} else {
			alone = append(alone, g)
		}
	}
	slices.SortFunc(many, func(x, y *group) int {
		return cmp.Or(cmp.Compare(len(y.paths), len(x.paths)), strings.Compare(x.paths[0], y.paths[0]))
	})
	for _, g := range many[:min(len(many), 20)] {
		text, err := a.s.readText(ctx, g.h)
		if err != nil {
			return err
		}
		if !looksLikeNote(text) {
			continue
		}
		a.stats.Notes += len(g.paths)
		for _, p := range g.paths {
			a.example("note", p)
		}
		a.notes = append(a.notes, NoteSeen{Chunk: g.h, Paths: g.paths[:min(len(g.paths), entry.MaxFindingFiles)], Copies: len(g.paths), Excerpt: excerpt(text)})
	}
	slices.SortFunc(alone, func(x, y *group) int { return strings.Compare(x.paths[0], y.paths[0]) })
	for _, g := range alone[:min(len(alone), maxAlone)] {
		text, err := a.s.readText(ctx, g.h)
		if err != nil {
			return err
		}
		if s, o := noteWords(text); s >= 2 && s+o >= 4 {
			a.notes = append(a.notes, NoteSeen{Chunk: g.h, Paths: g.paths, Copies: len(g.paths), Excerpt: excerpt(text), Alone: true})
		}
	}
	return nil
}

// maxAlone is how many small files added in one place a snapshot's analysis
// reads for a note.
const maxAlone = 50

// excerpt is the start of a note, as plain printable text: the note is the
// attacker's, and whoever reads the excerpt reads it as data.
func excerpt(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

// checkCanaries looks at every canary where it was planted.
func (a *analysis) checkCanaries() {
	if len(a.in.Canaries) == 0 {
		return
	}
	byChunk := map[chunk.Hash]string{}
	for p, e := range a.cur {
		if len(e.Chunks) == 1 {
			if old, ok := byChunk[e.Chunks[0]]; !ok || p < old {
				byChunk[e.Chunks[0]] = p
			}
		}
	}
	for _, c := range a.in.Canaries {
		e, ok := a.cur[c.Path]
		var seen CanarySeen
		switch {
		case ok && len(e.Chunks) == 1 && e.Chunks[0] == c.Hash && e.Size == c.Size:
			continue
		case ok:
			seen = CanarySeen{Path: c.Path, What: "changed"}
		default:
			if now, moved := byChunk[c.Hash]; moved {
				seen = CanarySeen{Path: c.Path, What: "moved", Now: now}
			} else {
				seen = CanarySeen{Path: c.Path, What: "gone"}
			}
		}
		a.stats.Canaries++
		a.example("canary", c.Path)
		a.canaries = append(a.canaries, seen)
	}
}

// checkReport holds the agent's report against what ARK holds, when both count
// against the same snapshot.
func (a *analysis) checkReport() {
	r := a.in.Report
	if r == nil || r.First || r.Previous != a.in.Prev.ID || r.Snapshot != a.in.Cur.ID {
		return
	}
	s := a.stats
	var off []string
	for _, x := range []struct {
		what      string
		said, saw int
	}{{"added", r.Added, s.Added}, {"modified", r.Modified, s.Modified}, {"deleted", r.Deleted, s.Deleted}, {"moved", r.Renamed, s.Moved}} {
		if x.said != x.saw {
			off = append(off, fmt.Sprintf("%d %s, ARK shows %d", x.said, x.what, x.saw))
		}
	}
	if saw := s.BecameRandom + s.Partial; saw >= 5 && r.BecameRandom*4 < saw {
		off = append(off, fmt.Sprintf("%d turned random, ARK shows %d", r.BecameRandom, saw))
	}
	if len(off) > 0 {
		a.mismatch = "the agent's report says " + strings.Join(off, "; ")
	}
}
