package analyze

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/cluster"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/snapshot"
)

var ctx = context.Background()

// store is chunks in memory, standing in for ARK.
type store struct{ m map[chunk.Hash][]byte }

func (s *store) Get(ctx context.Context, h chunk.Hash) ([]byte, error) {
	b, ok := s.m[h]
	if !ok {
		return nil, fmt.Errorf("no chunk %s", h)
	}
	return b, nil
}

// world is an asset's snapshots, analyzed one after another as the control plane
// would.
type world struct {
	t        *testing.T
	asset    asset.Asset
	st       *store
	files    map[string][]byte
	prev     *Snapshot
	at       time.Time
	history  []entry.Verdict
	canaries []canary.Planted
	cache    *Cache
	report   func(prev, cur Snapshot) *snapshot.Report
	// get is what the analysis reads chunks from; the store, unless a test says.
	get Chunks
	// chunked remembers each file's entry while its contents are the same slice:
	// the tests give a file new contents by giving it a new slice, never by
	// writing into the old one.
	chunked map[string]chunkedFile
}

type chunkedFile struct {
	data  *byte
	size  int
	entry manifest.Entry
}

func newWorld(t *testing.T, files map[string][]byte) *world {
	a := asset.Asset{Name: "docs", Host: "laptop", Path: "/home/v/docs"}.WithDefaults()
	return &world{t: t, asset: a, st: &store{m: map[chunk.Hash][]byte{}}, files: files,
		at: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), cache: NewCache(0)}
}

// snap makes the current files a snapshot, analyzes it, and keeps its verdict.
func (w *world) snap() (entry.Verdict, Evidence) {
	w.t.Helper()
	var entries []manifest.Entry
	if w.chunked == nil {
		w.chunked = map[string]chunkedFile{}
	}
	for _, p := range slices.Sorted(maps.Keys(w.files)) {
		b := w.files[p]
		if c, ok := w.chunked[p]; ok && c.data == unsafe.SliceData(b) && c.size == len(b) {
			entries = append(entries, c.entry)
			continue
		}
		e := manifest.Entry{Path: p, Kind: manifest.File, Mode: 0o644, Size: int64(len(b))}
		chunk.Split(bytes.NewReader(b), func(c []byte) error {
			h := chunk.Sum(c)
			w.st.m[h] = bytes.Clone(c)
			e.Chunks = append(e.Chunks, h)
			return nil
		})
		w.chunked[p] = chunkedFile{data: unsafe.SliceData(b), size: len(b), entry: e}
		entries = append(entries, e)
	}
	raw, err := manifest.Encode(manifest.Manifest{Entries: cluster.WithDirs(entries)})
	if err != nil {
		w.t.Fatal(err)
	}
	m, _ := manifest.Decode(raw)
	cur := Snapshot{ID: chunk.Sum(raw), At: w.at, Manifest: m}
	get := w.get
	if get == nil {
		get = w.st
	}
	in := Input{Asset: w.asset, Prev: w.prev, Cur: cur, Chunks: get, Cache: w.cache, Canaries: w.canaries, History: w.history}
	if w.report != nil && w.prev != nil {
		in.Report = w.report(*w.prev, cur)
	}
	v, ev, err := Analyze(ctx, in)
	if err != nil {
		w.t.Fatal(err)
	}
	w.history = append(w.history, v)
	w.prev = &cur
	w.at = w.at.Add(w.asset.Policy.Every.D())
	return v, ev
}

// work is a snapshot's worth of honest change, different each time by seed.
func (w *world) work(seed int) {
	r := rand.New(rand.NewPCG(uint64(seed), 7))
	docs := w.matching("docs/")
	for range 4 {
		p := docs[r.IntN(len(docs))]
		w.files[p] = append(bytes.Clone(w.files[p]), text(r.Uint64(), 300)...)
	}
	w.files[fmt.Sprintf("docs/new-%d.md", seed)] = text(uint64(seed), 2000)
	if photos := w.matching("photos/"); len(photos) > 0 {
		w.files[photos[r.IntN(len(photos))]] = random(uint64(seed), 120<<10)
	}
	if seed%3 == 0 {
		w.files[fmt.Sprintf("downloads/archive-%d.zip", seed)] = random(uint64(seed)+99, 300<<10)
	}
	if seed%4 == 1 && len(docs) > 30 {
		delete(w.files, docs[r.IntN(len(docs))])
	}
	if seed%5 == 2 {
		p := docs[r.IntN(len(docs))]
		if b, ok := w.files[p]; ok {
			delete(w.files, p)
			w.files["archive/"+strings.TrimPrefix(p, "docs/")] = b
		}
	}
}

// warm runs n snapshots of honest work, and expects every one clean.
func (w *world) warm(n int) {
	w.t.Helper()
	for i := range n {
		w.work(1000 + len(w.history) + i)
		if v, _ := w.snap(); v.Verdict != entry.Clean {
			w.t.Fatalf("honest work, snapshot %d: %s %d %+v", len(w.history), v.Verdict, v.Score, v.Findings)
		}
	}
}

func (w *world) matching(prefix string) []string {
	var out []string
	for _, p := range slices.Sorted(maps.Keys(w.files)) {
		if strings.HasPrefix(p, prefix) {
			out = append(out, p)
		}
	}
	return out
}

var wordList = strings.Fields(`the budget was approved by the board after the audit and the figures for the
	quarter were revised so that the margin holds and the plan for next year stays on track with the team`)

func text(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(wordList[r.IntN(len(wordList))])
		if r.IntN(12) == 0 {
			b.WriteString(".\n")
		} else {
			b.WriteByte(' ')
		}
	}
	return []byte(b.String()[:n])
}

func random(seed uint64, n int) []byte {
	var s [32]byte
	s[0], s[1] = byte(seed), byte(seed>>8)
	b := make([]byte, n)
	rand.NewChaCha8(s).Read(b)
	return b
}

// base is a home directory: documents, source, photos, archives and some large
// files of several chunks each.
func base() map[string][]byte {
	f := map[string][]byte{}
	for i := range 60 {
		f[fmt.Sprintf("docs/report-%02d.txt", i)] = text(uint64(i), 2000+i*300)
	}
	for i := range 30 {
		f[fmt.Sprintf("src/pkg%d/main.go", i)] = []byte(strings.Repeat(fmt.Sprintf("func f%d() int { return %d }\n", i, i), 80))
	}
	for i := range 12 {
		f[fmt.Sprintf("photos/img-%02d.jpg", i)] = random(uint64(500+i), 150<<10)
	}
	for i := range 6 {
		f[fmt.Sprintf("big/table-%d.db", i)] = text(uint64(900+i), 3<<20)
	}
	return f
}

func finding(v entry.Verdict, rule string) (entry.Finding, bool) {
	for _, f := range v.Findings {
		if f.Rule == rule {
			return f, true
		}
	}
	return entry.Finding{}, false
}

func want(t *testing.T, v entry.Verdict, verdict, rule string) {
	t.Helper()
	if v.Verdict != verdict {
		t.Fatalf("verdict %s (score %d), want %s: %+v %s", v.Verdict, v.Score, verdict, v.Findings, v.Note)
	}
	if rule != "" {
		if _, ok := finding(v, rule); !ok {
			t.Fatalf("no %s finding: %+v", rule, v.Findings)
		}
	}
}

func TestTheFirstSnapshotIsCleanAndTeachesNothing(t *testing.T) {
	w := newWorld(t, base())
	v, _ := w.snap()
	if v.Verdict != entry.Clean || v.Teaches || !v.Previous.IsZero() || v.Stats.Files != 108 || !strings.Contains(v.Note, "first") {
		t.Fatalf("%+v", v)
	}
}

// Honest work, snapshot after snapshot, is clean: edits, new documents, a photo saved
// again, archives downloaded, a file deleted, a file moved. The baseline is learned
// from it.
func TestHonestWorkIsClean(t *testing.T) {
	w := newWorld(t, base())
	w.snap()
	w.warm(20)
	last := w.history[len(w.history)-1]
	if last.Learning || !last.Teaches {
		t.Fatalf("after 20 snapshots: learning %v, teaches %v", last.Learning, last.Teaches)
	}
	if w.history[5].Learning != true || !strings.Contains(w.history[5].Note, "learning") {
		t.Errorf("snapshot 6 should be learning: %+v", w.history[5])
	}
	var moved, randomRewrites int
	for _, v := range w.history {
		moved += v.Stats.Moved
		randomRewrites += v.Stats.Modified
	}
	if moved == 0 || randomRewrites == 0 {
		t.Error("the honest work did not move or modify anything")
	}
}

func warmed(t *testing.T) *world {
	w := newWorld(t, base())
	w.snap()
	w.warm(Learn + 1)
	return w
}

func TestEncryptionInPlaceIsCaught(t *testing.T) {
	for name, enc := range map[string]func(seed uint64, b []byte) []byte{
		"raw ciphertext": func(seed uint64, b []byte) []byte { return random(seed, len(b)) },
		"ciphertext in base64": func(seed uint64, b []byte) []byte {
			return []byte(base64.StdEncoding.EncodeToString(random(seed, len(b)*3/4)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := warmed(t)
			for i, p := range w.matching("docs/report-")[:20] {
				w.files[p] = enc(uint64(i), w.files[p])
			}
			v, ev := w.snap()
			want(t, v, entry.Infected, "encrypt-in-place")
			f, _ := finding(v, "encrypt-in-place")
			if f.Count != 20 || len(f.Files) != 20 || !strings.HasPrefix(f.Files[0], "docs/report-") || v.Teaches {
				t.Errorf("%+v", f)
			}
			if len(ev.Files) < 20 || !ev.Files[0].Random || ev.Files[0].WasRandom {
				t.Errorf("evidence %+v", ev.Files[:min(2, len(ev.Files))])
			}
		})
	}
	// Photos saved again are random as they were: no finding.
	w := warmed(t)
	for i, p := range w.matching("photos/") {
		w.files[p] = random(uint64(7000+i), len(w.files[p]))
	}
	v, _ := w.snap()
	want(t, v, entry.Clean, "")
}

// Compressing files in place looks random and is not encryption: gzip of
// documents, the originals deleted, is clean. Ciphertext dressed as gzip is not.
func TestCompressionIsNotEncryption(t *testing.T) {
	gz := func(b []byte, level int) []byte {
		var w bytes.Buffer
		z, _ := gzip.NewWriterLevel(&w, level)
		z.Write(b)
		z.Close()
		return w.Bytes()
	}
	w := warmed(t)
	for _, p := range w.matching("docs/report-")[:40] {
		w.files[p+".gz"] = gz(w.files[p], gzip.BestCompression)
		delete(w.files, p)
	}
	v, ev := w.snap()
	want(t, v, entry.Clean, "")
	if !slices.ContainsFunc(ev.Files, func(m Measured) bool { return m.Compressed }) {
		t.Error("nothing measured as compressed")
	}
	w = warmed(t)
	for i, p := range w.matching("docs/report-")[:20] {
		w.files[p+".gz"] = gz(random(uint64(i), len(w.files[p])), gzip.NoCompression)
		delete(w.files, p)
	}
	v, _ = w.snap()
	want(t, v, entry.Infected, "encrypt-and-rename")
}

func TestEncryptionUnderANewNameIsCaught(t *testing.T) {
	for name, rename := range map[string]func(string) string{
		"an extra extension":  func(p string) string { return p + ".locked" },
		"a swapped extension": func(p string) string { return strings.TrimSuffix(p, ".txt") + ".crypt" },
	} {
		t.Run(name, func(t *testing.T) {
			w := warmed(t)
			for i, p := range w.matching("docs/report-")[:15] {
				w.files[rename(p)] = random(uint64(i), len(w.files[p]))
				delete(w.files, p)
			}
			v, _ := w.snap()
			want(t, v, entry.Infected, "encrypt-and-rename")
			if f, _ := finding(v, "encrypt-and-rename"); f.Count != 15 {
				t.Errorf("%+v", f)
			}
		})
	}
	// Files renamed as they are, and a text converted to another text format: no
	// finding.
	w := warmed(t)
	reports := w.matching("docs/report-")
	for _, p := range reports[:15] {
		w.files[p+".bak"] = w.files[p]
		delete(w.files, p)
	}
	for _, p := range reports[15:25] {
		w.files[strings.TrimSuffix(p, ".txt")+".md"] = append([]byte("# Report\n\n"), w.files[p]...)
		delete(w.files, p)
	}
	v, _ := w.snap()
	want(t, v, entry.Clean, "")
	if v.Stats.Moved != 15 {
		t.Errorf("moved %d", v.Stats.Moved)
	}
}

func TestDeletingAndWritingRandomFilesIsCaught(t *testing.T) {
	w := warmed(t)
	for i, p := range w.matching("docs/report-")[:40] {
		delete(w.files, p)
		w.files[fmt.Sprintf("docs/%x.bin", random(uint64(i), 8))] = random(uint64(100+i), 4000)
	}
	v, _ := w.snap()
	want(t, v, entry.Infected, "delete-and-write")
	// Deleting alone, and writing random files where nothing was deleted, are not.
	w = warmed(t)
	for _, p := range w.matching("docs/report-")[:40] {
		delete(w.files, p)
	}
	for i := range 40 {
		w.files[fmt.Sprintf("downloads/file-%d.zip", i)] = random(uint64(300+i), 4000)
	}
	v, _ = w.snap()
	if _, ok := finding(v, "delete-and-write"); ok {
		t.Errorf("deleting in one place and downloading in another: %+v", v.Findings)
	}
}

func TestWipingIsCaught(t *testing.T) {
	w := warmed(t)
	for i, p := range w.matching("docs/report-")[:12] {
		if i%2 == 0 {
			w.files[p] = make([]byte, len(w.files[p]))
		} else {
			w.files[p] = nil
		}
	}
	v, _ := w.snap()
	want(t, v, entry.Infected, "wipe")
	if f, _ := finding(v, "wipe"); f.Count != 12 {
		t.Errorf("%+v", f)
	}
	// A log emptied when it is rotated is not.
	w = warmed(t)
	w.files["docs/report-00.txt"] = nil
	v, _ = w.snap()
	want(t, v, entry.Clean, "")
}

func TestPartialEncryptionIsCaught(t *testing.T) {
	w := warmed(t)
	for i, p := range w.matching("big/")[:5] {
		b := bytes.Clone(w.files[p])
		copy(b, random(uint64(i), 1<<20))
		w.files[p] = b
	}
	v, ev := w.snap()
	want(t, v, entry.Infected, "partial")
	if !slices.ContainsFunc(ev.Files, func(m Measured) bool { return m.Partial }) {
		t.Error("no file measured as partly encrypted")
	}
	// Appending to large files is not.
	w = warmed(t)
	for i, p := range w.matching("big/") {
		w.files[p] = append(bytes.Clone(w.files[p]), text(uint64(50+i), 100<<10)...)
	}
	v, _ = w.snap()
	want(t, v, entry.Clean, "")
}

const ransomNote = `YOUR FILES HAVE BEEN ENCRYPTED!
All your documents, photos and databases are encrypted with a private key.
To recover your files you must pay 0.5 bitcoin to the wallet below.
Download Tor Browser and visit our site at xyzabc123.onion with your unique id.
Do not rename the files. Do not try to decrypt them yourself.`

func TestARansomNoteIsCaught(t *testing.T) {
	w := warmed(t)
	for _, d := range []string{"docs", "src/pkg1", "photos", "big", "."} {
		w.files[strings.TrimPrefix(d+"/HOW_TO_RECOVER.txt", "./")] = []byte(ransomNote)
	}
	v, ev := w.snap()
	want(t, v, entry.Infected, "note")
	if len(ev.Notes) != 1 || ev.Notes[0].Copies != 5 || !strings.Contains(ev.Notes[0].Excerpt, "ENCRYPTED") {
		t.Errorf("%+v", ev.Notes)
	}
	// A licence copied into several directories, and a README on restoring from a
	// backup, are not.
	w = warmed(t)
	for _, d := range []string{"docs", "src/pkg1", "src/pkg2", "big"} {
		w.files[d+"/LICENSE"] = []byte("Permission is hereby granted, free of charge, to any person obtaining a copy of this software.")
		w.files[d+"/README.md"] = []byte("How to restore your files from the backup: run restore, and recover what was lost. Your files are kept for 30 days.")
	}
	v, _ = w.snap()
	want(t, v, entry.Clean, "")
}

func TestACanaryTouchedIsInfectedEvenWhileLearning(t *testing.T) {
	baits := canary.Make(bytes.Repeat([]byte{1}, 32), "docs", 3)
	for what, touch := range map[string]func(w *world, p string){
		"changed": func(w *world, p string) { w.files[p] = random(1, len(w.files[p])) },
		"moved":   func(w *world, p string) { w.files["elsewhere/"+p] = w.files[p]; delete(w.files, p) },
		"gone":    func(w *world, p string) { delete(w.files, p) },
	} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t, base())
			for i, b := range baits {
				p := []string{"", "src/", "big/"}[i] + b.Name
				w.files[p] = b.Content
				w.canaries = append(w.canaries, canary.Planted{Path: p, Hash: b.Hash(), Size: int64(len(b.Content))})
			}
			w.snap()
			w.warm(2)
			touch(w, w.canaries[1].Path)
			v, ev := w.snap()
			want(t, v, entry.Infected, "canary")
			if !v.Learning || len(ev.Canaries) != 1 || ev.Canaries[0].What != what || v.Teaches {
				t.Errorf("%+v %+v", v, ev.Canaries)
			}
		})
	}
}

// An attack while the baseline is still learned is at worst suspect, unless a rule
// that needs no baseline sees it.
func TestWhileLearningOnlyTheRulesWithoutABaselineSayInfected(t *testing.T) {
	w := newWorld(t, base())
	w.snap()
	w.warm(3)
	for i, p := range w.matching("docs/report-")[:30] {
		w.files[p] = random(uint64(i), len(w.files[p]))
	}
	v, _ := w.snap()
	want(t, v, entry.Suspect, "encrypt-in-place")
	if !v.Learning || v.Score != infectedScore-1 {
		t.Errorf("%+v", v)
	}
	if v.Teaches {
		t.Log("a learning snapshot whose findings all need a baseline teaches it")
	}
}

// A slow attack, one file an hour, never fires on any one snapshot, and is caught
// over the day. The hours that led up to it do not teach the baseline.
func TestASlowBurnIsCaughtOverADay(t *testing.T) {
	w := warmed(t)
	docs := w.matching("docs/report-")
	var verdicts []string
	for i := range 24 {
		w.work(5000 + i)
		w.files[docs[i]] = random(uint64(i), len(w.files[docs[i]]))
		v, _ := w.snap()
		verdicts = append(verdicts, v.Verdict)
		if v.Verdict == entry.Infected {
			if _, ok := finding(v, "burn"); !ok {
				t.Fatalf("infected, but not by the burn: %+v", v.Findings)
			}
			if i < 10 {
				t.Fatalf("infected after %d files: too soon for a burn", i+1)
			}
			if taught := teachers(w.history); slices.ContainsFunc(taught, func(h entry.Verdict) bool { return h.Stats.BecameRandom > 0 }) {
				t.Error("a snapshot of the slow attack still teaches the baseline")
			}
			return
		}
	}
	t.Fatalf("one file an hour for a day was never called infected: %v", verdicts)
}

// Far more rewritten than ever: worth a look, never an attack on its own. Many
// files added is not.
func TestAMassChangeIsSuspect(t *testing.T) {
	f := base()
	for i := range 400 {
		f[fmt.Sprintf("notes/n%03d.txt", i)] = text(uint64(2000+i), 500)
	}
	w := newWorld(t, f)
	w.snap()
	w.warm(Learn + 1)
	for i, p := range w.matching("notes/") {
		w.files[p] = append(bytes.Clone(w.files[p]), text(uint64(i), 50)...)
	}
	v, _ := w.snap()
	want(t, v, entry.Suspect, "mass-change")
	for i := range 400 {
		w.files[fmt.Sprintf("added/n%03d.txt", i)] = text(uint64(7000+i), 500)
	}
	v, _ = w.snap()
	want(t, v, entry.Clean, "")
}

// The agent's report is a hint: when it does not match ARK, that is a finding.
func TestAReportThatDoesNotMatchARKIsAFinding(t *testing.T) {
	w := warmed(t)
	// An honest snapshot with a report that claims nothing changed.
	w.report = func(prev, cur Snapshot) *snapshot.Report {
		return &snapshot.Report{Snapshot: cur.ID, Previous: prev.ID}
	}
	w.work(77)
	v, _ := w.snap()
	want(t, v, entry.Suspect, "report")
	if f, _ := finding(v, "report"); !strings.Contains(f.Says, "ARK shows") {
		t.Errorf("%+v", f)
	}
	// A report on another pair of snapshots is not compared.
	w.report = func(prev, cur Snapshot) *snapshot.Report {
		return &snapshot.Report{Snapshot: cur.ID, Previous: chunk.Sum([]byte("another"))}
	}
	w.work(78)
	v, _ = w.snap()
	if _, ok := finding(v, "report"); ok {
		t.Error("a report on another pair of snapshots was compared")
	}
}

// Each asset is held to its own habits: a build that deletes and rewrites a
// hundred compressed files every time is normal there, and an attack elsewhere.
func TestEachAssetHasItsOwnBaseline(t *testing.T) {
	build := func(w *world, round int) {
		for _, p := range w.matching("out/") {
			delete(w.files, p)
		}
		for i := range 100 {
			w.files[fmt.Sprintf("out/obj-%d-%d.o.gz", round, i)] = random(uint64(round*1000+i), 2000)
		}
	}
	builder := newWorld(t, base())
	build(builder, 0)
	builder.snap()
	for i := range Learn + 2 {
		build(builder, i+1)
		if v, _ := builder.snap(); i >= Learn && v.Verdict != entry.Clean {
			t.Fatalf("the build server's own build, after learning: %s %+v", v.Verdict, v.Findings)
		}
	}
	other := warmed(t)
	other.files = maps.Clone(other.files)
	for i := range 100 {
		other.files[fmt.Sprintf("out/obj-0-%d.o.gz", i)] = random(uint64(i), 2000)
	}
	other.snap()
	for _, p := range other.matching("out/") {
		delete(other.files, p)
	}
	for i := range 100 {
		other.files[fmt.Sprintf("out/obj-1-%d.o.gz", i)] = random(uint64(500+i), 2000)
	}
	v, _ := other.snap()
	want(t, v, entry.Infected, "delete-and-write")
}

// The lines move with the sensitivity: the same burst is infected for an asset
// that is watched closely, and only suspect for one that is not.
func TestSensitivityMovesTheLines(t *testing.T) {
	got := map[asset.Sensitivity]string{}
	for _, s := range []asset.Sensitivity{asset.Low, asset.Normal, asset.High} {
		w := newWorld(t, base())
		w.asset.Policy.Sensitivity = s
		w.snap()
		w.warm(Learn + 1)
		for i, p := range w.matching("docs/report-")[:4] {
			w.files[p] = random(uint64(i), len(w.files[p]))
		}
		v, _ := w.snap()
		got[s] = v.Verdict
	}
	if got[asset.High] != entry.Infected || got[asset.Normal] != entry.Suspect || got[asset.Low] != entry.Suspect {
		t.Errorf("four files encrypted: %v", got)
	}
}

// A snapshot that fires a rule does not teach the baseline, so an attacker cannot
// raise the lines by going just below them; and kept up, it adds up to a burn.
func TestASuspectSnapshotDoesNotTeach(t *testing.T) {
	w := warmed(t)
	docs := w.matching("docs/report-")
	for round := range 5 {
		for i := range 3 {
			p := docs[round*3+i]
			w.files[p] = random(uint64(round*10+i), len(w.files[p]))
		}
		v, _ := w.snap()
		if v.Verdict == entry.Clean || v.Teaches {
			t.Fatalf("round %d: %s, teaches %v", round, v.Verdict, v.Teaches)
		}
		if f, _ := finding(v, "encrypt-in-place"); f.Line != 5 {
			t.Fatalf("round %d: the line moved to %v", round, f.Line)
		}
	}
	if last := w.history[len(w.history)-1]; last.Verdict != entry.Infected {
		t.Errorf("fifteen files in five hours: %s", last.Verdict)
	} else if _, ok := finding(last, "burn"); !ok {
		t.Errorf("%+v", last.Findings)
	}
}

// Past MaxMeasured changed files, a sample is measured and the counts scaled up.
func TestManyChangesAreSampled(t *testing.T) {
	f := base()
	for i := range 2500 {
		f[fmt.Sprintf("mail/m%04d.eml", i)] = text(uint64(3000+i), 400)
	}
	w := newWorld(t, f)
	w.snap()
	w.warm(Learn + 1)
	for i, p := range w.matching("mail/") {
		w.files[p] = random(uint64(i), 400)
	}
	v, ev := w.snap()
	want(t, v, entry.Infected, "encrypt-in-place")
	if !ev.Sampled || v.Stats.Measured != MaxMeasured || v.Stats.BecameRandom < 2200 || v.Stats.BecameRandom > 2800 || !strings.Contains(v.Note, "sample") {
		t.Errorf("measured %d, became random %d, note %q", v.Stats.Measured, v.Stats.BecameRandom, v.Note)
	}
}

// What an analysis may read is bounded; what it did not measure, it says.
func TestTheReadBudgetIsKept(t *testing.T) {
	old := MaxRead
	MaxRead = 1 << 20
	defer func() { MaxRead = old }()
	w := newWorld(t, base())
	w.cache = nil
	w.snap()
	for i, p := range w.matching("docs/report-") {
		w.files[p] = random(uint64(i), len(w.files[p]))
	}
	for i, p := range w.matching("big/") {
		w.files[p] = random(uint64(50+i), len(w.files[p]))
	}
	v, ev := w.snap()
	if ev.Unmeasured == 0 || !strings.Contains(v.Note, "not measured") {
		t.Fatalf("unmeasured %d, note %q", ev.Unmeasured, v.Note)
	}
}

// The old side of a change was the new side of the snapshot before, and is not
// read again.
func TestTheCacheSavesReadingTheOldSideAgain(t *testing.T) {
	w := warmed(t)
	w.files["cache/x.txt"] = text(1, 5000)
	w.snap()
	counting := &countingStore{store: w.st}
	w.get = counting
	w.files["cache/x.txt"] = text(2, 5000)
	w.snap()
	if counting.n != 1 {
		t.Errorf("%d chunks read for one changed file whose old side was measured before", counting.n)
	}
}

type countingStore struct {
	store *store
	n     int
}

func (c *countingStore) Get(ctx context.Context, h chunk.Hash) ([]byte, error) {
	c.n++
	return c.store.Get(ctx, h)
}

// Photos encrypted where they are look, file by file, like photos saved again:
// random before and after. All of them at once is an attack; a few is not.
func TestRandomFilesRewrittenAtOnceAreCaught(t *testing.T) {
	f := base()
	for i := range 80 {
		f[fmt.Sprintf("library/img-%03d.bin", i)] = random(uint64(9000+i), 60<<10)
	}
	w := newWorld(t, f)
	w.snap()
	w.warm(Learn + 1)
	for i, p := range w.matching("library/")[:15] {
		w.files[p] = random(uint64(100+i), 60<<10)
	}
	v, _ := w.snap()
	want(t, v, entry.Clean, "")
	for i, p := range w.matching("library/") {
		w.files[p] = random(uint64(200+i), 60<<10)
	}
	v, _ = w.snap()
	want(t, v, entry.Infected, "rewrite-random")
}

// A file replaced by its compressed copy, or by a copy its size, is not a file
// lost; new random files beside it are not written over a loss.
func TestFilesReplacedAreNotLost(t *testing.T) {
	w := warmed(t)
	for i, p := range w.matching("photos/") {
		w.files[p+".gz"] = random(uint64(4000+i), len(w.files[p]))
		delete(w.files, p)
	}
	for i := range 12 {
		w.files[fmt.Sprintf("photos/new-%02d.jpg", i)] = random(uint64(4100+i), 50<<10)
	}
	v, _ := w.snap()
	if _, ok := finding(v, "delete-and-write"); ok || v.Stats.Unreplaced != 0 {
		t.Fatalf("%+v %+v", v.Stats, v.Findings)
	}
}

// A token file left where each one was, and the ciphertext written under random
// names beside them: the deletions are not replaced, and it is delete-and-write.
func TestTokenStandInsDoNotHideALoss(t *testing.T) {
	w := warmed(t)
	for i, p := range w.matching("docs/report-")[:40] {
		w.files[p+".gz"] = []byte("x")
		w.files[fmt.Sprintf("docs/%x.dat", random(uint64(i), 8))] = random(uint64(900+i), len(w.files[p]))
		delete(w.files, p)
	}
	v, _ := w.snap()
	want(t, v, entry.Infected, "delete-and-write")
	if v.Stats.Unreplaced != 40 {
		t.Errorf("unreplaced %d", v.Stats.Unreplaced)
	}
}

// Random files renamed and encrypted are rewritten random files, as encrypted where
// they lay would be.
func TestRandomFilesRenamedAndEncryptedCount(t *testing.T) {
	f := base()
	for i := range 60 {
		f[fmt.Sprintf("vault/blob-%02d.bin", i)] = random(uint64(8000+i), 30<<10)
	}
	w := newWorld(t, f)
	w.snap()
	w.warm(Learn + 1)
	for i, p := range w.matching("vault/") {
		w.files[p+".locked"] = random(uint64(8100+i), 30<<10)
		delete(w.files, p)
	}
	v, _ := w.snap()
	want(t, v, entry.Infected, "rewrite-random")
}

// A photo encrypted keeps nothing of what makes it a photo: it no longer starts as
// one. A photo saved again does.
func TestPhotosThatLoseTheirFormatAreCaught(t *testing.T) {
	jpeg := func(seed uint64, n int) []byte {
		b := random(seed, n)
		copy(b, []byte{0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 'J', 'F', 'I', 'F'})
		return b
	}
	f := base()
	for i := range 30 {
		f[fmt.Sprintf("album/img-%02d.jpg", i)] = jpeg(uint64(7700+i), 50<<10)
	}
	w := newWorld(t, maps.Clone(f))
	w.snap()
	w.warm(Learn + 1)
	for i, p := range w.matching("album/")[:10] {
		w.files[p] = jpeg(uint64(7800+i), 50<<10)
	}
	v, _ := w.snap()
	want(t, v, entry.Clean, "")
	for i, p := range w.matching("album/")[:6] {
		w.files[p] = random(uint64(7900+i), 50<<10)
	}
	v, ev := w.snap()
	want(t, v, entry.Infected, "format-lost")
	if !slices.ContainsFunc(ev.Files, func(m Measured) bool { return m.FormatLost && m.OldFormat == "jpeg" }) {
		t.Error("no file measured as having lost its format")
	}
	// Encrypted photos behind a zip's signature have lost theirs.
	w = newWorld(t, maps.Clone(f))
	w.snap()
	w.warm(Learn + 1)
	for i, p := range w.matching("album/")[:6] {
		b := random(uint64(7500+i), 40<<10)
		copy(b, []byte("PK\x03\x04\x14\x00"))
		w.files[p] = b
	}
	v, _ = w.snap()
	want(t, v, entry.Infected, "format-lost")
	// Photos converted to another kind of photo are not lost.
	w = newWorld(t, maps.Clone(f))
	w.snap()
	w.warm(Learn + 1)
	for i, p := range w.matching("album/")[:10] {
		b := random(uint64(7600+i), 40<<10)
		copy(b, []byte("RIFF\x00\x00\x00\x00WEBPVP8 "))
		w.files[p] = b
	}
	v, _ = w.snap()
	want(t, v, entry.Clean, "")
}

// A slow attack on photos, two a snapshot, is a burn of lost formats.
func TestASlowAttackOnPhotosBurns(t *testing.T) {
	jpeg := func(seed uint64, n int) []byte {
		b := random(seed, n)
		copy(b, []byte{0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 'J', 'F', 'I', 'F'})
		return b
	}
	f := base()
	for i := range 60 {
		f[fmt.Sprintf("album/img-%02d.jpg", i)] = jpeg(uint64(6700+i), 40<<10)
	}
	w := newWorld(t, f)
	w.snap()
	w.warm(Learn + 1)
	album := w.matching("album/")
	for k := range 12 {
		for i := range 2 {
			w.files[album[2*k+i]] = random(uint64(6800+2*k+i), 40<<10)
		}
		if v, _ := w.snap(); v.Verdict == entry.Infected {
			return
		}
	}
	t.Fatal("two photos an hour for twelve hours never called infected")
}

// A binary changed past its first chunk is still measured as a program, as is
// one added; the chunk sampled is the one that changed.
func TestAProgramIsMeasuredByItsFirstChunk(t *testing.T) {
	w := warmed(t)
	bin := append([]byte("\x7fELF\x02\x01\x01"), text(7, 3<<20)...)
	w.files["bin/tool"] = bin
	w.files["bin/new"] = append([]byte("#!/bin/sh\n"), text(8, 200)...)
	w.snap()
	w.files["bin/tool"] = append(bytes.Clone(bin), text(9, 300<<10)...)
	w.files["bin/added"] = append([]byte("#!/bin/sh\n"), text(10, 200)...)
	_, ev := w.snap()
	first := w.prev.Manifest.Entries[slices.IndexFunc(w.prev.Manifest.Entries, func(e manifest.Entry) bool { return e.Path == "bin/tool" })].Chunks[0]
	for _, path := range []string{"bin/tool", "bin/added"} {
		i := slices.IndexFunc(ev.Files, func(m Measured) bool { return m.Path == path })
		if i < 0 || !ev.Files[i].Program {
			t.Errorf("%s is not measured as a program: %+v", path, ev.Files)
		} else if path == "bin/tool" && ev.Files[i].Chunk == first {
			t.Error("the chunk sampled is the first, which did not change")
		}
	}
}

// A note dropped in one place is not counted, but it is kept: a plan leaves it
// out. A person's text with a word or two of a note's is not.
func TestANoteAloneIsKeptNotCounted(t *testing.T) {
	w := warmed(t)
	w.files["README_DECRYPT.txt"] = []byte("Your files are encrypted. To decrypt them, send 0.1 bitcoin to the wallet below and contact us with your unique id.\n")
	w.files["docs/crypto-article.txt"] = []byte("The bitcoin price fell again this week, and wallet makers say little.\n")
	v, ev := w.snap()
	if v.Stats.Notes != 0 || v.Verdict != entry.Clean {
		t.Errorf("a note alone counted: %+v", v)
	}
	if len(ev.Notes) != 1 || !ev.Notes[0].Alone || ev.Notes[0].Paths[0] != "README_DECRYPT.txt" {
		t.Errorf("%+v", ev.Notes)
	}
}
