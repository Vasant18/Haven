// Package plan finds where an incident began and the newest snapshot from before
// it that can be trusted, and plans a recovery: that snapshot as the base, and
// every later version of a file that the evidence shows to be honest laid over
// it, so that the work done since is not thrown away with the attack.
//
// It decides from the ledger's verdicts and the analyzer's measurements, and from
// nothing a model says: the plan is code's, and says why for every file.
package plan

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/measure"
)

// Snapshot is one snapshot of the asset, as the ledger and ARK have it.
type Snapshot struct {
	ID       chunk.Hash
	At       time.Time
	Manifest manifest.Manifest
	Verdict  entry.Verdict
	// Evidence is what the analyzer measured; nil if it was not kept.
	Evidence *analyze.Evidence
}

// Options say how far apart alarms may be and still be one incident.
type Options struct {
	Margin asset.Margin
	// Quiet is the longest stretch of clean snapshots inside one incident (0: a
	// day). An attacker who pauses for less is still the same attack.
	Quiet time.Duration
	// LookBack is how far before an incident's first alarm its onset may be put,
	// when the alarm is the burn's (0: a day, the burn's window).
	LookBack time.Duration
}

func (o Options) quiet() time.Duration    { return cmp(o.Quiet, 24*time.Hour) }
func (o Options) lookBack() time.Duration { return cmp(o.LookBack, 24*time.Hour) }

func cmp(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

// Incident is where an attack began and what can be trusted before it. Indexes
// are into the snapshots it was found in.
type Incident struct {
	// First and Last are the first and the last verdict not clean.
	First, Last int
	// Onset is the first snapshot of the attack: First, or earlier when the burn
	// shows that what was counted began before the alarm.
	Onset int
	// CleanPoint is the newest snapshot judged clean at least the margin before the
	// onset; -1 if there is none.
	CleanPoint int
	Why        []string
}

// ErrNoIncident is snapshots that were all judged clean.
var ErrNoIncident = errors.New("plan: every snapshot was judged clean")

// burned is what a snapshot added to the burn.
func burned(s entry.Stats) int {
	return s.BecameRandom + s.RenamedRandom + s.Partial + s.Zeroed + s.FormatLost
}

// Find finds the latest incident in snaps, which are in the order they were
// recorded.
func Find(snaps []Snapshot, o Options) (Incident, error) {
	inc := Incident{First: -1, Last: -1, Onset: -1, CleanPoint: -1}
	for i := len(snaps) - 1; i >= 0; i-- {
		if snaps[i].Verdict.Verdict != entry.Clean {
			inc.Last = i
			break
		}
	}
	if inc.Last < 0 {
		return inc, ErrNoIncident
	}
	// Back from the last alarm, through any other alarm less than Quiet before the
	// one after it.
	inc.First = inc.Last
	for i := inc.Last - 1; i >= 0; i-- {
		if snaps[i].Verdict.Verdict == entry.Clean {
			continue
		}
		if snaps[inc.First].At.Sub(snaps[i].At) > o.quiet() {
			break
		}
		inc.First = i
	}
	inc.Onset = inc.First
	inc.Why = append(inc.Why, fmt.Sprintf("the first verdict not clean in the incident is snapshot %d (%s)", inc.First, snaps[inc.First].Verdict.Verdict))
	// What the burn counted may have begun before any one snapshot looked wrong:
	// the onset goes back to the first snapshot in the day before the alarm that
	// added to it.
	if firedBurn(snaps[inc.First].Verdict) || slices.ContainsFunc(snaps[inc.First:inc.Last+1], func(s Snapshot) bool { return firedBurn(s.Verdict) }) {
		for i := inc.First - 1; i >= 0 && snaps[inc.First].At.Sub(snaps[i].At) <= o.lookBack(); i-- {
			if burned(snaps[i].Verdict.Stats) > 0 {
				inc.Onset = i
			}
		}
		if inc.Onset < inc.First {
			inc.Why = append(inc.Why, fmt.Sprintf("the burn fired, and snapshot %d was the first in the day before the alarm to add to it", inc.Onset))
		}
	}
	// The clean point: the newest snapshot judged clean, at least the margin before
	// the onset, in snapshots and in time.
	for i := inc.Onset - max(1, o.Margin.Snapshots); i >= 0; i-- {
		if snaps[i].Verdict.Verdict != entry.Clean {
			continue
		}
		if o.Margin.Time > 0 && snaps[inc.Onset].At.Sub(snaps[i].At) < o.Margin.Time.D() {
			continue
		}
		inc.CleanPoint = i
		break
	}
	if inc.CleanPoint < 0 {
		inc.Why = append(inc.Why, "no snapshot judged clean is far enough before the onset")
	} else {
		inc.Why = append(inc.Why, fmt.Sprintf("the clean point is snapshot %d, the newest judged clean at least the margin (%d snapshots%s) before the onset", inc.CleanPoint, o.Margin.Snapshots, marginTime(o.Margin)))
	}
	return inc, nil
}

func marginTime(m asset.Margin) string {
	if m.Time == 0 {
		return ""
	}
	return ", " + m.Time.String()
}

func firedBurn(v entry.Verdict) bool {
	return slices.ContainsFunc(v.Findings, func(f entry.Finding) bool { return f.Rule == "burn" })
}

// Plan is a recovery: a tree to restore, made of the clean point and the honest
// versions after it, and what it costs.
type Plan struct {
	Base   chunk.Hash `json:"base"`   // the clean point
	Onset  chunk.Hash `json:"onset"`  // the first snapshot of the attack
	Newest chunk.Hash `json:"newest"` // the newest snapshot there is
	// Tree is the manifest of what will be restored, and ID its hash.
	Tree manifest.Manifest `json:"-"`
	ID   chunk.Hash        `json:"tree"`
	// WithReview is the tree with the files waiting for review taken too, and
	// ReviewID its hash: what is restored if a person says so.
	WithReview manifest.Manifest `json:"-"`
	ReviewID   chunk.Hash        `json:"tree_with_review"`
	// Items say, file by file, what the plan does where the tree differs from the
	// base or from the newest snapshot.
	Items []Item `json:"items"`
	Cost  Cost   `json:"cost"`
}

// Item is one file's part in the plan.
type Item struct {
	Path string `json:"path"`
	// Action is one of: later (a version after the base is taken), base (the base's
	// version is kept, a later one left out), restored (deleted at or after the
	// onset, and put back), deleted (deleted before the onset, and left so),
	// left-out (a file that came after the base, and no version of it is taken),
	// review (a later version the evidence cannot vouch for and that may well be
	// honest: a new photo or archive, or a program; taken only if a person says so).
	Action string `json:"action"`
	// From is the snapshot the version taken was first seen in.
	From chunk.Hash `json:"from,omitzero"`
	Why  string     `json:"why"`
}

// Cost is what the plan gives up, against the newest snapshot, and what it keeps
// that the plain clean point would not.
type Cost struct {
	Files int `json:"files"` // files the tree holds
	// Later: files taken in a version after the base. A restore of the plain clean
	// point would lose each of them.
	Later int `json:"later"`
	// Differ: files whose version in the tree is not the newest snapshot's, or that
	// the newest has and the tree does not; Bytes, the size of the newest versions.
	Differ int   `json:"differ"`
	Bytes  int64 `json:"bytes"`
	// Restored: files the attack deleted, put back.
	Restored int `json:"restored"`
	// Review: files waiting for a person.
	Review int `json:"review"`
}

type version struct {
	path  string
	at    int // the snapshot it was first seen in
	entry manifest.Entry
	gone  bool // the file was deleted
}

// Hybrid plans a recovery from the incident's clean point. canaries are put back
// from the base, whatever came after.
func Hybrid(snaps []Snapshot, inc Incident, canaries []canary.Planted) (Plan, error) {
	if inc.CleanPoint < 0 {
		return Plan{}, errors.New("plan: there is no clean point to recover from")
	}
	base := snaps[inc.CleanPoint]
	newest := snaps[len(snaps)-1]
	p := Plan{Base: base.ID, Onset: snaps[inc.Onset].ID, Newest: newest.ID}

	baseFiles := files(base.Manifest)
	j := judge{ix: indexOf(snaps), onset: inc.Onset, known: map[string]bool{}, vouched: map[chunk.Hash]bool{}, moved: map[int]map[string]bool{}}
	for _, e := range baseFiles {
		j.known[key(e.Chunks)] = true
		for _, h := range e.Chunks {
			j.vouched[h] = true
		}
	}
	// Every version of every file after the base, by snapshot.
	versions := map[string][]version{}
	byAt := make([][]version, len(snaps))
	prev := baseFiles
	for i := inc.CleanPoint + 1; i < len(snaps); i++ {
		cur := files(snaps[i].Manifest)
		for path, e := range cur {
			if o, ok := prev[path]; !ok || !slices.Equal(o.Chunks, e.Chunks) || o.Size != e.Size {
				byAt[i] = append(byAt[i], version{path: path, at: i, entry: e})
			}
		}
		for path, e := range prev {
			if _, ok := cur[path]; !ok {
				byAt[i] = append(byAt[i], version{path: path, at: i, entry: e, gone: true})
			}
		}
		prev = cur
	}
	j.programs = map[string]bool{}
	for path, e := range baseFiles {
		if e.Mode&0o111 != 0 {
			j.programs[path] = true
		}
	}
	for i := range byAt {
		for _, v := range byAt[i] {
			if m := j.ix.measured[i][v.path]; !v.gone && (v.entry.Mode&0o111 != 0 || m.Program || measure.Program(m.Format)) {
				j.programs[v.path] = true
			}
		}
	}
	isCanary := map[string]bool{}
	for _, c := range canaries {
		isCanary[c.Path] = true
	}
	// Forward through the snapshots, judging each version against the chunks
	// vouched for so far; in a snapshot, what was written before what was deleted,
	// so that a move is seen as one.
	st := map[string]*fileState{}
	for path, e := range baseFiles {
		st[path] = &fileState{prev: e, present: true, base: key(e.Chunks), last: key(e.Chunks), largest: e.Size}
	}
	for i := range byAt {
		slices.SortFunc(byAt[i], func(x, y version) int {
			if x.gone != y.gone {
				if x.gone {
					return 1
				}
				return -1
			}
			return strings.Compare(x.path, y.path)
		})
		for _, v := range byAt[i] {
			versions[v.path] = append(versions[v.path], v)
			if isCanary[v.path] {
				continue
			}
			s := st[v.path]
			if s == nil {
				s = &fileState{}
				st[v.path] = s
			}
			ok, reason := j.take(v, s)
			if ok {
				vv := v
				s.chosen = &vv
				if !v.gone {
					s.last, s.largest = key(v.entry.Chunks), max(s.largest, v.entry.Size)
					for _, h := range v.entry.Chunks {
						j.vouched[h] = true
					}
					if j.moved[i] == nil {
						j.moved[i] = map[string]bool{}
					}
					if len(v.entry.Chunks) > 0 {
						j.moved[i][key(v.entry.Chunks)] = true
					}
				}
			} else {
				s.why = reason
				s.damaged = s.damaged || !v.gone
			}
			// A deletion undone leaves the file there, to be restored.
			if ok || !v.gone {
				s.present = !v.gone
			}
			if !v.gone {
				s.prev = v.entry
			}
		}
	}

	tree := map[string]manifest.Entry{}
	for path, e := range baseFiles {
		tree[path] = e
	}
	reviewTree := map[string]manifest.Entry{}
	var paths []string
	for path := range versions {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		vs := versions[path]
		_, inBase := baseFiles[path]
		if isCanary[path] {
			if inBase {
				p.Items = append(p.Items, Item{Path: path, Action: "base", Why: "a canary: put back as it was planted"})
			}
			continue
		}
		chosen, why := st[path].chosen, st[path].why
		// The newest later version that is not taken, and could be honest, waits for
		// review: one from before the attack ruined the file, often.
		var review *version
		for k := len(vs) - 1; k >= 0; k-- {
			v := &vs[k]
			if chosen != nil && v.at <= chosen.at {
				break
			}
			if !v.gone && j.reviewable(*v) {
				review = v
				break
			}
		}
		if chosen != nil && !chosen.gone && j.program(path, *chosen) {
			review, chosen = chosen, nil
			if inBase {
				why = "a program or script, changed after the clean point"
			}
		}
		if review != nil {
			reviewTree[path] = review.entry
			p.Cost.Review++
			why := j.reviewWhy(path, *review)
			if last := vs[len(vs)-1]; last.gone && last.at >= inc.Onset {
				why += fmt.Sprintf("; deleted in snapshot %d, at or after the onset", last.at)
			}
			p.Items = append(p.Items, Item{Path: path, Action: "review", From: snaps[review.at].ID, Why: why})
			if !inBase {
				continue
			}
		}
		switch {
		case chosen != nil && chosen.gone && inBase:
			delete(tree, path)
			p.Items = append(p.Items, Item{Path: path, Action: "deleted", From: snaps[chosen.at].ID, Why: deletedWhy(inc, *chosen)})
		case chosen != nil && chosen.gone:
			// Came and went after the base: nothing to do.
		case chosen != nil:
			tree[path] = withMode(chosen.entry, baseFiles)
			p.Cost.Later++
			p.Items = append(p.Items, Item{Path: path, Action: "later", From: snaps[chosen.at].ID, Why: j.laterWhy(*chosen)})
		case inBase:
			action := "base"
			if vs[len(vs)-1].gone {
				action = "restored"
				p.Cost.Restored++
			}
			p.Items = append(p.Items, Item{Path: path, Action: action, Why: why})
		default:
			p.Items = append(p.Items, Item{Path: path, Action: "left-out", Why: why})
		}
	}
	var err error
	// Directories as the base had them: a mode set after it is not vouched for.
	dirs := map[string]manifest.Entry{}
	for _, e := range base.Manifest.Entries {
		if e.Kind == manifest.Dir {
			dirs[e.Path] = e
		}
	}
	if p.Tree, p.ID, err = encode(tree, dirs, base.Manifest); err != nil {
		return p, err
	}
	both := map[string]manifest.Entry{}
	for path, e := range tree {
		both[path] = e
	}
	for path, e := range reviewTree {
		both[path] = e
	}
	if p.WithReview, p.ReviewID, err = encode(both, dirs, base.Manifest); err != nil {
		return p, err
	}
	p.Cost.Files = len(tree)
	newFiles := files(newest.Manifest)
	for path, e := range newFiles {
		if t, ok := tree[path]; !ok || !slices.Equal(t.Chunks, e.Chunks) {
			p.Cost.Differ++
			p.Cost.Bytes += e.Size
		}
	}
	for path := range tree {
		if _, ok := newFiles[path]; !ok {
			p.Cost.Differ++
		}
	}
	return p, nil
}

// index is each snapshot's measurements by path, and every note's chunk.
type index struct {
	measured []map[string]analyze.Measured
	anyNote  map[chunk.Hash]bool // a note in any snapshot
}

func indexOf(snaps []Snapshot) index {
	ix := index{measured: make([]map[string]analyze.Measured, len(snaps)), anyNote: map[chunk.Hash]bool{}}
	for i, s := range snaps {
		ix.measured[i] = map[string]analyze.Measured{}
		if s.Evidence == nil {
			continue
		}
		for _, m := range s.Evidence.Files {
			ix.measured[i][m.Path] = m
		}
		for _, n := range s.Evidence.Notes {
			ix.anyNote[n.Chunk] = true
		}
	}
	return ix
}

// withMode gives a later version the mode its file had in the base, or, for a
// file the base did not have, its own without group or other write: a mode set
// after the clean point is not vouched for.
func withMode(e manifest.Entry, base map[string]manifest.Entry) manifest.Entry {
	if b, ok := base[e.Path]; ok {
		e.Mode = b.Mode
	} else {
		e.Mode &^= 0o022
	}
	return e
}

// encode is the manifest of tree's files, the directories they are in, and the
// directories the base had though they hold nothing, each with its mode from dirs.
func encode(tree, dirs map[string]manifest.Entry, base manifest.Manifest) (manifest.Manifest, chunk.Hash, error) {
	var entries []manifest.Entry
	have := map[string]bool{}
	for _, path := range slices.Sorted(maps.Keys(tree)) {
		entries = append(entries, tree[path])
		for d := path; strings.Contains(d, "/"); {
			d = d[:strings.LastIndexByte(d, '/')]
			have[d] = true
		}
	}
	for _, e := range base.Entries {
		if e.Kind == manifest.Dir {
			have[e.Path] = true
		}
	}
	for _, d := range slices.Sorted(maps.Keys(have)) {
		e, ok := dirs[d]
		if !ok {
			e = manifest.Entry{Path: d, Kind: manifest.Dir, Mode: 0o755}
		}
		entries = append(entries, e)
	}
	raw, err := manifest.Encode(manifest.Manifest{Entries: entries})
	if err != nil {
		return manifest.Manifest{}, chunk.Hash{}, err
	}
	m, err := manifest.Decode(raw)
	return m, chunk.Sum(raw), err
}

// scripts are names of files that run.
var scripts = []string{".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
	".wsf", ".wsh", ".hta", ".exe", ".dll", ".scr", ".com", ".msi", ".msc", ".cpl", ".sys", ".ocx", ".reg", ".scf", ".lnk",
	".so", ".dylib", ".app", ".command", ".py", ".pl", ".rb", ".php", ".jsp", ".asp", ".aspx", ".jar", ".war", ".apk",
	".deb", ".rpm", ".pkg", ".dmg", ".service", ".timer", ".desktop", ".plist"}

// autostart are places a program is run from without anyone running it.
var autostart = []string{".ssh/", "authorized_keys", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".login",
	"crontab", "cron.d/", "/cron/", "launchagents/", "launchdaemons/", "systemd/", "init.d/", "rc.local", "/startup/",
	"start menu/programs/startup", ".git/hooks/", ".config/autostart/"}

// program says whether a version is something that runs, or where things run
// from: by its name or place, its executable bit, or the signature any version of
// the file was measured with. Whatever its contents measure as, it is not taken
// without a person.
func (j *judge) program(path string, v version) bool {
	lower := strings.ToLower(path)
	if slices.ContainsFunc(scripts, func(ext string) bool { return strings.HasSuffix(lower, ext) }) ||
		slices.ContainsFunc(autostart, func(p string) bool { return strings.Contains("/"+lower, p) }) {
		return true
	}
	return j.programs[path]
}

// reviewable says whether a version that is not taken may be put to a person: one
// that is random but for nothing the evidence holds against it, and of a known
// kind, added as a new file (a photo imported, an archive downloaded), or a
// program.
func (j *judge) reviewable(v version) bool {
	m, ok := j.ix.measured[v.at][v.path]
	if !ok || flagged(m) != "" || m.Zero || j.note(v.entry.Chunks) {
		return false
	}
	if j.program(v.path, v) {
		return true
	}
	return m.Kind == "added" && m.From == "" && m.Random && m.Format != "" && !measure.Program(m.Format)
}

func (j *judge) reviewWhy(path string, v version) string {
	if j.program(path, v) {
		return fmt.Sprintf("a program or script, changed in snapshot %d: not taken without a person", v.at)
	}
	return fmt.Sprintf("a new %s, added in snapshot %d, random as its kind is: the evidence cannot vouch for it", j.ix.measured[v.at][v.path].Format, v.at)
}

// judge holds what the evidence vouches for, as the plan goes forward.
type judge struct {
	ix    index
	onset int
	known map[string]bool // whole contents the base held, anywhere
	// vouched: chunks the base held, or that a version taken holds.
	vouched map[chunk.Hash]bool
	// moved: contents written in a snapshot by a version taken there.
	moved map[int]map[string]bool
	// programs: files that were programs in the base or in any version after it.
	programs map[string]bool
}

// note says whether contents hold a chunk any snapshot's evidence found to be a
// ransom note: as a file of its own, or within another.
func (j *judge) note(hs []chunk.Hash) bool {
	return slices.ContainsFunc(hs, func(h chunk.Hash) bool { return j.ix.anyNote[h] })
}

// fileState is one file as the plan goes forward through its versions.
type fileState struct {
	chosen  *version
	why     string
	prev    manifest.Entry // the version before, taken or not
	present bool           // the file is there after the version before
	damaged bool           // a version of it was left out
	// base and last: the contents it had in the base and in the version last taken;
	// largest, the most it held in either.
	base, last string
	largest    int64
}

// take says whether a version can be taken, and if not, why. Every chunk of it
// must be vouched for: held by the base, held by a version taken before it, or the
// one chunk the analyzer measured, measured as not random with nothing wrong seen.
// Versions between the clean point and the onset are held to this too: the margin
// is there because an attack can begin before it is seen. Honest work on a file
// the attack wrote is not taken either: once a version of a file is left out, a
// later one is taken only if every chunk of it is vouched for without measuring,
// since what a person or a program adds to ciphertext measures as not random.
//
// What destroys contents need add none: a file truncated, emptied, or written over
// with another file's contents, or put back to an older version of itself, is made
// of chunks held before. A file that was there takes such a version only if it is
// the base's contents or the version last taken; and no version of half the size
// the file most held, or less, is taken.
//
// A deletion adds nothing of the attacker's: one before the onset stands, and one
// at or after it stands only as the other half of a move to contents taken.
func (j *judge) take(v version, s *fileState) (bool, string) {
	if v.gone {
		if v.at < j.onset || j.moved[v.at][key(v.entry.Chunks)] {
			return true, ""
		}
		return false, fmt.Sprintf("deleted in snapshot %d, at or after the onset", v.at)
	}
	hs := v.entry.Chunks
	if s.present && (key(hs) == s.base && s.base != "" || key(hs) == s.last && s.last != "") {
		return true, ""
	}
	if j.note(hs) {
		return false, fmt.Sprintf("holds a ransom note, in snapshot %d", v.at)
	}
	if s.present && 2*v.entry.Size <= s.largest {
		return false, fmt.Sprintf("%d bytes in snapshot %d, half or less of the %d it held", v.entry.Size, v.at, s.largest)
	}
	m, measured := j.ix.measured[v.at][v.path]
	if measured && m.Zero {
		return false, fmt.Sprintf("nothing but zeros in snapshot %d", v.at)
	}
	var unvouched []chunk.Hash
	for _, h := range hs {
		if !j.vouched[h] && !slices.Contains(unvouched, h) {
			unvouched = append(unvouched, h)
		}
	}
	switch {
	case len(unvouched) == 0 && s.present:
		return false, fmt.Sprintf("changed in snapshot %d to contents held elsewhere, adding nothing", v.at)
	case len(unvouched) == 0:
		return true, ""
	case s.damaged:
		return false, fmt.Sprintf("changed in snapshot %d, after an earlier version was left out", v.at)
	case !measured:
		return false, fmt.Sprintf("changed in snapshot %d, after the clean point, and not measured", v.at)
	case flagged(m) != "":
		return false, fmt.Sprintf("%s in snapshot %d", flagged(m), v.at)
	case m.Random:
		return false, fmt.Sprintf("random in snapshot %d, after the clean point", v.at)
	case len(unvouched) > 1 || unvouched[0] != m.Chunk:
		if slices.ContainsFunc(unvouched, func(h chunk.Hash) bool { return slices.Contains(s.prev.Chunks, h) }) {
			return false, fmt.Sprintf("changed in snapshot %d, keeping contents no snapshot vouches for", v.at)
		}
		return false, fmt.Sprintf("more than one new chunk in snapshot %d, and only one is measured", v.at)
	}
	return true, ""
}

// flagged is what the analyzer saw wrong in a file, if anything.
func flagged(m analyze.Measured) string {
	switch {
	case m.Partial:
		return "partly encrypted"
	case m.Zeroed:
		return "zeroed"
	case m.FormatLost:
		return "lost its format (" + m.OldFormat + ")"
	case m.Random && !m.WasRandom && (m.Kind == "modified" || m.From != ""):
		return "turned random"
	}
	return ""
}

func (j *judge) laterWhy(v version) string {
	if j.known[key(v.entry.Chunks)] {
		return fmt.Sprintf("contents the clean point held, seen here in snapshot %d", v.at)
	}
	return fmt.Sprintf("changed in snapshot %d, every chunk vouched for: measured as not random, nothing wrong seen, or held before", v.at)
}

func deletedWhy(inc Incident, v version) string {
	if v.at < inc.Onset {
		return "deleted before the onset"
	}
	return fmt.Sprintf("moved in snapshot %d to contents taken", v.at)
}

func files(m manifest.Manifest) map[string]manifest.Entry {
	out := map[string]manifest.Entry{}
	for _, e := range m.Entries {
		if e.Kind == manifest.File {
			out[e.Path] = e
		}
	}
	return out
}

func key(hs []chunk.Hash) string {
	var b strings.Builder
	for _, h := range hs {
		b.Write(h[:])
	}
	return b.String()
}
