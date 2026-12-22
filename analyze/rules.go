package analyze

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/entry"
)

// A rule counts something in a snapshot's numbers and holds it against two lines:
// at the suspect line a snapshot is worth a person's look, at the infected line it
// is an attack. The lines are the asset's own usual count, from its clean history,
// times a factor, and never below a floor.
type rule struct {
	name  string
	count func(entry.Stats) int
	// The floors, which are also the lines while the baseline is learned.
	suspect, infected float64
	says              string
}

var rules = []rule{
	{"encrypt-in-place", func(s entry.Stats) int { return s.BecameRandom }, 2, 5,
		"%d files rewritten with contents that are random and were not"},
	{"encrypt-and-rename", func(s entry.Stats) int { return s.RenamedRandom }, 2, 4,
		"%d files replaced by a copy under a new or extra extension, random where they were not"},
	{"delete-and-write", func(s entry.Stats) int { return min(s.Unreplaced, s.NewRandom) }, 10, 25,
		"%d files deleted and as many random files written in the same directories"},
	{"wipe", func(s entry.Stats) int { return s.Zeroed }, 3, 10,
		"%d files emptied or filled with zeros"},
	{"partial", func(s entry.Stats) int { return s.Partial }, 2, 4,
		"%d large files with part of their contents turned random and the rest kept"},
	// A photo or an archive encrypted is as random as it was, but it no longer
	// starts as a photo or an archive.
	{"format-lost", func(s entry.Stats) int { return s.FormatLost }, 2, 5,
		"%d photos, archives or other files of a known kind no longer start as one"},
	// Encrypting what was random already (photos, archives) looks like nothing new
	// file by file; all of them rewritten at once does not.
	{"rewrite-random", func(s entry.Stats) int { return s.RewroteRandom }, 20, 50,
		"%d files that were random rewritten at once with other random contents"},
}

// factors are how far past its usual count a rule's suspect and infected lines are,
// by the asset's sensitivity, and how its floors are scaled.
var factors = map[asset.Sensitivity]struct{ suspect, infected, floor float64 }{
	asset.Low:    {2, 5, 2},
	asset.Normal: {1.5, 3, 1},
	asset.High:   {1.2, 2, 0.6},
}

// lines is a rule's suspect and infected line for this snapshot.
func lines(r rule, usual float64, learning bool, s asset.Sensitivity) (float64, float64) {
	f, ok := factors[s]
	if !ok {
		f = factors[asset.Normal]
	}
	sus, inf := math.Ceil(r.suspect*f.floor), math.Ceil(r.infected*f.floor)
	if learning {
		return sus, inf
	}
	return math.Max(sus, math.Ceil(f.suspect*usual)), math.Max(inf, math.Ceil(f.infected*usual))
}

// teachers are the verdicts the baseline is learned from: those that taught when
// they were made, but for any in the day before a verdict that was infected or
// where the burn fired. A slow attack is made of snapshots each clean on its own,
// and once it is seen, the day that led up to it teaches nothing.
func teachers(history []entry.Verdict) []entry.Verdict {
	var alarms []time.Time
	for _, h := range history {
		if h.Verdict == entry.Infected || slices.ContainsFunc(h.Findings, func(f entry.Finding) bool { return f.Rule == "burn" }) {
			alarms = append(alarms, h.At)
		}
	}
	var out []entry.Verdict
	for _, h := range history {
		if !h.Teaches {
			continue
		}
		near := slices.ContainsFunc(alarms, func(at time.Time) bool { return !h.At.After(at) && at.Sub(h.At) < 24*time.Hour })
		if !near {
			out = append(out, h)
		}
	}
	return out
}

// points is what a count is worth against its lines: nothing below the suspect
// line, 30 to 69 between the lines, and 70 to 100 past the infected line.
func points(count int, suspect, infected float64) int {
	c := float64(count)
	switch {
	case c < suspect:
		return 0
	case c < infected:
		return 30 + int(39*(c-suspect)/math.Max(1, infected-suspect))
	default:
		return 70 + int(math.Min(30, 30*(c/infected-1)))
	}
}

// judge scores the snapshot and gives the verdict.
func judge(v *entry.Verdict, in Input, a *analysis) {
	// Whether the baseline is still learned goes by what taught when it was judged;
	// what the baseline is made of leaves out the days that led up to an alarm.
	taught := 0
	for _, h := range in.History {
		if h.Teaches {
			taught++
		}
	}
	learning := taught < Learn
	teaching := teachers(in.History)
	if len(teaching) > window {
		teaching = teaching[len(teaching)-window:]
	}
	v.Learning = learning
	usual := func(count func(entry.Stats) int) float64 {
		m := 0
		for _, h := range teaching {
			m = max(m, count(h.Stats))
		}
		return float64(m)
	}
	sens := in.Asset.Policy.Sensitivity
	s := v.Stats
	relative, free := 0, 0
	add := func(f entry.Finding, baselineFree bool) {
		if f.Points == 0 {
			return
		}
		f.Files = a.examples[f.Rule]
		v.Findings = append(v.Findings, f)
		if baselineFree {
			free += f.Points
		} else {
			relative += f.Points
		}
	}

	if s.Canaries > 0 {
		add(entry.Finding{Rule: "canary", Points: 100, Count: s.Canaries,
			Says: fmt.Sprintf("%d of the canaries changed, moved or gone", s.Canaries)}, true)
	}
	if s.Notes > 0 {
		add(entry.Finding{Rule: "note", Points: 80, Count: s.Notes,
			Says: fmt.Sprintf("%d copies of a ransom note, in several directories", s.Notes)}, true)
	}
	if a.mismatch != "" {
		add(entry.Finding{Rule: "report", Points: 30, Says: a.mismatch}, true)
	}
	for _, r := range rules {
		n := r.count(s)
		sus, inf := lines(r, usual(r.count), learning, sens)
		add(entry.Finding{Rule: r.name, Points: points(n, sus, inf), Count: n, Line: inf, Says: fmt.Sprintf(r.says, n)}, false)
	}

	// Burn: what turned random over the last day, against what usually does.
	burnOf := func(st entry.Stats) int {
		return st.BecameRandom + st.RenamedRandom + st.Partial + st.Zeroed + st.FormatLost
	}
	day := burnOf(s)
	for _, h := range in.History {
		if !h.At.IsZero() && in.Cur.At.Sub(h.At) < 24*time.Hour && h.At.Before(in.Cur.At) {
			day += burnOf(h.Stats)
		}
	}
	// What usually turns random in a day, learned from snapshots older than the day
	// being judged, so that the day cannot teach its own line.
	perDay, older := 0.0, 0
	sum := 0
	for _, h := range teaching {
		if in.Cur.At.Sub(h.At) >= 24*time.Hour {
			sum += burnOf(h.Stats)
			older++
		}
	}
	if older > 0 {
		every := max(in.Asset.Policy.Every.D(), time.Minute)
		perDay = float64(sum) / float64(older) * float64(24*time.Hour) / float64(every)
	}
	burnS, burnI := 10.0, 20.0
	if !learning {
		burnS, burnI = math.Max(10, math.Ceil(2*perDay+5)), math.Max(20, math.Ceil(4*perDay+10))
	}
	add(entry.Finding{Rule: "burn", Points: points(day, burnS, burnI), Count: day, Line: burnI,
		Says: fmt.Sprintf("%d files turned random, lost their format, emptied or partly encrypted in the last day", day)}, false)

	// Far more rewritten or deleted than ever before: worth a look, never an attack
	// by itself. Files added destroy nothing, and do not count.
	destroyed := func(st entry.Stats) int { return st.Modified + st.Deleted }
	massLine := math.Max(200, 5*usual(destroyed))
	if learning {
		massLine = 200
	}
	if n := destroyed(s); float64(n) >= massLine {
		add(entry.Finding{Rule: "mass-change", Points: 40, Count: n, Line: massLine,
			Says: fmt.Sprintf("%d files rewritten or deleted, far more than usual", n)}, false)
	}

	if learning {
		relative = min(relative, infectedScore-1)
	}
	v.Score = min(100, relative+free)
	switch {
	case v.Score >= infectedScore:
		v.Verdict = entry.Infected
	case v.Score >= suspectScore:
		v.Verdict = entry.Suspect
	default:
		v.Verdict = entry.Clean
	}
	v.Teaches = v.Verdict == entry.Clean || learning && free == 0
	slices.SortStableFunc(v.Findings, func(x, y entry.Finding) int { return y.Points - x.Points })
	var notes []string
	if a.sampled {
		notes = append(notes, fmt.Sprintf("measured a sample of %d changed files, and scaled the counts up", a.stats.Measured))
	}
	if a.unmeasured > 0 {
		notes = append(notes, fmt.Sprintf("%d changed files not measured: the analysis read as much as it may", a.unmeasured))
	}
	if learning {
		notes = append(notes, fmt.Sprintf("learning the asset's baseline: %d of %d snapshots", taught, Learn))
	}
	for i, n := range notes {
		if i > 0 {
			v.Note += "; "
		}
		v.Note += n
	}
}
