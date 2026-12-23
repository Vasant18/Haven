package sim

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/plan"
)

// Options say how long a run is.
type Options struct {
	Seed uint64
	// Warm is how many snapshots of honest work come before the attack or the
	// noise (0: 24). Snapshot 0 is the first.
	Warm int
	// After is how many snapshots there are from its start on (0: 30).
	After int
	// Canaries is how many canaries are planted (0: 8).
	Canaries int
	// Sensitivity is the asset's (empty: normal).
	Sensitivity asset.Sensitivity
}

// Outcome is what one run saw.
type Outcome struct {
	Profile, Attack, Noise string
	Seed                   uint64
	Verdicts               []entry.Verdict
	// Start is the snapshot the attack or noise is first in.
	Start int
	// FirstSuspect and FirstInfected count snapshots from Start: 0 is Start. -1
	// is never.
	FirstSuspect, FirstInfected int
	// Onset is the first snapshot not clean, from Start; -1 is none, and a
	// negative one is before the attack began.
	Onset int
	// Targets are the files the attack meant to destroy; Damaged, how many it had
	// destroyed by the first infected verdict, or in all if there was none.
	Targets, Damaged int
	// Rules are what fired on the first infected verdict.
	Rules []string
	// Before the start: verdicts not clean while the baseline was learned, and
	// after.
	LearningAlarms, Alarms int

	// The recovery that would be planned after the run, for an attack.
	Planned bool
	// CleanPoint counts snapshots from Start, as the others do: -1 is the snapshot
	// just before the attack began.
	CleanPoint int
	// Tainted is how many files in the plan hold something the attack wrote.
	Tainted int
	// HonestAfter is how many files honest work changed (or deleted) after the
	// clean point; HonestKept, how many of those the plan has in their latest
	// honest version. Restoring the plain clean point would keep none.
	HonestAfter, HonestKept int
	// Destroyed is how many files the attack destroyed in all, and Recoverable how
	// many of those a snapshot before the attack held (a file made and destroyed in
	// the same hour never had a clean copy); Undone, how many of those the plan puts
	// back, or leaves deleted where honest work deleted them.
	Destroyed, Recoverable, Undone int
	// With the files waiting for review taken too.
	TaintedWithReview, HonestKeptWithReview, UndoneWithReview int
	// Cost is the plan's own account.
	Cost plan.Cost
}

// Run runs a profile, with an attack or a noise or neither, and judges every
// snapshot.
func Run(p Profile, a *Attack, n *Noise, o Options) (Outcome, error) {
	out, _, _, err := run(p, a, n, o)
	return out, err
}

func run(p Profile, a *Attack, n *Noise, o Options) (Outcome, *Tree, plan.Plan, error) {
	if o.Warm == 0 {
		o.Warm = 24
	}
	if o.After == 0 {
		o.After = 30
	}
	if o.Canaries == 0 {
		o.Canaries = 8
	}
	out := Outcome{Profile: p.Name, Seed: o.Seed, Start: o.Warm, FirstSuspect: -1, FirstInfected: -1, Onset: -1}
	if a != nil {
		out.Attack = a.Name
	}
	if n != nil {
		out.Noise = n.Name
	}
	r := rand.New(rand.NewPCG(o.Seed, 11))
	ra := rand.New(rand.NewPCG(o.Seed, 12))
	store := NewStore()
	t := NewTree(store)
	p.Build(t, o.Seed*1000)
	if n != nil && n.Before != nil {
		n.Before(t, r)
	}
	as := asset.Asset{Name: p.Name, Host: "sim", Path: "/sim/" + p.Name, Policy: asset.Policy{Every: asset.Duration(p.Every), Sensitivity: o.Sensitivity, Exclude: p.Exclude}}.WithDefaults()
	var secret [32]byte
	binary.LittleEndian.PutUint64(secret[:], o.Seed)
	planted := plant(t, as.Excluded, canary.Make(secret[:], p.Name, o.Canaries))

	cache := analyze.NewCache(0)
	var prev *analyze.Snapshot
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var targets []string
	destroyed := map[string]bool{}
	var snaps []plan.Snapshot
	for i := range o.Warm + o.After {
		if i > 0 {
			p.Step(t, r, i)
		}
		if i == o.Warm {
			if a != nil {
				for _, f := range t.Paths("") {
					if !as.Excluded(f) {
						targets = append(targets, f)
					}
				}
				out.Targets = len(targets)
			}
			if n != nil {
				n.Do(t, r)
			}
		}
		if a != nil && i >= o.Warm {
			t.Attacking = true
			for _, f := range a.Step(t, ra, i-o.Warm, targets) {
				destroyed[f] = true
			}
			t.Attacking = false
		}
		m, id, err := t.Manifest(as.Excluded)
		if err != nil {
			return out, nil, plan.Plan{}, err
		}
		cur := analyze.Snapshot{ID: id, At: at, Manifest: m}
		in := analyze.Input{Asset: as, Prev: prev, Cur: cur, Chunks: store, Cache: cache, History: out.Verdicts}
		if i > 0 {
			in.Canaries = planted
		}
		v, ev, err := analyze.Analyze(context.Background(), in)
		if err != nil {
			return out, nil, plan.Plan{}, err
		}
		out.Verdicts = append(out.Verdicts, v)
		snaps = append(snaps, plan.Snapshot{ID: id, At: cur.At, Manifest: m, Verdict: v, Evidence: &ev})
		prev, at = &cur, at.Add(p.Every)
		rel := i - o.Warm
		switch {
		case rel < 0 && v.Verdict != entry.Clean && v.Learning:
			out.LearningAlarms++
		case rel < 0 && v.Verdict != entry.Clean:
			out.Alarms++
		}
		if rel >= 0 && v.Verdict != entry.Clean && out.FirstSuspect < 0 {
			out.FirstSuspect = rel
		}
		if rel >= 0 && v.Verdict == entry.Infected && out.FirstInfected < 0 {
			out.FirstInfected = rel
			out.Damaged = len(destroyed)
			for _, f := range v.Findings {
				out.Rules = append(out.Rules, f.Rule)
			}
		}
	}
	if out.FirstInfected < 0 {
		out.Damaged = len(destroyed)
	}
	inc, err := plan.Find(snaps, plan.Options{Margin: as.Policy.Margin})
	if err == nil {
		out.Onset = inc.Onset - o.Warm
	}
	if a == nil || err != nil {
		return out, t, plan.Plan{}, nil
	}
	pl, err := plan.Hybrid(snaps, inc, planted)
	if err != nil {
		return out, t, pl, nil
	}
	out.Planned, out.CleanPoint, out.Cost = true, inc.CleanPoint-o.Warm, pl.Cost
	score := func(m manifest.Manifest) (map[string]string, int, int) {
		tree := map[string]string{}
		tainted, kept := 0, 0
		for _, e := range m.Entries {
			if e.Kind != manifest.File {
				continue
			}
			tree[e.Path] = Key(e.Chunks)
			if slices.ContainsFunc(e.Chunks, func(h chunk.Hash) bool { return t.Attack[h] }) {
				tainted++
			}
		}
		for path, v := range t.Honest {
			if v.At <= inc.CleanPoint {
				continue
			}
			if got, ok := tree[path]; v.Gone && !ok || !v.Gone && ok && got == v.Chunks {
				kept++
			}
		}
		return tree, tainted, kept
	}
	for _, v := range t.Honest {
		if v.At > inc.CleanPoint {
			out.HonestAfter++
		}
	}
	tree, tainted, kept := score(pl.Tree)
	out.Tainted, out.HonestKept = tainted, kept
	reviewTree, taintedR, keptR := score(pl.WithReview)
	out.TaintedWithReview, out.HonestKeptWithReview = taintedR, keptR
	out.Destroyed = len(destroyed)
	before := map[string]bool{}
	for _, e := range snaps[o.Warm-1].Manifest.Entries {
		before[e.Path] = true
	}
	undone := func(tree map[string]string, path string) bool {
		got, ok := tree[path]
		h, honest := t.Honest[path]
		return honest && h.Gone && !ok || ok && !taintedKey(got, t.Attack)
	}
	for path := range destroyed {
		if !before[path] {
			continue
		}
		out.Recoverable++
		if undone(tree, path) {
			out.Undone++
		}
		if undone(reviewTree, path) {
			out.UndoneWithReview++
		}
	}
	return out, t, pl, nil
}

// taintedKey says whether joined chunk hashes hold one the attack wrote.
func taintedKey(k string, attack map[chunk.Hash]bool) bool {
	for i := 0; i+32 <= len(k); i += 32 {
		var h chunk.Hash
		copy(h[:], k[i:i+32])
		if attack[h] {
			return true
		}
	}
	return false
}

// plant puts the baits in the tree as the agent does: in the directory and the
// directories just below it, by name, but hidden and excluded ones, round in turn.
func plant(t *Tree, excluded func(string) bool, baits []canary.Bait) []canary.Planted {
	dirs := map[string]bool{}
	for _, p := range t.Paths("") {
		if top, _, ok := strings.Cut(p, "/"); ok && !strings.HasPrefix(top, ".") && !excluded(top) {
			dirs[top] = true
		}
	}
	order := append([]string{"."}, slices.Sorted(func(yield func(string) bool) {
		for d := range dirs {
			if !yield(d) {
				return
			}
		}
	})...)
	var out []canary.Planted
	for i, b := range baits {
		p := path.Join(order[i%len(order)], b.Name)
		t.Set(p, b.Content)
		out = append(out, canary.Planted{Path: p, Hash: b.Hash(), Size: int64(len(b.Content))})
	}
	return out
}
