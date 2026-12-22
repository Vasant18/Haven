package sim

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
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
}

// Run runs a profile, with an attack or a noise or neither, and judges every
// snapshot.
func Run(p Profile, a *Attack, n *Noise, o Options) (Outcome, error) {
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
			for _, f := range a.Step(t, ra, i-o.Warm, targets) {
				destroyed[f] = true
			}
		}
		m, id, err := t.Manifest(as.Excluded)
		if err != nil {
			return out, err
		}
		cur := analyze.Snapshot{ID: id, At: at, Manifest: m}
		in := analyze.Input{Asset: as, Prev: prev, Cur: cur, Chunks: store, Cache: cache, History: out.Verdicts}
		if i > 0 {
			in.Canaries = planted
		}
		v, _, err := analyze.Analyze(context.Background(), in)
		if err != nil {
			return out, err
		}
		out.Verdicts = append(out.Verdicts, v)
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
	// The onset: walking back from the newest clean snapshot, the first that is not.
	for i := len(out.Verdicts) - 1; i >= 0; i-- {
		if out.Verdicts[i].Verdict != entry.Clean {
			out.Onset = i - o.Warm
		} else if out.Onset != -1 {
			break
		}
	}
	return out, nil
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
