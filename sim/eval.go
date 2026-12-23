package sim

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/haven/entry"
)

// Evaluation is the outcome of every attack and every noise on every profile, and
// of each profile left alone, over some seeds.
type Evaluation struct {
	Seeds    []uint64
	Options  Options
	Attacks  []Outcome
	Noises   []Outcome
	Quiet    []Outcome
	Profiles []Profile
}

// Evaluate runs the matrix, a few runs at a time.
func Evaluate(seeds []uint64, o Options, profiles []Profile, attacks []Attack, noises []Noise) (Evaluation, error) {
	ev := Evaluation{Seeds: seeds, Options: o, Profiles: profiles}
	type job struct {
		p    Profile
		a    *Attack
		n    *Noise
		seed uint64
	}
	var jobs []job
	for _, p := range profiles {
		for _, s := range seeds {
			jobs = append(jobs, job{p: p, seed: s})
			for i := range attacks {
				jobs = append(jobs, job{p: p, a: &attacks[i], seed: s})
			}
			for i := range noises {
				jobs = append(jobs, job{p: p, n: &noises[i], seed: s})
			}
		}
	}
	outs := make([]Outcome, len(jobs))
	errs := make([]error, len(jobs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, j := range jobs {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			oo := o
			oo.Seed = j.seed
			outs[i], errs[i] = Run(j.p, j.a, j.n, oo)
		})
	}
	wg.Wait()
	for i, j := range jobs {
		if errs[i] != nil {
			return ev, errs[i]
		}
		switch {
		case j.a != nil:
			ev.Attacks = append(ev.Attacks, outs[i])
		case j.n != nil:
			ev.Noises = append(ev.Noises, outs[i])
		default:
			ev.Quiet = append(ev.Quiet, outs[i])
		}
	}
	return ev, nil
}

// group gathers outcomes by profile and attack or noise, in the order given.
func group(outs []Outcome, key func(Outcome) string) [][]Outcome {
	var order []string
	by := map[string][]Outcome{}
	for _, o := range outs {
		k := key(o)
		if _, ok := by[k]; !ok {
			order = append(order, k)
		}
		by[k] = append(by[k], o)
	}
	var out [][]Outcome
	for _, k := range order {
		out = append(out, by[k])
	}
	return out
}

func spread(xs []int) string {
	if len(xs) == 0 {
		return "never"
	}
	slices.Sort(xs)
	if xs[0] == xs[len(xs)-1] {
		return fmt.Sprint(xs[0])
	}
	return fmt.Sprintf("%d to %d", xs[0], xs[len(xs)-1])
}

// Markdown is the evaluation as tables.
func (ev Evaluation) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Each run: %d snapshots of honest work, then %d from the start of the attack or the noise, honest work going on throughout; %d seeds a cell. Snapshots are counted from the attack's first: 0 is the first snapshot taken after it began.\n\n", ev.Options.Warm, ev.Options.After, len(ev.Seeds))
	b.WriteString("### Attacks\n\n| Profile | Attack | Caught | Suspect at | Infected at | Damaged by then | Onset found at | Rules on the first infected verdict |\n|---|---|---|---|---|---|---|---|\n")
	for _, g := range group(ev.Attacks, func(o Outcome) string { return o.Profile + "/" + o.Attack }) {
		var sus, inf, onset []int
		caught, damaged, targets := 0, 0, 0
		rules := map[string]int{}
		for _, o := range g {
			if o.FirstSuspect >= 0 {
				sus = append(sus, o.FirstSuspect)
			}
			if o.FirstInfected >= 0 {
				inf = append(inf, o.FirstInfected)
				caught++
			}
			if o.Onset != -1 {
				onset = append(onset, o.Onset)
			}
			damaged += o.Damaged
			targets += o.Targets
			for _, r := range o.Rules {
				rules[r]++
			}
		}
		var rs []string
		for _, r := range slices.SortedFunc(func(yield func(string) bool) {
			for k := range rules {
				if !yield(k) {
					return
				}
			}
		}, func(x, y string) int { return cmp.Or(cmp.Compare(rules[y], rules[x]), cmp.Compare(x, y)) }) {
			rs = append(rs, r)
		}
		pct := 0.0
		if targets > 0 {
			pct = 100 * float64(damaged) / float64(targets)
		}
		fmt.Fprintf(&b, "| %s | %s | %d/%d | %s | %s | %.0f%% | %s | %s |\n", g[0].Profile, g[0].Attack, caught, len(g), spread(sus), spread(inf), pct, spread(onset), strings.Join(rs, ", "))
	}
	b.WriteString("\n### Recovery: the plan made after each attack\n\nThe clean point is counted as the snapshots are: -1 is the snapshot just before the attack began. A plan holds the attack's work if any file in it has a chunk the attack wrote. Damage undone counts the files the attack destroyed that a snapshot from before it held. Honest work kept counts the files honest work changed or deleted after the clean point that the plan has in their latest honest version: restoring the plain clean point keeps none. With review, the files waiting for a person are taken too.\n\n| Profile | Attack | Clean point | Plans holding the attack's work | Damage undone | with review | Honest work kept | with review |\n|---|---|---|---|---|---|---|---|\n")
	for _, g := range group(ev.Attacks, func(o Outcome) string { return o.Profile + "/" + o.Attack }) {
		var cps []int
		tainted, undone, undoneR, recoverable, kept, keptR, after, planned := 0, 0, 0, 0, 0, 0, 0, 0
		for _, o := range g {
			if !o.Planned {
				continue
			}
			planned++
			cps = append(cps, o.CleanPoint)
			if o.Tainted+o.TaintedWithReview > 0 {
				tainted++
			}
			undone += o.Undone
			undoneR += o.UndoneWithReview
			recoverable += o.Recoverable
			kept += o.HonestKept
			keptR += o.HonestKeptWithReview
			after += o.HonestAfter
		}
		pct := func(a, b int) string {
			if b == 0 {
				return "-"
			}
			return fmt.Sprintf("%.0f%%", 100*float64(a)/float64(b))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d/%d | %s | %s | %s | %s |\n", g[0].Profile, g[0].Attack, spread(cps), tainted, planned, pct(undone, recoverable), pct(undoneR, recoverable), pct(kept, after), pct(keptR, after))
	}
	b.WriteString("\n### Noise: honest work that looks like an attack\n\n| Profile | Noise | Verdicts on it | Rules |\n|---|---|---|---|\n")
	for _, g := range group(ev.Noises, func(o Outcome) string { return o.Profile + "/" + o.Noise }) {
		counts := map[string]int{}
		rules := map[string]bool{}
		for _, o := range g {
			v := o.Verdicts[o.Start]
			counts[v.Verdict]++
			for _, f := range v.Findings {
				rules[f.Rule] = true
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", g[0].Profile, g[0].Noise, verdictCounts(counts), strings.Join(slices.Sorted(func(yield func(string) bool) {
			for k := range rules {
				if !yield(k) {
					return
				}
			}
		}), ", "))
	}
	b.WriteString("\n### False alarms: each profile left alone\n\n| Profile | Snapshots | Not clean while learning | Not clean after |\n|---|---|---|---|\n")
	for _, g := range group(ev.Quiet, func(o Outcome) string { return o.Profile }) {
		n, learning, after := 0, 0, 0
		for _, o := range g {
			n += len(o.Verdicts)
			for _, v := range o.Verdicts {
				switch {
				case v.Verdict == entry.Clean:
				case v.Learning:
					learning++
				default:
					after++
				}
			}
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d |\n", g[0].Profile, n, learning, after)
	}
	return b.String()
}

func verdictCounts(m map[string]int) string {
	var out []string
	for _, v := range []string{entry.Clean, entry.Suspect, entry.Infected} {
		if m[v] > 0 {
			out = append(out, fmt.Sprintf("%d %s", m[v], v))
		}
	}
	return strings.Join(out, ", ")
}
