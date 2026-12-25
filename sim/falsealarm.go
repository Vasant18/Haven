package sim

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/plan"
)

// FalseAlarm is honest work as large as an attack, that the analyzer calls one the
// first time it is seen on an asset.
type FalseAlarm struct {
	Name, Says string
	// Profile is the workload it happens on.
	Profile string
	Do      func(t *Tree, r *rand.Rand)
}

// FalseAlarms is every false alarm, by name.
var FalseAlarms = []FalseAlarm{
	{"library-reexport", "every photo in the library exported again by an editor: as random as it was, and all of it rewritten at once", "media",
		func(t *Tree, r *rand.Rand) {
			for _, p := range t.Paths("library/") {
				if strings.HasSuffix(p, ".jpg") {
					b, _ := t.Get(p)
					t.Set(p, Photo(r.Uint64(), len(b)))
				}
			}
		}},
}

// FalseAlarmOutcome is what one run of a false alarm saw: the alarm, its
// dismissal, the same change again, and a real attack soon after.
type FalseAlarmOutcome struct {
	Profile, Alarm string
	Seed           uint64
	Teach          bool
	// First is the verdict on the false alarm; Opened says it opened an incident
	// before it was dismissed, and Closed that, with its alarm dismissed, the
	// history holds none.
	First          entry.Verdict
	Opened, Closed bool
	// Alarms is how many snapshots of honest work in the day after it were not
	// clean.
	Alarms int
	// Again is the same change a day on.
	Again entry.Verdict
	// Attack is the first snapshot of a real attack, soon after; AttackOnset is
	// where the incident found starts, counted from the attack's first snapshot.
	Attack      entry.Verdict
	AttackOnset int
	// AttackIsNew says the incident the attack opened does not include the false
	// alarm.
	AttackIsNew bool
}

// RunFalseAlarm warms the workload up, sets the false alarm off, dismisses it as
// the control plane would (with the baseline taught or not), sets it off again a
// day on, and then runs a real attack. Every verdict is the analyzer's, judged on
// the history as it stands after the dismissal.
func RunFalseAlarm(f FalseAlarm, a Attack, teach bool, o Options) (FalseAlarmOutcome, error) {
	var p Profile
	for _, q := range Profiles {
		if q.Name == f.Profile {
			p = q
		}
	}
	if o.Warm == 0 {
		o.Warm = 24
	}
	if o.Canaries == 0 {
		o.Canaries = 8
	}
	out := FalseAlarmOutcome{Profile: p.Name, Alarm: f.Name, Seed: o.Seed, Teach: teach, AttackOnset: -1}
	r := rand.New(rand.NewPCG(o.Seed, 11))
	ra := rand.New(rand.NewPCG(o.Seed, 12))
	store := NewStore()
	t := NewTree(store)
	p.Build(t, o.Seed*1000)
	as := asset.Asset{Name: p.Name, Host: "sim", Path: "/sim/" + p.Name, Policy: asset.Policy{Every: asset.Duration(p.Every), Sensitivity: o.Sensitivity, Exclude: p.Exclude}}.WithDefaults()
	var secret [32]byte
	binary.LittleEndian.PutUint64(secret[:], o.Seed)
	planted := plant(t, as.Excluded, canary.Make(secret[:], p.Name, o.Canaries))

	// The day after the alarm, the alarm again a day on, then the attack.
	again := o.Warm + 1 + 25
	attack := again + 2
	cache := analyze.NewCache(0)
	var prev *analyze.Snapshot
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var history []entry.Verdict
	var snaps []plan.Snapshot
	var targets []string
	for i := 0; i <= attack+3; i++ {
		if i > 0 {
			p.Step(t, r, i)
		}
		switch {
		case i == o.Warm || i == again:
			f.Do(t, r)
		case i >= attack:
			if i == attack {
				for _, f := range t.Paths("") {
					if !as.Excluded(f) {
						targets = append(targets, f)
					}
				}
			}
			t.Attacking = true
			a.Step(t, ra, i-attack, targets)
			t.Attacking = false
		}
		m, id, err := t.Manifest(as.Excluded)
		if err != nil {
			return out, err
		}
		cur := analyze.Snapshot{ID: id, At: at, Manifest: m}
		in := analyze.Input{Asset: as, Prev: prev, Cur: cur, Chunks: store, Cache: cache, History: history}
		if i > 0 {
			in.Canaries = planted
		}
		v, ev, err := analyze.Analyze(context.Background(), in)
		if err != nil {
			return out, err
		}
		prev, at = &cur, at.Add(p.Every)
		snap := plan.Snapshot{ID: id, At: cur.At, Manifest: m, Verdict: v, Evidence: &ev}
		margin := plan.Options{Margin: as.Policy.Margin}
		switch {
		case i == o.Warm:
			out.First = v
			_, err := plan.Find(append(snaps, snap), margin)
			out.Opened = err == nil
		case i > o.Warm && i < again && v.Verdict != entry.Clean:
			out.Alarms++
		case i == again:
			out.Again = v
		case i == attack:
			out.Attack = v
		}
		// An alarm before the attack is dismissed, as an operator would; the
		// analyzer judges what follows with it dismissed.
		if v.Verdict != entry.Clean && i < attack && (i == o.Warm || i == again) {
			v = analyze.Dismissed(v, teach)
			snap.Verdict = v
			if i == o.Warm {
				_, err := plan.Find(append(snaps, snap), margin)
				out.Closed = errors.Is(err, plan.ErrNoIncident)
			}
		}
		history = append(history, v)
		snaps = append(snaps, snap)
		if i == attack+3 {
			inc, err := plan.Find(snaps, margin)
			if err == nil {
				out.AttackOnset = inc.Onset - attack
				out.AttackIsNew = inc.First >= attack
			}
		}
	}
	return out, nil
}
