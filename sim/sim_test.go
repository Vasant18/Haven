package sim

import (
	"testing"

	"github.com/Vasant18/haven/entry"
)

// The evaluation's claims, as a test: every attack caught on every workload, as
// soon as its kind allows; no noise called an attack; no false alarm on a
// workload left alone.
func TestTheEvaluationHolds(t *testing.T) {
	if testing.Short() {
		t.Skip("the whole matrix takes a while")
	}
	ev, err := Evaluate([]uint64{1, 2}, Options{}, Profiles, Attacks, Noises)
	if err != nil {
		t.Fatal(err)
	}
	slow := map[string]int{"slow-avoider": 8, "trickle": 22}
	for _, o := range ev.Attacks {
		limit, ok := slow[o.Attack]
		if !ok {
			limit = 0
		}
		if o.FirstInfected < 0 || o.FirstInfected > limit {
			t.Errorf("%s/%s seed %d: infected at %d, want by %d", o.Profile, o.Attack, o.Seed, o.FirstInfected, limit)
		}
		if limit == 0 && o.Onset != 0 {
			t.Errorf("%s/%s seed %d: onset found at %d", o.Profile, o.Attack, o.Seed, o.Onset)
		}
		if o.LearningAlarms+o.Alarms > 0 {
			t.Errorf("%s/%s seed %d: %d alarms before it began", o.Profile, o.Attack, o.Seed, o.LearningAlarms+o.Alarms)
		}
		switch {
		case !o.Planned:
			t.Errorf("%s/%s seed %d: no plan", o.Profile, o.Attack, o.Seed)
		case o.CleanPoint >= 0:
			t.Errorf("%s/%s seed %d: the clean point is %d, at or after the attack began", o.Profile, o.Attack, o.Seed, o.CleanPoint)
		case o.Tainted > 0 || o.TaintedWithReview > 0:
			t.Errorf("%s/%s seed %d: the plan holds the attack's work in %d files (%d with review)", o.Profile, o.Attack, o.Seed, o.Tainted, o.TaintedWithReview)
		case o.UndoneWithReview != o.Recoverable:
			t.Errorf("%s/%s seed %d: %d of %d destroyed files undone, with review", o.Profile, o.Attack, o.Seed, o.UndoneWithReview, o.Recoverable)
		case o.HonestKeptWithReview == 0 && o.HonestAfter > 0:
			t.Errorf("%s/%s seed %d: no honest work kept", o.Profile, o.Attack, o.Seed)
		}
	}
	for _, o := range ev.Noises {
		if v := o.Verdicts[o.Start]; v.Verdict == entry.Infected {
			t.Errorf("%s/%s seed %d: noise called infected: %+v", o.Profile, o.Noise, o.Seed, v.Findings)
		}
	}
	for _, o := range ev.Quiet {
		for i, v := range o.Verdicts {
			if v.Verdict != entry.Clean {
				t.Errorf("%s seed %d left alone: snapshot %d %s %+v", o.Profile, o.Seed, i, v.Verdict, v.Findings)
			}
		}
	}
	if t.Failed() {
		t.Log("\n" + ev.Markdown())
	}
}

func TestARunIsTheSameForTheSameSeed(t *testing.T) {
	a, err := Run(office, &Attacks[0], nil, Options{Seed: 7, Warm: 14, After: 3})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Run(office, &Attacks[0], nil, Options{Seed: 7, Warm: 14, After: 3})
	if len(a.Verdicts) != len(b.Verdicts) {
		t.Fatal("different lengths")
	}
	for i := range a.Verdicts {
		if a.Verdicts[i].Snapshot != b.Verdicts[i].Snapshot || a.Verdicts[i].Score != b.Verdicts[i].Score {
			t.Fatalf("snapshot %d differs", i)
		}
	}
	c, _ := Run(office, &Attacks[0], nil, Options{Seed: 8, Warm: 14, After: 3})
	if c.Verdicts[3].Snapshot == a.Verdicts[3].Snapshot {
		t.Error("another seed made the same snapshot")
	}
}
