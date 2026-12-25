package sim

import (
	"fmt"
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

// A false alarm is dismissed, and what follows is judged with it dismissed: no
// incident stays open, the day after is clean, the same change a day on is not
// infected if the baseline was taught and infected again if not, and a real attack soon after
// is caught as a new incident that does not include the false alarm.
func TestAFalseAlarmDismissedLeavesTheNextAttackCaught(t *testing.T) {
	var attack Attack
	for _, a := range Attacks {
		if a.Name == "in-place" {
			attack = a
		}
	}
	for _, f := range FalseAlarms {
		for _, teach := range []bool{true, false} {
			for seed := uint64(1); seed <= 2; seed++ {
				o, err := RunFalseAlarm(f, attack, teach, Options{Seed: seed})
				if err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("%s teach=%v seed %d", f.Name, teach, seed)
				t.Logf("%s: alarm %s on %d files; again %s (%d); attack %s", name, o.First.Verdict, o.First.Stats.RewroteRandom, o.Again.Verdict, o.Again.Stats.RewroteRandom, o.Attack.Verdict)
				if o.First.Verdict != entry.Infected || !o.Opened {
					t.Errorf("%s: the false alarm was %s, incident %v: not a false alarm", name, o.First.Verdict, o.Opened)
				}
				if !o.Closed || o.Alarms != 0 {
					t.Errorf("%s: after the dismissal: closed %v, %d alarms in the day", name, o.Closed, o.Alarms)
				}
				// The library had grown by half again in the day: what was taught is
				// the count then, so past one and a half times it, suspect is right.
				if teach && o.Again.Verdict == entry.Infected {
					t.Errorf("%s: the change taught as normal was infected again: %+v", name, o.Again.Findings)
				}
				if !teach && o.Again.Verdict != entry.Infected {
					t.Errorf("%s: the change not taught was %s again", name, o.Again.Verdict)
				}
				if o.Attack.Verdict != entry.Infected || !o.AttackIsNew || o.AttackOnset != 0 {
					t.Errorf("%s: the attack after it: %s, new %v, onset %d", name, o.Attack.Verdict, o.AttackIsNew, o.AttackOnset)
				}
			}
		}
	}
}
