package analyze

import (
	"testing"
	"time"

	"github.com/Vasant18/haven/entry"
)

// A false alarm that operators dismissed and said is normal teaches the baseline:
// the same change is not an alarm the next time. Dismissed without teaching, it
// is.
func TestADismissedAlarmTeachesTheBaselineOnlyIfToldTo(t *testing.T) {
	for _, teach := range []bool{true, false} {
		w := warmed(t)
		reports := w.matching("docs/report-")
		rewrite := func(from int) entry.Verdict {
			for i, p := range reports[from : from+20] {
				w.files[p] = random(uint64(from+i), len(w.files[p]))
			}
			v, _ := w.snap()
			return v
		}
		v := rewrite(0)
		want(t, v, entry.Infected, "encrypt-in-place")
		if v.Teaches {
			t.Fatal("an alarm taught the baseline before anyone said it was normal")
		}
		d := Dismissed(v, teach)
		if d.Verdict != entry.Clean || d.Score != 0 || len(d.Findings) != 0 || d.Teaches != teach || d.Stats != v.Stats {
			t.Fatalf("%+v", d)
		}
		if v.Verdict != entry.Infected || len(v.Findings) == 0 {
			t.Fatal("the verdict that was recorded was changed")
		}
		w.history[len(w.history)-1] = d
		// A day on (the burn rule still counts what a day holds), as the control
		// plane judges it: with the alarm dismissed.
		w.at = w.at.Add(25 * time.Hour)
		w.work(5000)
		w.snap()
		next := rewrite(20)
		if teach {
			want(t, next, entry.Clean, "")
		} else {
			want(t, next, entry.Infected, "encrypt-in-place")
		}
	}
}

// What an absolute rule found is not a count a baseline can learn: a dismissed
// canary hit, a note or a report that did not match teaches nothing.
func TestADismissedCanaryOrNoteTeachesNothing(t *testing.T) {
	for _, rule := range []string{"canary", "note", "report"} {
		v := entry.Verdict{Verdict: entry.Infected, Score: 100, Findings: []entry.Finding{{Rule: rule, Points: 100}}}
		if d := Dismissed(v, true); d.Teaches || d.Verdict != entry.Clean {
			t.Errorf("%s: %+v", rule, d)
		}
	}
}
