package analyze

import (
	"slices"

	"github.com/Vasant18/haven/entry"
)

// Dismissed is a verdict as everything after it sees it once operators have said
// it was a false alarm: clean, with nothing that fired. It teaches the baseline
// only if they said the change is normal, and never when a canary, a ransom note
// or a mismatch with the agent's own report was found in it: those are not
// counts a baseline can learn. The stats it was judged on stay; the recorded
// verdict is not changed.
func Dismissed(v entry.Verdict, teach bool) entry.Verdict {
	untaught := slices.ContainsFunc(v.Findings, func(f entry.Finding) bool {
		return f.Rule == "canary" || f.Rule == "note" || f.Rule == "report"
	})
	v.Verdict, v.Score, v.Findings, v.Teaches = entry.Clean, 0, nil, teach && !untaught
	return v
}
