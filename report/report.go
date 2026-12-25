// Package report writes an incident report: a skeleton of facts from the ledger
// (what was seen and when, where the attack began and why, the clean point and
// why, what the plan keeps and what it gives up, how the recovery went, what to do
// next) and, apart from it and marked as such, an investigator's account. The
// skeleton is the code's; the account is a model's, and is shown with whatever in
// it the ledger did not bear out. Without an account, the report is the skeleton.
package report

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/plan"
)

// Input is what a report is written from.
type Input struct {
	Asset   asset.Asset
	Records []ledger.Record
	// Plan is the latest plan's file-by-file, if a plan was made.
	Plan *plan.Plan
	Now  time.Time
}

// maxListed is how many files a list in the report names.
const maxListed = 20

// Write is the report, in Markdown.
func Write(in Input) string {
	var (
		verdicts   = map[chunk.Hash]entry.Verdict{}
		at         = map[chunk.Hash]time.Time{}
		inc        *entry.Incident
		isolations []entry.Isolation
		planRec    *entry.Plan
		planSeq    int64
		planAt     time.Time
		decisions  []entry.Approval
		steps      []entry.Recovery
		account    *entry.Account
		accountAt  time.Time
	)
	for _, r := range in.Records {
		switch r.Kind {
		case ledger.KindSnapshot:
			var s entry.Snapshot
			if r.Decode(&s) == nil {
				at[s.ID] = s.At
			}
		case ledger.KindVerdict:
			var v entry.Verdict
			if r.Decode(&v) == nil {
				verdicts[v.Snapshot] = v
			}
		case ledger.KindIncident:
			var i entry.Incident
			if r.Decode(&i) == nil {
				if inc != nil && inc.Onset != i.Onset {
					planRec, decisions, steps, account = nil, nil, nil, nil
				}
				inc = &i
			}
		case ledger.KindIsolation:
			var i entry.Isolation
			if r.Decode(&i) == nil {
				isolations = append(isolations, i)
			}
		case ledger.KindPlan:
			var p entry.Plan
			if r.Decode(&p) == nil {
				planRec, planSeq, planAt, decisions = &p, r.Seq, r.At, nil
			}
		case ledger.KindApproval:
			var a entry.Approval
			if r.Decode(&a) == nil && a.Plan == planSeq {
				decisions = append(decisions, a)
			}
		case ledger.KindRecovery:
			var rec entry.Recovery
			if r.Decode(&rec) == nil {
				if len(steps) > 0 && steps[0].ID != rec.ID {
					steps = nil
				}
				steps = append(steps, rec)
			}
		case ledger.KindNote:
			var a entry.Account
			if r.Decode(&a) == nil && a.Note == entry.AccountNote && inc != nil && a.Onset == inc.Onset {
				account, accountAt = &a, r.At
			}
		}
	}

	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	p("# Incident report: %s\n\n", text(in.Asset.Name))
	p("%s on %s. Written %s.\n\n", code(in.Asset.Path), text(in.Asset.Host), stamp(in.Now))
	p("Everything in this report but the last section is from the asset's ledger, where every record is signed and chained to the one before. The last section is an investigator's account: a model's, and only as good as what it says the ledger bears out.\n\n")
	if inc == nil {
		p("## No incident\n\nEvery snapshot of this asset was judged clean.\n")
		return b.String()
	}

	p("## Where it stands\n\n")
	p("%s\n\n", standing(inc, planRec, decisions, steps, in.Asset.Policy.Approvals))

	p("## What was seen\n\n")
	first, last := verdicts[inc.First], verdicts[inc.Last]
	p("- The first alarm: snapshot %s, taken %s, judged **%s** (score %d).\n", short(inc.First), stamp(at[inc.First]), first.Verdict, first.Score)
	if inc.Last != inc.First {
		p("- The latest alarm: snapshot %s, taken %s, judged **%s** (score %d).\n", short(inc.Last), stamp(at[inc.Last]), last.Verdict, last.Score)
	}
	p("- The onset, where the attack began: snapshot %s, taken %s.\n", short(inc.Onset), stamp(at[inc.Onset]))
	if inc.CleanPoint.IsZero() {
		p("- No clean point: no snapshot judged clean is far enough before the onset.\n")
	} else {
		p("- The clean point: snapshot %s, taken %s.\n", short(inc.CleanPoint), stamp(at[inc.CleanPoint]))
	}
	p("\nWhy:\n\n")
	for _, w := range inc.Why {
		p("- %s\n", text(w))
	}
	p("\nThe rules that fired on the first alarm:\n\n")
	if len(first.Findings) == 0 {
		p("- none recorded\n")
	}
	for _, f := range first.Findings {
		p("- **%s** (%d points): %s", text(f.Rule), f.Points, text(f.Says))
		if len(f.Files) > 0 {
			p(" For instance %s.", codes(f.Files))
		}
		p("\n")
	}
	locked := map[chunk.Hash]bool{}
	var until time.Time
	for _, i := range isolations {
		if t := at[i.Snapshot]; t.Before(at[inc.First]) || t.After(at[inc.Last]) {
			continue
		}
		for _, id := range i.Locked {
			locked[id] = true
		}
		until = later(until, i.Until)
	}
	if len(locked) > 0 {
		p("\n%d snapshots were isolated, locked against being forgotten until %s (the hold is renewed while the incident is open), as evidence and as what a recovery is taken from.\n", len(locked), until.Format(time.DateOnly))
	}

	if planRec != nil {
		p("\n## The plan\n\n")
		p("Plan %d, made %s, from the clean point %s. It restores %d files: %d taken from after the clean point, which restoring the clean point alone would lose; %d put back that the attack deleted; %d waiting for a person to review. %d files differ from the newest snapshot.\n\n",
			planSeq, stamp(planAt), short(planRec.Base), planRec.Files, planRec.Later, planRec.Restored, planRec.Waiting, planRec.Differ)
		if in.Plan != nil {
			by := map[string][]plan.Item{}
			for _, it := range in.Plan.Items {
				by[it.Action] = append(by[it.Action], it)
			}
			for _, action := range []string{"later", "base", "restored", "deleted", "left-out", "review"} {
				items := by[action]
				if len(items) == 0 {
					continue
				}
				p("- **%s** (%d): %s\n", action, len(items), actionSays[action])
				for _, it := range items[:min(len(items), maxListed)] {
					p("  - %s: %s\n", code(it.Path), text(it.Why))
				}
				if len(items) > maxListed {
					p("  - and %d more\n", len(items)-maxListed)
				}
			}
		}
		for _, d := range decisions {
			verb := "refused"
			if d.Approve {
				verb = "approved"
			}
			p("\n%s %s it", text(d.Operator), verb)
			if d.Review {
				p(", with the files waiting for review")
			}
			p(".")
		}
		if len(decisions) > 0 {
			p("\n")
		}
	}

	if len(steps) > 0 {
		last := steps[len(steps)-1]
		p("\n## The recovery\n\n")
		p("Recovery %s, into %s.\n\n", text(last.ID), code(last.Target))
		for _, s := range steps {
			p("- **%s**", s.Step)
			if s.Verdict != "" {
				p(": the analyzer judged the tree %s against the clean point", s.Verdict)
			}
			if s.Files > 0 {
				p("; the clean room held %d files", s.Files)
			}
			p("\n")
			for _, w := range s.Why {
				p("  - %s\n", text(w))
			}
		}
		if last.Step == entry.StepCutOver {
			p("\nThe tree the recovery replaced is kept at %s.\n", code(last.Old))
		}
	}

	p("\n## What to do next\n\n")
	for _, n := range next(inc, planRec, steps, in.Plan) {
		p("- %s\n", n)
	}

	p("\n## The investigator's account\n\n")
	if account == nil {
		p("No account was given. The report above is the ledger's alone.\n")
		return b.String()
	}
	p("Given by %s, %s. It is a model's account of what happened. It decides nothing, and is shown as it was given, as text.\n\n", text(account.Author), stamp(accountAt))
	switch {
	case account.CleanPoint.IsZero():
	case account.Agrees:
		p("It would recover from the same clean point as the code, %s.\n\n", short(account.CleanPoint))
	case len(account.Rejected) == 0 || !slices.ContainsFunc(account.Rejected, func(r string) bool { return strings.Contains(r, "clean point") }):
		p("It would recover from %s, which is one of the analyzer's candidates; the code chose %s. The code's choice stands; this is shown beside it.\n\n", short(account.CleanPoint), short(inc.CleanPoint))
	}
	if len(account.Rejected) > 0 {
		p("What it said that the ledger does not bear out:\n\n")
		for _, r := range account.Rejected {
			p("- %s\n", text(r))
		}
		p("\n")
	}
	p("```text\n%s\n```\n", strings.ReplaceAll(account.Text, "```", "'''"))
	return b.String()
}

var actionSays = map[string]string{
	"later":    "a version from after the clean point, every chunk of it vouched for",
	"base":     "kept as the clean point had it, a later version left out",
	"restored": "deleted at or after the onset, and put back",
	"deleted":  "deleted before the onset, and left so",
	"left-out": "came after the clean point, and no version of it is taken",
	"review":   "the evidence cannot vouch for it and it may be honest: taken only if a person says so",
}

// standing says in a sentence where the incident is.
func standing(inc *entry.Incident, p *entry.Plan, decisions []entry.Approval, steps []entry.Recovery, needed int) string {
	if len(steps) > 0 {
		switch last := steps[len(steps)-1]; last.Step {
		case entry.StepCutOver:
			return "Recovered: the incident is closed, and the asset is snapshotted and judged as before."
		case entry.StepFailed:
			return "The recovery failed, and the target was left as it was: " + text(strings.Join(last.Why, "; ")) + "."
		case entry.StepVerified:
			return "The recovery's clean room was verified; the cutover is due."
		default:
			return "The recovery was approved; its clean room is being written."
		}
	}
	switch {
	case inc.Outcome == entry.OutcomeDismissed:
		return "The incident was dismissed as a false alarm; its hold is no longer renewed."
	case inc.Status != "open":
		return "The incident is " + text(inc.Status) + "."
	case p == nil:
		return "The incident is open. No plan has been made."
	}
	for _, d := range decisions {
		if !d.Approve {
			return "The incident is open. The plan was refused by " + text(d.Operator) + "; another must be made."
		}
	}
	return fmt.Sprintf("The incident is open. A plan was made, and waits for approval: %d of %d.", len(decisions), needed)
}

func next(inc *entry.Incident, p *entry.Plan, steps []entry.Recovery, items *plan.Plan) []string {
	var out []string
	done := len(steps) > 0 && steps[len(steps)-1].Step == entry.StepCutOver
	switch {
	case inc.CleanPoint.IsZero() && !done:
		out = append(out, "There is no clean point to recover from: choose a base by hand, from the snapshots before the onset.")
	case p == nil && !done:
		out = append(out, "Make a plan (haven plan), read it, and approve it with its code, or refuse it.")
	case len(steps) == 0 && !done:
		out = append(out, "Read the plan, and approve it with its code (haven approve), or refuse it.")
	case len(steps) > 0 && steps[len(steps)-1].Step == entry.StepFailed:
		out = append(out, "Find out why the recovery failed, then make a new plan.")
	}
	out = append(out, "Before or as you recover: find how the attacker got in, rebuild the host if it may still be theirs, and change every credential it held. A recovery onto a host still in an attacker's hands is not a recovery.")
	if done {
		if items != nil {
			waiting := 0
			for _, it := range items.Items {
				if it.Action == "review" {
					waiting++
				}
			}
			if waiting > 0 {
				out = append(out, fmt.Sprintf("Look at the %d files that waited for review; the tree the recovery replaced has them.", waiting))
			}
		}
		out = append(out, "Keep the tree the recovery replaced until the incident has been looked into: it is evidence.")
	}
	return out
}

// text is s as plain text in Markdown: printable, and with every character
// Markdown would take for markup escaped, so that a value from the ledger, or from
// an account, cannot make a link, an image or a heading.
func text(s string) string { return markdown.Replace(api.Printable(s)) }

var markdown = strings.NewReplacer(`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
	"!", `\!`, "<", `&lt;`, ">", `&gt;`, "#", `\#`, "|", `\|`, "~", `\~`, "{", `\{`, "}", `\}`)

// code is s as a Markdown code span: shown as it is, never as markup.
func code(s string) string {
	return "`" + strings.ReplaceAll(api.Printable(s), "`", "'") + "`"
}

func codes(ps []string) string {
	var out []string
	for _, p := range ps[:min(len(ps), 5)] {
		out = append(out, code(p))
	}
	return strings.Join(out, ", ")
}

func short(h chunk.Hash) string {
	if h.IsZero() {
		return "-"
	}
	return "`" + h.String()[:12] + "`"
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "at a time not recorded"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
