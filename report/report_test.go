package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/plan"
)

func rec(kind ledger.Kind, body any) ledger.Record {
	b, _ := json.Marshal(body)
	return ledger.Record{Kind: kind, Body: b, At: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

func TestAReportWithNoIncidentSaysSo(t *testing.T) {
	out := Write(Input{Asset: asset.Asset{Name: "docs", Path: "/d"}, Records: []ledger.Record{rec(ledger.KindVerdict, entry.Verdict{Verdict: entry.Clean})}})
	if !strings.Contains(out, "## No incident") {
		t.Error(out)
	}
}

// What an account names that is rejected is shown as text, not markup.
func TestRejectedClaimsAreText(t *testing.T) {
	on := chunk.Sum([]byte("onset"))
	recs := []ledger.Record{
		rec(ledger.KindIncident, entry.Incident{Status: "open", First: on, Last: on, Onset: on}),
		rec(ledger.KindNote, entry.Account{Note: entry.AccountNote, Onset: on, Text: "t", Rejected: []string{`names "![x](http://e.com/b.png)", which is not in the incident's evidence`}}),
	}
	out := Write(Input{Asset: asset.Asset{Name: "docs", Path: "/d"}, Records: recs})
	if strings.Contains(out, "![x](") || !strings.Contains(out, `\!\[x\]\(http://e.com/b.png\)`) {
		t.Error(out)
	}
}

// A file name is shown as a code span, whatever it holds.
func TestFileNamesAreCode(t *testing.T) {
	on, cp := chunk.Sum([]byte("onset")), chunk.Sum([]byte("clean"))
	recs := []ledger.Record{
		rec(ledger.KindIncident, entry.Incident{Status: "open", First: on, Last: on, Onset: on, CleanPoint: cp}),
		rec(ledger.KindPlan, entry.Plan{Base: cp, Files: 3}),
	}
	p := &plan.Plan{Items: []plan.Item{{Path: "x`](http://e.com)\x1b[2J`.txt", Action: "base", Why: "turned random"}}}
	out := Write(Input{Asset: asset.Asset{Name: "docs", Path: "/d"}, Records: recs, Plan: p})
	if !strings.Contains(out, "`x'](http://e.com)?[2J'.txt`") || strings.Contains(out, "\x1b") {
		t.Error(out)
	}
	if !strings.Contains(out, "No account was given") || !strings.Contains(out, "waits for approval: 0 of 0") {
		t.Error(out)
	}
}
