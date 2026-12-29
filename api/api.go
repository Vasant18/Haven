// Package api is the control plane's API for people: the assets, each one's
// timeline, its incident, a recovery plan, the decision on it, and the recovery.
// It is what the haven command and the web page use.
//
// Every request carries an operator's token as a bearer token (haven-server
// operator add). Hosts' tokens are refused. What the ledger holds is shown as it
// is, file names included, and they are the attacker's to choose: whatever shows
// them prints them as data (Printable, or the page's textContent).
package api

import (
	"fmt"
	"log"
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/plan"
)

const (
	AssetsPath   = "/v1/assets"
	TimelinePath = "/v1/assets/{asset}/timeline"
	// PlansPath makes a plan (POST); PlanPath shows one, or the latest (seq
	// "latest"); DecisionPath decides on one.
	PlansPath    = "/v1/assets/{asset}/plans"
	PlanPath     = "/v1/assets/{asset}/plans/{seq}"
	DecisionPath = "/v1/assets/{asset}/plans/{seq}/decision"
	RecoveryPath = "/v1/assets/{asset}/recovery"
	// DismissalPath shows where the asset's incident stands for a dismissal (GET),
	// and takes an operator's word that it is a false alarm (POST).
	DismissalPath = "/v1/assets/{asset}/dismissal"
)

// Path fills a path's {asset} and {seq}.
func Path(p, asset, seq string) string {
	return strings.NewReplacer("{asset}", asset, "{seq}", seq).Replace(p)
}

// Asset is one asset as it stands.
type Asset struct {
	Name string `json:"name"`
	Host string `json:"host"`
	Path string `json:"path"`
	// The newest snapshot judged, and its verdict.
	Snapshot chunk.Hash `json:"snapshot,omitzero"`
	At       time.Time  `json:"at,omitzero"`
	Verdict  string     `json:"verdict,omitempty"`
	Score    int        `json:"score,omitempty"`
	// Incident is open or closed, or empty for none; Recovery the latest step of
	// the latest recovery, if there was one.
	Incident string `json:"incident,omitempty"`
	Recovery string `json:"recovery,omitempty"`
}

// Event is one record of an asset's ledger, told briefly.
type Event struct {
	Seq      int64      `json:"seq"`
	At       time.Time  `json:"at"`
	Kind     string     `json:"kind"`
	Snapshot chunk.Hash `json:"snapshot,omitzero"`
	Verdict  string     `json:"verdict,omitempty"`
	Score    int        `json:"score,omitempty"`
	// Says is what happened, in a line; Details, the findings or steps behind it.
	Says    string   `json:"says"`
	Details []string `json:"details,omitempty"`
}

// Timeline is an asset's ledger, newest first.
type Timeline struct {
	Asset  string  `json:"asset"`
	Events []Event `json:"events"`
	// More says there are older records than these.
	More bool `json:"more,omitempty"`
}

// Plan is a recovery plan, with what deciding on it takes.
type Plan struct {
	Seq      int64          `json:"seq"`
	At       time.Time      `json:"at"`
	Code     string         `json:"code"`
	Record   entry.Plan     `json:"record"`
	Incident entry.Incident `json:"incident"`
	Items    []plan.Item    `json:"items"`
	// Decisions are the decisions on it so far; Needed, how many approvals of one
	// tree start the recovery.
	Decisions []entry.Approval `json:"decisions"`
	Needed    int              `json:"needed"`
	// Decidable is empty if the plan can be decided on, and says why not if not.
	Decidable string `json:"decidable,omitempty"`
}

// Decision is a person's decision on a plan.
type Decision struct {
	Code    string `json:"code"`
	Approve bool   `json:"approve"`
	// Review takes the tree with the files waiting for review.
	Review bool `json:"with_review,omitempty"`
}

// Dismissal is where an asset's latest incident stands for a dismissal as a false
// alarm, and what it takes.
type Dismissal struct {
	Incident entry.Incident `json:"incident"`
	// Code is what an operator gives to say they read this incident as it is now.
	Code string `json:"code"`
	// Approvals are the operators who have said so of this state; Needed, how many
	// dismiss it.
	Approvals []entry.Dismissal `json:"approvals"`
	Needed    int               `json:"needed"`
	// Covers is how many snapshots not judged clean it would cover; HoldUntil is
	// when the hold on them ends if nothing renews it.
	Covers    int       `json:"covers"`
	HoldUntil time.Time `json:"hold_until,omitzero"`
	// Dismissable is empty if it can be dismissed, and says why not if not.
	Dismissable string `json:"dismissable,omitempty"`
}

// Dismiss is an operator's word that an incident is a false alarm.
type Dismiss struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
	// Teach lets the baseline learn that what was dismissed is normal. It is on
	// unless the request says otherwise.
	Teach *bool `json:"teach,omitempty"`
}

// Recovery is an asset's latest recovery, step by step.
type Recovery struct {
	Steps []entry.Recovery `json:"steps"`
}

// Error is what a request that fails is answered with.
type Error struct {
	Error string `json:"error"`
}

// Printable is s with anything a terminal would act on, or that would hide or
// reorder what is shown, replaced: control characters and C1 codes, format
// characters (bidirectional overrides, zero-width ones), line and paragraph
// separators, private-use and unassigned code points, variation selectors and
// fillers, and the printable characters that draw nothing. A file name can hold
// any of them.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if hidden(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// Logf logs one line through the standard logger with Printable applied: the
// values in a log line, such as a path an agent reported, are not ours.
func Logf(format string, args ...any) { log.Print(Printable(fmt.Sprintf(format, args...))) }

func hidden(r rune) bool {
	// 0x2800 and 0x1d159 are printable but draw nothing: braille blank, null notehead
	return !unicode.IsPrint(r) || r == 0x2800 || r == 0x1d159 || r == unicode.ReplacementChar ||
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// What an investigator reads, with a reader's token or an operator's.
const (
	SnapshotsPath = "/v1/assets/{asset}/snapshots"
	// SnapshotPath is one snapshot's verdict and what was measured ({seq} is its id).
	SnapshotPath = "/v1/assets/{asset}/snapshots/{seq}"
	// ChangesPath is what changed between two snapshots: ?from=ID&to=ID.
	ChangesPath = "/v1/assets/{asset}/changes"
	// HistoryPath is one file's versions: ?path=P.
	HistoryPath = "/v1/assets/{asset}/history"
	// SamplePath is the start of one file in one snapshot, cleaned: ?snapshot=ID&path=P.
	// Only files the incident's evidence names can be sampled.
	SamplePath = "/v1/assets/{asset}/sample"
	// AccountsPath takes an investigator's account of the incident (POST).
	AccountsPath = "/v1/assets/{asset}/accounts"
	// ReportPath is the incident report, in Markdown.
	ReportPath = "/v1/assets/{asset}/report"
)

// Snapshot is one snapshot and its verdict.
type Snapshot struct {
	ID       chunk.Hash `json:"id"`
	At       time.Time  `json:"at"`
	Files    int        `json:"files"`
	Bytes    int64      `json:"bytes"`
	Verdict  string     `json:"verdict,omitempty"`
	Score    int        `json:"score,omitempty"`
	Rules    []string   `json:"rules,omitempty"`
	Learning bool       `json:"learning,omitempty"`
}

// Findings is a snapshot's verdict and what the analyzer measured: the files it
// saw something wrong in first.
type Findings struct {
	Snapshot   Snapshot             `json:"snapshot"`
	Previous   chunk.Hash           `json:"previous,omitzero"`
	Findings   []entry.Finding      `json:"findings"`
	Files      []analyze.Measured   `json:"files"`
	Notes      []analyze.NoteSeen   `json:"notes,omitempty"`
	Canaries   []analyze.CanarySeen `json:"canaries,omitempty"`
	Measured   int                  `json:"measured"`
	Unmeasured int                  `json:"unmeasured,omitempty"`
	// More says there were more files measured than are listed.
	More bool `json:"more,omitempty"`
}

// Changes is what changed between two snapshots, with some of the paths.
type Changes struct {
	From     chunk.Hash          `json:"from"`
	To       chunk.Hash          `json:"to"`
	Added    int                 `json:"added"`
	Modified int                 `json:"modified"`
	Deleted  int                 `json:"deleted"`
	Moved    int                 `json:"moved"`
	Paths    map[string][]string `json:"paths"`
}

// Version is a file as one snapshot has it, where it changed.
type Version struct {
	Snapshot chunk.Hash        `json:"snapshot"`
	At       time.Time         `json:"at"`
	Size     int64             `json:"size"`
	Gone     bool              `json:"gone,omitempty"`
	Measured *analyze.Measured `json:"measured,omitempty"`
}

// History is a file's versions, oldest first.
type History struct {
	Path     string    `json:"path"`
	Versions []Version `json:"versions"`
}

// Sample is the start of a file, as data: printable text if it is text, the first
// bytes in hex if not, and what it measures as. Odd says what in it reads like
// something other than a file's contents: instructions to whoever reads it.
type Sample struct {
	Snapshot chunk.Hash `json:"snapshot"`
	Path     string     `json:"path"`
	Size     int64      `json:"size"`
	Text     string     `json:"text,omitempty"`
	Hex      string     `json:"hex,omitempty"`
	Entropy  float64    `json:"entropy"`
	Random   bool       `json:"random"`
	Format   string     `json:"format,omitempty"`
	Odd      []string   `json:"odd,omitempty"`
}

// Account is an investigator's account of an incident, as it is given.
type Account struct {
	Text string `json:"text"`
	// CleanPoint is the clean point it would choose, if it would choose one.
	// Snapshots are named by id, or by 12 or more of its first hex digits.
	CleanPoint string `json:"clean_point,omitempty"`
	// Snapshots and Files are what it names; each must be the incident's.
	Snapshots []string `json:"snapshots,omitempty"`
	Files     []string `json:"files,omitempty"`
}
