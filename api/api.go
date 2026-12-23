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
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/ark/chunk"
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

// Recovery is an asset's latest recovery, step by step.
type Recovery struct {
	Steps []entry.Recovery `json:"steps"`
}

// Error is what a request that fails is answered with.
type Error struct {
	Error string `json:"error"`
}

// Printable is s with anything a terminal would act on, or that would reorder
// what is shown, replaced: control characters, C1 codes and bidirectional
// overrides. A file name can hold any of them.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), r >= 0x200e && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == unicode.ReplacementChar:
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}
