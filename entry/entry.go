// Package entry is what Haven's ledger records say: the body of each kind of
// record, as the part of Haven that writes it and the parts that read it agree.
package entry

import (
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
)

// Asset is a ledger.KindAsset record: the asset as it is registered from now on.
type Asset struct {
	Asset asset.Asset `json:"asset"`
}

// Snapshot is a ledger.KindSnapshot record: a backup found in the asset's set in
// ARK's catalog. It is recorded from the catalog, whoever committed it.
type Snapshot struct {
	ID    chunk.Hash `json:"id"`
	At    time.Time  `json:"at"` // when the catalog committed it
	Files int        `json:"files"`
	Bytes int64      `json:"bytes"`
}

// Report is a ledger.KindReport record: an agent's report on a snapshot, in sum.
// The whole report is the record's evidence, named ReportEvidence.
type Report struct {
	Snapshot     chunk.Hash `json:"snapshot"`
	Host         string     `json:"host"`
	Files        int        `json:"files"`
	Bytes        int64      `json:"bytes"`
	First        bool       `json:"first,omitempty"`
	Added        int        `json:"added"`
	Modified     int        `json:"modified"`
	Deleted      int        `json:"deleted"`
	Renamed      int        `json:"renamed"`
	BecameRandom int        `json:"became_random"`
}

// ReportEvidence is the name a report is kept under.
const ReportEvidence = "report.json"

// Canary is a ledger.KindCanary record: canaries found in a snapshot, by name and
// contents, from the snapshot's manifest in ARK.
type Canary struct {
	Snapshot chunk.Hash       `json:"snapshot"`
	Canaries []canary.Planted `json:"canaries"`
}

// Failure is a ledger.KindNote record of a snapshot that was not taken: one an
// agent said it could not take ("snapshot failed"), or one whose manifest named
// chunks the cluster does not hold ("chunks missing").
type Failure struct {
	Note  string `json:"note"`
	Host  string `json:"host"`
	Task  string `json:"task"`
	Error string `json:"error"`
}

// Verdict is a ledger.KindVerdict record: the analyzer's judgement of a snapshot
// against the one before it, with what it measured as the record's evidence, named
// MeasurementsEvidence.
type Verdict struct {
	Snapshot chunk.Hash `json:"snapshot"`
	// Previous is the snapshot it was compared with; zero for the first.
	Previous chunk.Hash `json:"previous,omitzero"`
	// At is when the catalog committed the snapshot.
	At time.Time `json:"at"`
	// Rules names the version of the rules that judged it.
	Rules   string `json:"rules"`
	Score   int    `json:"score"`
	Verdict string `json:"verdict"`
	// Learning is a snapshot judged while the asset's baseline was still being
	// learned: only the rules that need no baseline can call it infected.
	Learning bool `json:"learning,omitempty"`
	// Teaches says whether the snapshot's numbers go into the baseline.
	Teaches  bool      `json:"teaches"`
	Findings []Finding `json:"findings,omitempty"`
	Stats    Stats     `json:"stats"`
	// Note says anything else worth saying: "the first snapshot", "sampled 1000 of
	// 4512 changed files".
	Note string `json:"note,omitempty"`
}

// The verdicts.
const (
	Clean    = "clean"
	Suspect  = "suspect"
	Infected = "infected"
)

// MeasurementsEvidence is the name a verdict's measurements are kept under.
const MeasurementsEvidence = "measurements.json"

// Finding is one rule that fired: what it saw, against which line.
type Finding struct {
	Rule   string  `json:"rule"`
	Points int     `json:"points"`
	Count  int     `json:"count"`
	Line   float64 `json:"line,omitempty"` // the count at which it calls a snapshot infected
	Says   string  `json:"says"`
	// Files are some of the files it saw, up to MaxFindingFiles.
	Files []string `json:"files,omitempty"`
}

// MaxFindingFiles is how many files a finding names.
const MaxFindingFiles = 20

// Stats are a snapshot's numbers, against the one before: what the baseline is
// learned from, and what the rules look at. Counts of what was measured are
// scaled up when only a sample of the changed files was measured.
type Stats struct {
	Files        int   `json:"files"`
	Changed      int   `json:"changed"`
	Added        int   `json:"added"`
	Modified     int   `json:"modified"`
	Deleted      int   `json:"deleted"`
	Moved        int   `json:"moved"`
	BytesChanged int64 `json:"bytes_changed"`
	// Measured is how many changed files had their contents measured.
	Measured int `json:"measured"`
	// BecameRandom: modified files whose contents are random and were not.
	BecameRandom int `json:"became_random"`
	// RewroteRandom: modified files random before and after, with other contents.
	RewroteRandom int `json:"rewrote_random"`
	// FormatLost: files that were random and started as a known kind of file (a
	// photo, an archive), and no longer start so.
	FormatLost int `json:"format_lost"`
	// RenamedRandom: files deleted and added again under a new or extra extension,
	// random where they were not.
	RenamedRandom int `json:"renamed_random"`
	// Unreplaced: deleted files that nothing added took the place of, by moving or
	// under a new or extra extension.
	Unreplaced int `json:"unreplaced"`
	// NewRandom: added files that are random, in directories that lost files
	// nothing replaced.
	NewRandom int `json:"new_random"`
	// Zeroed: files emptied or filled with zeros.
	Zeroed int `json:"zeroed"`
	// Partial: large files with part of their chunks kept and the changed part
	// random where it was not.
	Partial int `json:"partial"`
	// Notes: copies of a ransom note.
	Notes int `json:"notes"`
	// Canaries: canaries changed, moved or gone.
	Canaries int `json:"canaries"`
}

// Isolation is a ledger.KindIsolation record: a snapshot that was not judged clean,
// held as evidence, and the snapshots before it, held as what a recovery will be
// taken from, so that retention cannot take either while the incident is handled.
// A hold is a lock for the asset's isolation hold, renewed before it runs out for
// as long as the incident is open; a recovery that is cut over extends it to the
// evidence lock. An isolated snapshot is never restored but on purpose.
type Isolation struct {
	// Snapshot is the one the verdict was on, and Verdict what it was.
	Snapshot chunk.Hash `json:"snapshot"`
	Verdict  string     `json:"verdict"`
	Until    time.Time  `json:"until"`
	// Locked are the snapshots locked until then, the verdict's last; Missing, any
	// the catalog no longer had.
	Locked  []chunk.Hash `json:"locked"`
	Missing []chunk.Hash `json:"missing,omitempty"`
	// Renewal says the hold was extended while the incident was open; Evidence, that
	// a recovery was cut over and the snapshots were locked as the evidence of it.
	// Snapshot is then the incident's first not clean.
	Renewal  bool `json:"renewal,omitempty"`
	Evidence bool `json:"evidence,omitempty"`
}

// Incident is a ledger.KindIncident record: an incident opened, or what is known
// of it changed. Snapshots are named by id.
type Incident struct {
	Status string `json:"status"` // open, or closed
	// Outcome is how a closed incident ended: recovered or dismissed.
	Outcome string `json:"outcome,omitempty"`
	// First and Last are the first and the last verdict not clean in it.
	First chunk.Hash `json:"first"`
	Last  chunk.Hash `json:"last"`
	// Onset is the first snapshot of the attack; CleanPoint the newest snapshot
	// judged clean the margin before it, zero if there is none.
	Onset      chunk.Hash `json:"onset"`
	CleanPoint chunk.Hash `json:"clean_point,omitzero"`
	Why        []string   `json:"why"`
}

// How an incident ends.
const (
	OutcomeRecovered = "recovered"
	OutcomeDismissed = "dismissed"
)

// Dismissal is a ledger.KindDismissal record. A person, an operator, said the
// incident was a false alarm. It is bound to the state it was said about: the
// incident record, the newest snapshot, and the latest plan, so that what was
// approved is what is dismissed. Once as many distinct operators as the asset's
// policy asks have said it of the same state, a record with Done set closes the
// incident.
type Dismissal struct {
	// Incident is the incident's onset, IncidentSeq the record of it, Newest the
	// newest snapshot, Judged the seq of the latest verdict, and Plan the seq of
	// the latest plan (0 if none): the state the operator was shown.
	Incident    chunk.Hash `json:"incident"`
	IncidentSeq int64      `json:"incident_seq"`
	Newest      chunk.Hash `json:"newest"`
	Judged      int64      `json:"judged,omitempty"`
	Plan        int64      `json:"plan,omitempty"`
	Operator    string     `json:"operator"`
	Reason      string     `json:"reason"`
	// Teach says the asset's baseline may learn from the snapshots dismissed: that
	// this change is normal.
	Teach bool `json:"teach"`
	// Done is set on the record that dismissed the incident: Operators are those who
	// said so, Covered the snapshots not judged clean that it dismissed, and
	// HoldUntil when the hold on them ends, if it is not renewed.
	Done      bool         `json:"done,omitempty"`
	Operators []string     `json:"operators,omitempty"`
	Covered   []chunk.Hash `json:"covered,omitempty"`
	HoldUntil time.Time    `json:"hold_until,omitzero"`
}

// The evidence a plan record keeps: the plan, file by file; the tree it restores;
// and the tree with the files waiting for review.
const (
	PlanEvidence       = "plan.json"
	TreeEvidence       = "tree.json"
	ReviewTreeEvidence = "review-tree.json"
)

// Plan is a ledger.KindPlan record: a recovery planned from an incident's clean
// point, and what it costs.
type Plan struct {
	Base     chunk.Hash `json:"base"`
	Onset    chunk.Hash `json:"onset"`
	Newest   chunk.Hash `json:"newest"`
	Tree     chunk.Hash `json:"tree"`
	Review   chunk.Hash `json:"tree_with_review"`
	Files    int        `json:"files"`
	Later    int        `json:"later"`
	Differ   int        `json:"differ"`
	Bytes    int64      `json:"bytes"`
	Restored int        `json:"restored"`
	Waiting  int        `json:"waiting_for_review"`
}

// Approval is a ledger.KindApproval record: a person said yes or no to a plan.
type Approval struct {
	// Plan is the seq of the plan's record; Tree the tree approved, the plan's own
	// or the one with the files waiting for review.
	Plan     int64      `json:"plan"`
	Tree     chunk.Hash `json:"tree"`
	Review   bool       `json:"with_review,omitempty"`
	Operator string     `json:"operator"`
	Approve  bool       `json:"approve"`
}

// The steps of a recovery, in order; Failed ends one wherever it is.
const (
	StepApproved = "approved" // enough people approved: the clean room is due
	StepVerified = "verified" // the clean room was written, read back and judged clean
	StepCutOver  = "cut-over" // the clean room is the target; the old tree is kept
	StepFailed   = "failed"
)

// Recovery is a ledger.KindRecovery record: a recovery reached a step.
type Recovery struct {
	ID   string     `json:"id"`
	Plan int64      `json:"plan"`
	Step string     `json:"step"`
	Tree chunk.Hash `json:"tree"`
	// Target is the asset's directory; Room the clean room beside it; Old where
	// the tree it replaced is kept.
	Target string `json:"target"`
	Room   string `json:"room"`
	Old    string `json:"old"`
	// What the clean room held, read back by the agent; the scanner the host runs
	// over it, if any, and what it said.
	Files       int    `json:"files,omitempty"`
	Bytes       int64  `json:"bytes,omitempty"`
	Scanner     string `json:"scanner,omitempty"`
	ScannerSaid string `json:"scanner_said,omitempty"`
	// The analyzer's verdict on the tree, against the clean point.
	Verdict string   `json:"verdict,omitempty"`
	Score   int      `json:"score,omitempty"`
	Why     []string `json:"why,omitempty"`
}

// VerificationEvidence is what the analyzer measured of a recovery's tree.
const VerificationEvidence = "verification.json"

// AccountNote is the note of an investigator's account.
const AccountNote = "an investigator's account"

// Account is a ledger.KindNote record of an investigator's account of an
// incident: what a model said happened, held to the ledger. It decides nothing.
type Account struct {
	Note   string `json:"note"` // AccountNote
	Author string `json:"author"`
	// Onset names the incident it is of.
	Onset chunk.Hash `json:"onset"`
	Text  string     `json:"text"`
	// CleanPoint is the clean point it would choose, if it would; Agrees, whether
	// that is the one the code chose.
	CleanPoint chunk.Hash `json:"clean_point,omitzero"`
	Agrees     bool       `json:"agrees,omitempty"`
	// Rejected is what it said that the ledger does not bear out: a snapshot or a
	// file that is not the incident's, a clean point that is not a candidate.
	Rejected []string `json:"rejected,omitempty"`
}
