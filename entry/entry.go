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
