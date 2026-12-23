// Package agentapi is what an agent and the control plane say to each other.
//
// The agent asks for work (GET /v1/agent/work, a long poll) and says what it did
// (POST /v1/agent/done), with its own token as a bearer token. That token lets it
// do nothing else: not approve, forget or judge. In a recovery a person approved,
// it reads the tree's chunks from the control plane, which hands out no others.
//
// The agent never holds the ARK cluster's token. A task brings the storage nodes
// and a put-only token, with which the agent can store chunks and ask whether one
// is held, and nothing else; the agent sends the snapshot's manifest back, and the
// control plane, which opened the upload session before handing the task out,
// checks it and commits it.
package agentapi

import (
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/place"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/snapshot"
)

const (
	WorkPath = "/v1/agent/work"
	DonePath = "/v1/agent/done"
	// BeatPath is where an agent says, every Beat, that it is still at a task: one
	// it falls silent on is taken back and handed out again.
	BeatPath = "/v1/agent/beat"
	// ChunkPath is where a recovery's chunks are read, by hash: only those of the
	// tree approved, and only while its clean room is due.
	ChunkPath = "/v1/agent/recoveries/{id}/chunks/{hash}"
)

// What a task is.
const (
	KindSnapshot = ""        // take a snapshot
	KindRestore  = "restore" // write a recovery's clean room and read it back
	KindCutover  = "cutover" // put the clean room in the target's place
)

// Task is a snapshot to take, or a step of a recovery.
type Task struct {
	ID    string      `json:"id"`
	Kind  string      `json:"kind,omitempty"`
	Asset asset.Asset `json:"asset"`
	// Recovery is the recovery a restore or a cutover is of.
	Recovery *Recovery `json:"recovery,omitempty"`
	// Baits are canaries to plant first, until the control plane has seen them in
	// a snapshot.
	Baits []canary.Bait `json:"baits,omitempty"`
	// Nodes are where to send chunks, with PutToken; each chunk goes to Replicas of
	// them and needs Writes.
	Nodes    []place.Member `json:"nodes"`
	PutToken string         `json:"put_token"`
	Replicas int            `json:"replicas"`
	Writes   int            `json:"writes"`
}

// Recovery is what an agent is told of a recovery: its id, which names the clean
// room and where the old tree is kept, and the tree to restore.
type Recovery struct {
	ID   string     `json:"id"`
	Tree chunk.Hash `json:"tree"`
}

// Beat is how often an agent working on a task says so.
const Beat = 20 * time.Second

// Working is what an agent says while it is at a task.
type Working struct {
	Task  string `json:"task"`
	Asset string `json:"asset"`
}

// Work is what an agent is given to do: nothing, if no snapshot is due.
type Work struct {
	Tasks []Task `json:"tasks"`
}

// Done is what an agent did with a task: a snapshot committed, with its report,
// or an error.
type Done struct {
	Task     string     `json:"task"`
	Asset    string     `json:"asset"`
	Snapshot chunk.Hash `json:"snapshot,omitzero"`
	// Manifest is the snapshot's manifest; its hash is Snapshot.
	Manifest []byte           `json:"manifest,omitempty"`
	Report   *snapshot.Report `json:"report,omitempty"`
	// Restored is a clean room written and read back; CutOver, a cutover done.
	Restored *Restored `json:"restored,omitempty"`
	CutOver  bool      `json:"cut_over,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// Restored is what an agent read back from a clean room, and what the scanner the
// host runs over it said, if there is one.
type Restored struct {
	Tree        chunk.Hash `json:"tree"`
	Files       int        `json:"files"`
	Bytes       int64      `json:"bytes"`
	Scanner     string     `json:"scanner,omitempty"`
	ScannerOK   bool       `json:"scanner_ok,omitempty"`
	ScannerSaid string     `json:"scanner_said,omitempty"`
}

// MaxDone is the largest Done the control plane reads: a manifest of one chunk,
// in base64, and a report.
const MaxDone = 16 << 20

// What the control plane answers a Done with, besides 204 (committed and
// recorded): ErrSwept, as the body of a 409, means the upload overlapped a sweep of
// ARK's collection and nothing was committed; the next task takes it again.
const ErrSwept = "swept: take the snapshot again"
