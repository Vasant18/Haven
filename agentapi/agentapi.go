// Package agentapi is what an agent and the control plane say to each other.
//
// The agent asks for work (GET /v1/agent/work, a long poll) and says what it did
// (POST /v1/agent/done), with its own token as a bearer token. That token lets it
// do nothing else: not approve, restore, forget or judge.
//
// The agent never holds the ARK cluster's token. A task brings the storage nodes
// and a put-only token, with which the agent can store chunks and ask whether one
// is held, and nothing else; the agent sends the snapshot's manifest back, and the
// control plane, which opened the upload session before handing the task out,
// checks it and commits it.
package agentapi

import (
	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/place"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/snapshot"
)

const (
	WorkPath = "/v1/agent/work"
	DonePath = "/v1/agent/done"
)

// Task is a snapshot to take.
type Task struct {
	ID    string      `json:"id"`
	Asset asset.Asset `json:"asset"`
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
	Error    string           `json:"error,omitempty"`
}

// MaxDone is the largest Done the control plane reads: a manifest of one chunk,
// in base64, and a report.
const MaxDone = 16 << 20

// What the control plane answers a Done with, besides 204 (committed and
// recorded): ErrSwept, as the body of a 409, means the upload overlapped a sweep of
// ARK's collection and nothing was committed; the next task takes it again.
const ErrSwept = "swept: take the snapshot again"
