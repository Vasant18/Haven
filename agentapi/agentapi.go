// Package agentapi is what an agent and the control plane say to each other.
//
// The agent asks for work (GET /v1/agent/work, a long poll) and says what it did
// (POST /v1/agent/done), with its own token as a bearer token. That token lets it
// do nothing else: not approve, restore, forget or judge.
package agentapi

import (
	"github.com/Vasant18/ark/chunk"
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
}

// Work is what an agent is given to do: nothing, if no snapshot is due.
type Work struct {
	Tasks []Task `json:"tasks"`
}

// Done is what an agent did with a task: a snapshot committed, with its report,
// or an error.
type Done struct {
	Task     string           `json:"task"`
	Asset    string           `json:"asset"`
	Snapshot chunk.Hash       `json:"snapshot,omitzero"`
	Report   *snapshot.Report `json:"report,omitempty"`
	Error    string           `json:"error,omitempty"`
}

// MaxDone is the largest Done the control plane reads.
const MaxDone = 4 << 20
