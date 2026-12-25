// Package ledger is Haven's record of what it decided, for one asset: an
// append-only chain of records, each naming the hash of the one before, kept in
// ARK in a locked set.
//
// A record is one line of JSON in a canonical form: the form encoding/json writes
// for a Record, and no other spelling of the same values. Its hash is the SHA-256
// of the line, which is also the name ARK gives the chunk that holds it. A record
// may carry evidence: named blobs (the samples the analyzer measured, an agent's
// report) kept beside it and named in it by hash, so the chain covers them too.
package ledger

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/haven/asset"
)

// Hash names a record (the SHA-256 of its line) or a piece of evidence.
type Hash = chunk.Hash

// Kind is what a record says.
type Kind string

const (
	// KindAsset: the asset was registered, or its policy changed.
	KindAsset Kind = "asset"
	// KindSnapshot: a snapshot was committed to the asset's set.
	KindSnapshot Kind = "snapshot"
	// KindReport: an agent's report on a snapshot. A hint, not a witness.
	KindReport Kind = "report"
	// KindCanary: canaries were found planted in a snapshot.
	KindCanary Kind = "canary"
	// KindVerdict: the analyzer's score of a snapshot, with its evidence.
	KindVerdict Kind = "verdict"
	// KindIncident: an incident was opened, changed or closed.
	KindIncident Kind = "incident"
	// KindIsolation: snapshots were isolated: locked and kept from restores.
	KindIsolation Kind = "isolation"
	// KindPlan: a recovery plan was made.
	KindPlan Kind = "plan"
	// KindApproval: a person approved (or refused) a plan.
	KindApproval Kind = "approval"
	// KindRecovery: a recovery reached a step: clean room, verified, cut over, failed.
	KindRecovery Kind = "recovery"
	// KindNote: anything else worth keeping, such as an investigator's account.
	KindNote Kind = "note"
	// KindDismissal: a person said an incident was a false alarm; once enough
	// have, it is dismissed.
	KindDismissal Kind = "dismissal"
)

var kinds = []Kind{KindAsset, KindSnapshot, KindReport, KindCanary, KindVerdict, KindIncident, KindIsolation, KindPlan, KindApproval, KindRecovery, KindNote, KindDismissal}

// Known reports whether k is a kind of record the ledger takes.
func (k Kind) Known() bool { return slices.Contains(kinds, k) }

// Record is one entry of the ledger.
type Record struct {
	Seq int64 `json:"seq"`
	// Prev is the hash of the record before; zero for the first.
	Prev  Hash      `json:"prev"`
	At    time.Time `json:"at"`
	Asset string    `json:"asset"`
	Kind  Kind      `json:"kind"`
	// Body is what the record says, a JSON object whose shape depends on the kind.
	Body json.RawMessage `json:"body"`
	// Evidence names the blobs kept with the record, sorted by name.
	Evidence []Ref `json:"evidence,omitempty"`
	// Sig is the control plane's Ed25519 signature of the record's line without
	// it (see Signed).
	Sig []byte `json:"sig,omitempty"`
}

// Ref names one piece of evidence.
type Ref struct {
	Name string `json:"name"`
	Hash Hash   `json:"hash"`
	Size int64  `json:"size"`
}

const (
	// MaxLine is the most a record's line may be.
	MaxLine = 1 << 20
	// MaxEvidence is how many pieces of evidence one record may carry; each is at
	// most one ARK chunk.
	MaxEvidence = 32
)

// Encode writes r as its line, after checking it. Hash the line to name it.
func Encode(r Record) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	line, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(line) > MaxLine {
		return nil, fmt.Errorf("ledger: record %d is %d bytes, over %d", r.Seq, len(line), MaxLine)
	}
	return line, nil
}

// Parse reads a line, refusing anything but the canonical form Encode writes.
func Parse(line []byte) (Record, error) {
	var r Record
	if len(line) > MaxLine {
		return r, fmt.Errorf("ledger: a line of %d bytes", len(line))
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("ledger: %w", err)
	}
	if dec.More() {
		return r, errors.New("ledger: data after the record")
	}
	again, err := Encode(r)
	if err != nil {
		return r, err
	}
	if !bytes.Equal(again, line) {
		return r, fmt.Errorf("ledger: record %d is not in its canonical form", r.Seq)
	}
	return r, nil
}

func (r Record) check() error {
	switch {
	case r.Seq < 1:
		return fmt.Errorf("ledger: sequence number %d", r.Seq)
	case r.Seq == 1 && !r.Prev.IsZero():
		return errors.New("ledger: the first record names a record before it")
	case r.Seq > 1 && r.Prev.IsZero():
		return fmt.Errorf("ledger: record %d does not name the one before", r.Seq)
	case r.At.IsZero() || r.At.Location() != time.UTC:
		return fmt.Errorf("ledger: record %d has no time, or one not in UTC", r.Seq)
	case !r.Kind.Known():
		return fmt.Errorf("ledger: record %d is of an unknown kind %q", r.Seq, r.Kind)
	case len(r.Evidence) > MaxEvidence:
		return fmt.Errorf("ledger: record %d carries %d pieces of evidence, over %d", r.Seq, len(r.Evidence), MaxEvidence)
	}
	if err := asset.CheckName(r.Asset); err != nil {
		return fmt.Errorf("ledger: record %d: %w", r.Seq, err)
	}
	if len(r.Body) == 0 || r.Body[0] != '{' || !json.Valid(r.Body) {
		return fmt.Errorf("ledger: record %d's body is not a JSON object", r.Seq)
	}
	for i, e := range r.Evidence {
		if err := checkEvidenceName(e.Name); err != nil {
			return fmt.Errorf("ledger: record %d: %w", r.Seq, err)
		}
		if i > 0 && r.Evidence[i-1].Name >= e.Name {
			return fmt.Errorf("ledger: record %d's evidence is not sorted by name, or names one twice", r.Seq)
		}
		if e.Size < 0 || e.Size > chunk.Max || e.Hash.IsZero() {
			return fmt.Errorf("ledger: record %d: evidence %s of %d bytes", r.Seq, e.Name, e.Size)
		}
	}
	return nil
}

// checkEvidenceName: 1 to 64 characters of a-z, 0-9, '.', '-', '_', as asset names,
// since the name is part of a path in ARK.
func checkEvidenceName(s string) error {
	if err := asset.CheckName(s); err != nil {
		return fmt.Errorf("evidence: %w", err)
	}
	return nil
}

// signedText is what a record's signature covers: its line without the signature,
// under a label that keeps it from meaning anything anywhere else.
func signedText(r Record) ([]byte, error) {
	r.Sig = nil
	line, err := Encode(r)
	if err != nil {
		return nil, err
	}
	return append([]byte("haven ledger record\x00"), line...), nil
}

// Signed is r signed with key.
func Signed(r Record, key ed25519.PrivateKey) (Record, error) {
	text, err := signedText(r)
	if err != nil {
		return r, err
	}
	r.Sig = ed25519.Sign(key, text)
	return r, nil
}

// ErrSignature is a record that is not signed by the ledger's key.
var ErrSignature = errors.New("ledger: a record not signed by the control plane's key")

// Verify checks r's signature against the control plane's public key.
func Verify(r Record, pub ed25519.PublicKey) error {
	if len(r.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("record %d: %w", r.Seq, ErrSignature)
	}
	text, err := signedText(r)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, text, r.Sig) {
		return fmt.Errorf("record %d: %w", r.Seq, ErrSignature)
	}
	return nil
}

// Decode unmarshals the record's body into v.
func (r Record) Decode(v any) error {
	dec := json.NewDecoder(bytes.NewReader(r.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("ledger: record %d (%s): %w", r.Seq, r.Kind, err)
	}
	return nil
}
