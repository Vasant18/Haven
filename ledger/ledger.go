package ledger

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/Vasant18/ark/chunk"
)

// ErrConflict is an append that another writer got in before: the ledger has a
// record at that place already. Refresh, and try again if it still applies.
var ErrConflict = errors.New("ledger: another writer has appended to this ledger")

// Stored is one record as a backend has it: its line, and the evidence kept with
// it by name.
type Stored struct {
	Seq      int64
	Line     []byte
	Evidence map[string]Hash
}

// Backend keeps a ledger's records. A backend need not refuse a fork: Load may
// return two different lines for one place, and the ledger refuses them.
type Backend interface {
	// Load is every record kept, in any order.
	Load(ctx context.Context) ([]Stored, error)
	// Commit keeps record seq's line and its evidence. It fails with ErrConflict if
	// it can see a record at seq or after already.
	Commit(ctx context.Context, seq int64, line []byte, evidence map[string][]byte) error
	// Fetch is a piece of evidence by its hash.
	Fetch(ctx context.Context, h Hash) ([]byte, error)
	// Describe says where the ledger is, for messages.
	Describe() string
}

// Ledger is one asset's ledger. It is safe for concurrent use; there should be
// one writer, and a second is noticed (ErrConflict) or, if two commit at once,
// leaves a fork that every later Open refuses.
type Ledger struct {
	b     Backend
	asset string
	key   Key
	// Now is the clock records are dated by.
	Now func() time.Time

	mu    sync.Mutex
	chain *Chain
}

// Open reads an asset's ledger from b and checks it: every record in its place,
// the chain whole and unforked, and the evidence each record names kept with it
// and nothing else.
func Open(ctx context.Context, b Backend, asset string, key Key) (*Ledger, error) {
	if len(key.Public) != ed25519.PublicKeySize {
		return nil, errors.New("ledger: a ledger needs the control plane's public key")
	}
	l := &Ledger{b: b, asset: asset, key: key, Now: time.Now, chain: NewChain(asset, key)}
	if err := l.Refresh(ctx); err != nil {
		return nil, err
	}
	return l, nil
}

// Refresh reads the ledger again, for records another writer appended.
func (l *Ledger) Refresh(ctx context.Context) error {
	stored, err := l.b.Load(ctx)
	if err != nil {
		return fmt.Errorf("ledger %s: %w", l.b.Describe(), err)
	}
	chain, err := check(l.asset, l.key, stored)
	if err != nil {
		return fmt.Errorf("ledger %s: %w", l.b.Describe(), err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := l.chain.Len(); n > 0 {
		if _, h, ok := chain.Get(int64(n)); !ok || h != l.chain.Head() {
			return fmt.Errorf("ledger %s: the records read now do not continue the ones read before: %w", l.b.Describe(), ErrForked)
		}
	}
	l.chain = chain
	return nil
}

func check(asset string, key Key, stored []Stored) (*Chain, error) {
	bySeq := map[int64]Stored{}
	for _, s := range stored {
		if s.Seq < 1 {
			return nil, fmt.Errorf("a record at place %d", s.Seq)
		}
		if old, ok := bySeq[s.Seq]; ok {
			if string(old.Line) != string(s.Line) {
				return nil, fmt.Errorf("two different records at place %d: %w", s.Seq, ErrForked)
			}
			if !maps.Equal(old.Evidence, s.Evidence) {
				return nil, fmt.Errorf("record %d is kept twice with different evidence", s.Seq)
			}
			continue
		}
		bySeq[s.Seq] = s
	}
	lines := make([][]byte, 0, len(bySeq))
	for seq := int64(1); seq <= int64(len(bySeq)); seq++ {
		s, ok := bySeq[seq]
		if !ok {
			return nil, fmt.Errorf("records up to %d are kept but not %d: the ledger is not whole", slices.Max(slices.Collect(maps.Keys(bySeq))), seq)
		}
		lines = append(lines, s.Line)
	}
	chain := NewChain(asset, key)
	if err := chain.Load(lines); err != nil {
		return nil, err
	}
	for _, r := range chain.recs {
		named := map[string]Hash{}
		for _, e := range r.Evidence {
			named[e.Name] = e.Hash
		}
		if !maps.Equal(named, bySeq[r.Seq].Evidence) {
			return nil, fmt.Errorf("record %d names evidence %v and %v is kept with it", r.Seq, slices.Sorted(maps.Keys(named)), slices.Sorted(maps.Keys(bySeq[r.Seq].Evidence)))
		}
	}
	return chain, nil
}

// Append adds a record of kind, saying body (a value marshalled as JSON, or a
// json.RawMessage), with evidence kept beside it. It returns the record as kept,
// and its hash.
func (l *Ledger) Append(ctx context.Context, kind Kind, body any, evidence map[string][]byte) (Record, Hash, error) {
	raw, ok := body.(json.RawMessage)
	if !ok {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return Record{}, Hash{}, fmt.Errorf("ledger: the body of a %s record: %w", kind, err)
		}
	}
	r := Record{Kind: kind, Body: raw}
	for _, name := range slices.Sorted(maps.Keys(evidence)) {
		data := evidence[name]
		r.Evidence = append(r.Evidence, Ref{Name: name, Hash: chunk.Sum(data), Size: int64(len(data))})
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r, line, h, err := l.chain.Next(r, l.Now())
	if err != nil {
		return r, h, err
	}
	if err := l.b.Commit(ctx, r.Seq, line, evidence); err != nil {
		return r, h, fmt.Errorf("ledger %s: record %d: %w", l.b.Describe(), r.Seq, err)
	}
	// What is kept is the canonical line, so the record handed back is read from it.
	r, err = Parse(line)
	if err != nil {
		return r, h, err
	}
	l.chain.Add(r, h)
	return r, h, nil
}

// Asset is the asset whose ledger this is.
func (l *Ledger) Asset() string { return l.asset }

// Records is a copy of every record, in order.
func (l *Ledger) Records() []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chain.Records()
}

// Len is how many records there are.
func (l *Ledger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chain.Len()
}

// Head is the hash of the last record; zero if there is none.
func (l *Ledger) Head() Hash {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chain.Head()
}

// Get is record seq and its hash.
func (l *Ledger) Get(seq int64) (Record, Hash, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chain.Get(seq)
}

// Evidence is the piece of evidence called name that record seq carries, checked
// against the hash and size the record gives.
func (l *Ledger) Evidence(ctx context.Context, seq int64, name string) ([]byte, error) {
	l.mu.Lock()
	r, _, ok := l.chain.Get(seq)
	l.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("ledger: no record %d", seq)
	}
	i := slices.IndexFunc(r.Evidence, func(e Ref) bool { return e.Name == name })
	if i < 0 {
		return nil, fmt.Errorf("ledger: record %d carries no evidence called %q", seq, name)
	}
	return l.fetch(ctx, r.Evidence[i])
}

func (l *Ledger) fetch(ctx context.Context, e Ref) ([]byte, error) {
	data, err := l.b.Fetch(ctx, e.Hash)
	if err != nil {
		return nil, fmt.Errorf("ledger: evidence %s: %w", e.Name, err)
	}
	if chunk.Sum(data) != e.Hash || int64(len(data)) != e.Size {
		return nil, fmt.Errorf("ledger: evidence %s is not the %d bytes its record names", e.Name, e.Size)
	}
	return data, nil
}

// Verified is what Verify found.
type Verified struct {
	Records  int
	Evidence int
	Head     Hash
}

// Verify reads every piece of evidence and checks it against its record. The
// chain itself was checked when it was read.
func (l *Ledger) Verify(ctx context.Context) (Verified, error) {
	recs, head := l.Records(), l.Head()
	v := Verified{Records: len(recs), Head: head}
	for _, r := range recs {
		for _, e := range r.Evidence {
			if _, err := l.fetch(ctx, e); err != nil {
				return v, fmt.Errorf("record %d: %w", r.Seq, err)
			}
			v.Evidence++
		}
	}
	return v, nil
}

// Compacter is a backend that keeps records in a short-lived form first and writes
// them in a lasting one from time to time, as ARK does.
type Compacter interface {
	Compact(ctx context.Context) error
}

// Compact asks the backend to write what it holds in its lasting form now, if it
// has one.
func (l *Ledger) Compact(ctx context.Context) error {
	c, ok := l.b.(Compacter)
	if !ok {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return c.Compact(ctx)
}
