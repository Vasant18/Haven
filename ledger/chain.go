package ledger

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Vasant18/ark/chunk"
)

// ErrForked is a ledger with two different records at one place: two writers, or
// a forgery.
var ErrForked = errors.New("ledger: the chain has forked")

// Chain is a ledger's records, checked: numbered from one without a gap, each
// naming the hash of the one before, in time order, all of one asset, each signed
// by the control plane's key.
type Chain struct {
	asset  string
	key    Key
	recs   []Record
	hashes []Hash
}

// Key is the control plane's key pair: Public checks every record, Private signs
// new ones. A chain without Private can be read, not added to.
type Key struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}

// NewChain is an empty chain for an asset.
func NewChain(asset string, key Key) *Chain { return &Chain{asset: asset, key: key} }

// Load replaces the chain with lines, which must be the records 1, 2, ... in order.
func (c *Chain) Load(lines [][]byte) error {
	next := &Chain{asset: c.asset, key: c.key}
	for i, line := range lines {
		r, err := Parse(line)
		if err != nil {
			return err
		}
		if err := next.fits(r); err != nil {
			return fmt.Errorf("ledger: line %d: %w", i+1, err)
		}
		next.recs = append(next.recs, r)
		next.hashes = append(next.hashes, chunk.Sum(line))
	}
	*c = *next
	return nil
}

// fits says whether r can be the next record.
func (c *Chain) fits(r Record) error {
	if err := Verify(r, c.key.Public); err != nil {
		return err
	}
	if r.Asset != c.asset {
		return fmt.Errorf("record %d is of asset %q, the ledger is %q's", r.Seq, r.Asset, c.asset)
	}
	if want := int64(len(c.recs)) + 1; r.Seq != want {
		return fmt.Errorf("record %d where %d belongs", r.Seq, want)
	}
	if n := len(c.recs); n > 0 {
		if r.Prev != c.hashes[n-1] {
			return fmt.Errorf("record %d names %s as the one before, which is %s: %w", r.Seq, r.Prev, c.hashes[n-1], ErrForked)
		}
		if r.At.Before(c.recs[n-1].At) {
			return fmt.Errorf("record %d is dated %v, before record %d (%v)", r.Seq, r.At, n, c.recs[n-1].At)
		}
	}
	return nil
}

// Next fills in r's number, the hash before it and, if r has none, its time (now,
// or the last record's if the clock is behind it), and returns it with its line and
// hash. The chain is unchanged until Add.
func (c *Chain) Next(r Record, now time.Time) (Record, []byte, Hash, error) {
	r.Asset = c.asset
	r.Seq = int64(len(c.recs)) + 1
	r.Prev = Hash{}
	if n := len(c.recs); n > 0 {
		r.Prev = c.hashes[n-1]
	}
	if r.At.IsZero() {
		r.At = now.UTC().Truncate(time.Microsecond)
		if n := len(c.recs); n > 0 && r.At.Before(c.recs[n-1].At) {
			r.At = c.recs[n-1].At
		}
	}
	if c.key.Private == nil {
		return r, nil, Hash{}, errors.New("ledger: opened without the key to sign with")
	}
	r, err := Signed(r, c.key.Private)
	if err != nil {
		return r, nil, Hash{}, err
	}
	if err := c.fits(r); err != nil {
		return r, nil, Hash{}, err
	}
	line, err := Encode(r)
	if err != nil {
		return r, nil, Hash{}, err
	}
	return r, line, chunk.Sum(line), nil
}

// Add appends a record Next made.
func (c *Chain) Add(r Record, h Hash) {
	c.recs = append(c.recs, r)
	c.hashes = append(c.hashes, h)
}

// Len is how many records there are.
func (c *Chain) Len() int { return len(c.recs) }

// Head is the hash of the last record; zero if there is none.
func (c *Chain) Head() Hash {
	if len(c.hashes) == 0 {
		return Hash{}
	}
	return c.hashes[len(c.hashes)-1]
}

// Records is a copy of the records.
func (c *Chain) Records() []Record { return slices.Clone(c.recs) }

// Get is record seq and its hash.
func (c *Chain) Get(seq int64) (Record, Hash, bool) {
	if seq < 1 || seq > int64(len(c.recs)) {
		return Record{}, Hash{}, false
	}
	return c.recs[seq-1], c.hashes[seq-1], true
}
