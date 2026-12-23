package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
)

// isolateAll isolates every snapshot judged not clean that has not been yet, and
// opens the incident if it is not: after a crash between the verdict and either,
// the next tick does it.
func (s *Server) isolateAll(ctx context.Context, t *tracked) error {
	done := map[chunk.Hash]bool{}
	var pending []entry.Verdict
	for _, r := range t.ledger.Records() {
		switch r.Kind {
		case ledger.KindIsolation:
			var i entry.Isolation
			if err := r.Decode(&i); err != nil {
				return err
			}
			done[i.Snapshot] = true
		case ledger.KindVerdict:
			var v entry.Verdict
			if err := r.Decode(&v); err != nil {
				return err
			}
			if v.Verdict != entry.Clean {
				pending = append(pending, v)
			}
		}
	}
	for _, v := range pending {
		if !done[v.Snapshot] {
			if err := s.isolate(ctx, t, v); err != nil {
				return fmt.Errorf("isolating %s: %w", v.Snapshot, err)
			}
		}
	}
	if len(pending) > 0 {
		return s.openIncident(ctx, t)
	}
	return nil
}

// isolate locks the snapshot a verdict was on, and the IsolateBefore snapshots
// recorded before it, for the asset's ledger lock, and records it. ARK's locks
// only grow: one already longer is left as it is.
func (s *Server) isolate(ctx context.Context, t *tracked, v entry.Verdict) error {
	var order []chunk.Hash
	at := -1
	for _, r := range t.ledger.Records() {
		if r.Kind != ledger.KindSnapshot {
			continue
		}
		var sn entry.Snapshot
		if err := r.Decode(&sn); err != nil {
			return err
		}
		order = append(order, sn.ID)
		if sn.ID == v.Snapshot && at < 0 {
			at = len(order) - 1
		}
	}
	if at < 0 {
		return errors.New("the snapshot is not in the ledger")
	}
	ids := order[max(0, at-s.cfg.IsolateBefore) : at+1]
	bs, err := s.cfg.Conn.Meta.Backups(ctx, t.asset.SnapshotSet())
	if err != nil {
		return err
	}
	have := map[chunk.Hash]meta.Backup{}
	for _, b := range bs {
		have[b.ID] = b
	}
	// ARK's clock, not the schedule's: a lock is a time on the leader.
	until := time.Now().UTC().Add(t.asset.Policy.LedgerLock.D()).Truncate(time.Second)
	rec := entry.Isolation{Snapshot: v.Snapshot, Verdict: v.Verdict, Until: until}
	for _, id := range ids {
		b, ok := have[id]
		if !ok {
			rec.Missing = append(rec.Missing, id)
			continue
		}
		if b.LockUntil.Before(until) {
			if err := s.cfg.Conn.Meta.Lock(ctx, t.asset.SnapshotSet(), id, until); err != nil {
				return err
			}
		}
		rec.Locked = append(rec.Locked, id)
	}
	if _, _, err := t.ledger.Append(ctx, ledger.KindIsolation, rec, nil); err != nil {
		return err
	}
	s.cfg.Logf("asset %s: isolated snapshot %s (%s) and the %d before it, until %s", t.asset.Name, v.Snapshot, v.Verdict, len(rec.Locked)-1, until.Format(time.DateOnly))
	return nil
}
