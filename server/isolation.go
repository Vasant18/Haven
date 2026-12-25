package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
// recorded before it, for the asset's isolation hold, and records it. The hold is
// short: while the incident is open Haven renews it. ARK's locks only grow: one
// already longer is left as it is.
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
	until := time.Now().UTC().Add(t.asset.Policy.IsolationHold.D()).Truncate(time.Second)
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

// holds keeps an incident's snapshots held for as long as it needs them: it
// finishes a dismissal that stopped half way, renews the hold of an open incident
// before it runs out, and gives the snapshots of an incident that was recovered
// from the evidence lock. A dismissed incident gets nothing: its hold lapses.
func (s *Server) holds(ctx context.Context, t *tracked) error {
	if err := s.closeDismissed(ctx, t); err != nil {
		return err
	}
	inc, seq, ok := latestIncident(t.ledger)
	if !ok {
		return nil
	}
	switch {
	case inc.Status == "open":
		return s.renew(ctx, t, inc, seq)
	case inc.Outcome == entry.OutcomeRecovered:
		return s.keepAsEvidence(ctx, t, inc, seq)
	}
	return nil
}

// held is the snapshots an incident holds: the ones its isolations locked, from
// the isolation of its first snapshot on.
func held(l *ledger.Ledger, inc entry.Incident) ([]chunk.Hash, error) {
	var ids []chunk.Hash
	started := false
	for _, r := range l.Records() {
		var i entry.Isolation
		if r.Kind != ledger.KindIsolation {
			continue
		}
		if err := r.Decode(&i); err != nil {
			return nil, err
		}
		if i.Snapshot == inc.First && !i.Renewal && !i.Evidence {
			started = true
		}
		if !started {
			continue
		}
		for _, id := range i.Locked {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids, nil
}

// holdUntil is when an incident's hold ends if nothing renews it.
func holdUntil(l *ledger.Ledger, inc entry.Incident) time.Time {
	var until time.Time
	started := false
	for _, r := range l.Records() {
		var i entry.Isolation
		if r.Kind != ledger.KindIsolation || r.Decode(&i) != nil {
			continue
		}
		if i.Snapshot == inc.First && !i.Renewal && !i.Evidence {
			started = true
		}
		if started && !i.Evidence && i.Until.After(until) {
			until = i.Until
		}
	}
	return until
}

// renew extends the hold of an open incident to a whole hold from now when any
// snapshot of it has less than half a hold left.
func (s *Server) renew(ctx context.Context, t *tracked, inc entry.Incident, seq int64) error {
	ids, err := held(t.ledger, inc)
	if err != nil || len(ids) == 0 {
		return err
	}
	hold := t.asset.Policy.IsolationHold.D()
	bs, err := s.cfg.Conn.Meta.Backups(ctx, t.asset.SnapshotSet())
	if err != nil {
		return err
	}
	// ARK's clock, as in isolate.
	now := time.Now().UTC()
	low := false
	for _, b := range bs {
		if slices.Contains(ids, b.ID) && b.LockUntil.Sub(now) < hold/2 {
			low = true
		}
	}
	if !low {
		return nil
	}
	until := now.Add(hold).Truncate(time.Second)
	rec, err := s.extend(ctx, t, ids, until)
	if err != nil {
		return err
	}
	rec.Snapshot, rec.Renewal = inc.First, true
	if _, _, err := t.ledger.Append(ctx, ledger.KindIsolation, rec, nil); err != nil {
		return err
	}
	s.cfg.Logf("asset %s: the incident is open: the hold on %d snapshots is renewed until %s", t.asset.Name, len(rec.Locked), until.Format(time.DateOnly))
	return nil
}

// keepAsEvidence gives the snapshots of an incident that was recovered from the
// asset's evidence lock, once. Recovery closes the incident first, so a crash
// between the two leaves it for the next tick.
func (s *Server) keepAsEvidence(ctx context.Context, t *tracked, inc entry.Incident, seq int64) error {
	for _, r := range t.ledger.Records() {
		var i entry.Isolation
		if r.Kind == ledger.KindIsolation && r.Seq > seq && r.Decode(&i) == nil && i.Evidence {
			return nil
		}
	}
	ids, err := held(t.ledger, inc)
	if err != nil || len(ids) == 0 {
		return err
	}
	until := time.Now().UTC().Add(t.asset.Policy.EvidenceLock.D()).Truncate(time.Second)
	rec, err := s.extend(ctx, t, ids, until)
	if err != nil {
		return err
	}
	rec.Snapshot, rec.Evidence = inc.First, true
	if _, _, err := t.ledger.Append(ctx, ledger.KindIsolation, rec, nil); err != nil {
		return err
	}
	s.cfg.Logf("asset %s: recovered from: %d snapshots are kept as evidence until %s", t.asset.Name, len(rec.Locked), until.Format(time.DateOnly))
	return nil
}

// extend locks the snapshots that are still there until the time, and says which
// were and which were not.
func (s *Server) extend(ctx context.Context, t *tracked, ids []chunk.Hash, until time.Time) (entry.Isolation, error) {
	rec := entry.Isolation{Until: until}
	bs, err := s.cfg.Conn.Meta.Backups(ctx, t.asset.SnapshotSet())
	if err != nil {
		return rec, err
	}
	have := map[chunk.Hash]meta.Backup{}
	for _, b := range bs {
		have[b.ID] = b
	}
	for _, id := range ids {
		b, ok := have[id]
		if !ok {
			rec.Missing = append(rec.Missing, id)
			continue
		}
		if b.LockUntil.Before(until) {
			if err := s.cfg.Conn.Meta.Lock(ctx, t.asset.SnapshotSet(), id, until); err != nil {
				return rec, err
			}
		}
		rec.Locked = append(rec.Locked, id)
	}
	return rec, nil
}
