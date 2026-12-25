package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/plan"
)

// history is an asset's snapshots in the order the ledger recorded them, each with
// its latest verdict and the seq of the verdict's record; snapshots not yet
// judged are left off the end.
func history(l *ledger.Ledger) ([]plan.Snapshot, []int64, []canary.Planted, error) {
	var snaps []plan.Snapshot
	var seqs []int64
	verdicts := map[chunk.Hash]ledger.Record{}
	var canaries []canary.Planted
	dis := dismissed(l)
	for _, r := range l.Records() {
		switch r.Kind {
		case ledger.KindVerdict:
			var v entry.Verdict
			if err := r.Decode(&v); err != nil {
				return nil, nil, nil, err
			}
			verdicts[v.Snapshot] = r
		case ledger.KindCanary:
			var c entry.Canary
			if err := r.Decode(&c); err != nil {
				return nil, nil, nil, err
			}
			canaries = c.Canaries
		}
	}
	for _, r := range l.Records() {
		if r.Kind != ledger.KindSnapshot {
			continue
		}
		var sn entry.Snapshot
		if err := r.Decode(&sn); err != nil {
			return nil, nil, nil, err
		}
		vr, ok := verdicts[sn.ID]
		if !ok {
			break
		}
		var v entry.Verdict
		vr.Decode(&v)
		v = asDismissed(v, dis)
		snaps = append(snaps, plan.Snapshot{ID: sn.ID, At: sn.At, Verdict: v})
		seqs = append(seqs, vr.Seq)
	}
	return snaps, seqs, canaries, nil
}

// openIncident records the asset's latest incident, if it is new or its onset or
// clean point moved. Later alarms in the same incident add nothing.
func (s *Server) openIncident(ctx context.Context, t *tracked) error {
	snaps, _, _, err := history(t.ledger)
	if err != nil {
		return err
	}
	inc, err := plan.Find(snaps, plan.Options{Margin: t.asset.Policy.Margin})
	if errors.Is(err, plan.ErrNoIncident) {
		return nil
	}
	if err != nil {
		return err
	}
	rec := entry.Incident{Status: "open", First: snaps[inc.First].ID, Last: snaps[inc.Last].ID, Onset: snaps[inc.Onset].ID, Why: inc.Why}
	if inc.CleanPoint >= 0 {
		rec.CleanPoint = snaps[inc.CleanPoint].ID
	}
	if last, ok := lastIncident(t.ledger); ok && last.Onset == rec.Onset && last.CleanPoint == rec.CleanPoint {
		return nil
	}
	if _, _, err := t.ledger.Append(ctx, ledger.KindIncident, rec, nil); err != nil {
		return err
	}
	s.cfg.Logf("asset %s: incident open: onset %s, clean point %s", t.asset.Name, rec.Onset, rec.CleanPoint)
	return nil
}

func lastIncident(l *ledger.Ledger) (entry.Incident, bool) {
	var last entry.Incident
	found := false
	for _, r := range l.Records() {
		if r.Kind == ledger.KindIncident {
			if r.Decode(&last) == nil {
				found = true
			}
		}
	}
	return last, found
}

// Plan plans a recovery of the asset from its latest incident's clean point, reads
// what it needs from ARK and the ledger, and records it. It restores nothing.
func (s *Server) Plan(ctx context.Context, name string) (plan.Plan, int64, error) {
	s.mu.Lock()
	t := s.assets[name]
	s.mu.Unlock()
	if t == nil {
		return plan.Plan{}, 0, fmt.Errorf("no asset %q", name)
	}
	snaps, seqs, canaries, err := history(t.ledger)
	if err != nil {
		return plan.Plan{}, 0, err
	}
	inc, err := plan.Find(snaps, plan.Options{Margin: t.asset.Policy.Margin})
	if err != nil {
		return plan.Plan{}, 0, err
	}
	if inc.CleanPoint < 0 {
		return plan.Plan{}, 0, errors.New("no snapshot judged clean is far enough before the onset to recover from")
	}
	if last, ok := lastIncident(t.ledger); ok && last.Status != "open" && last.Onset == snaps[inc.Onset].ID {
		return plan.Plan{}, 0, errors.New("the incident is closed: it was recovered from")
	}
	cl, err := s.cfg.Conn.Chunks(ctx)
	if err != nil {
		return plan.Plan{}, 0, err
	}
	// The plan reads the snapshots from the clean point on, with what was measured.
	for i := inc.CleanPoint; i < len(snaps); i++ {
		m, err := client.Open(ctx, cl, snaps[i].ID)
		if err != nil {
			return plan.Plan{}, 0, err
		}
		snaps[i].Manifest = m
		if i == inc.CleanPoint {
			continue
		}
		raw, err := t.ledger.Evidence(ctx, seqs[i], entry.MeasurementsEvidence)
		if err != nil {
			return plan.Plan{}, 0, err
		}
		var ev analyze.Evidence
		if err := json.Unmarshal(raw, &ev); err != nil {
			return plan.Plan{}, 0, err
		}
		snaps[i].Evidence = &ev
	}
	p, err := plan.Hybrid(snaps, inc, canaries)
	if err != nil {
		return p, 0, err
	}
	planJSON, err := json.Marshal(p)
	if err != nil {
		return p, 0, err
	}
	tree, err := manifest.Encode(p.Tree)
	if err != nil {
		return p, 0, err
	}
	review, err := manifest.Encode(p.WithReview)
	if err != nil {
		return p, 0, err
	}
	rec := entry.Plan{Base: p.Base, Onset: p.Onset, Newest: p.Newest, Tree: p.ID, Review: p.ReviewID,
		Files: p.Cost.Files, Later: p.Cost.Later, Differ: p.Cost.Differ, Bytes: p.Cost.Bytes, Restored: p.Cost.Restored, Waiting: p.Cost.Review}
	r, _, err := t.ledger.Append(ctx, ledger.KindPlan, rec, map[string][]byte{entry.PlanEvidence: planJSON, entry.TreeEvidence: tree, entry.ReviewTreeEvidence: review})
	if err != nil {
		return p, 0, err
	}
	return p, r.Seq, nil
}
