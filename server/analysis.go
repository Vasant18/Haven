package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/snapshot"
)

// analyzeAll judges every snapshot of the asset that has no verdict yet, in the
// order the ledger recorded them, each against the one recorded before it.
func (s *Server) analyzeAll(ctx context.Context, t *tracked) error {
	t.analyzing.Lock()
	defer t.analyzing.Unlock()
	for {
		job, ok, err := s.nextAnalysis(t)
		if err != nil || !ok {
			return err
		}
		if err := s.analyzeOne(ctx, t, job); err != nil {
			return fmt.Errorf("snapshot %s: %w", job.cur.ID, err)
		}
	}
}

type analysisJob struct {
	cur, prev *entry.Snapshot
	// recovered is the recovery cut over since prev, if one was: the snapshot is
	// compared with the tree it restored instead.
	recovered *entry.Recovery
	seq       int64 // the snapshot's record
	canaries  []canary.Planted
	history   []entry.Verdict
	reportSeq int64 // the report on it, if any
}

// nextAnalysis reads the ledger for the first snapshot without a verdict.
func (s *Server) nextAnalysis(t *tracked) (analysisJob, bool, error) {
	var job analysisJob
	judged := map[chunk.Hash]bool{}
	var history []entry.Verdict
	dis := dismissed(t.ledger)
	for _, r := range t.ledger.Records() {
		if r.Kind == ledger.KindVerdict {
			var v entry.Verdict
			if err := r.Decode(&v); err != nil {
				return job, false, err
			}
			judged[v.Snapshot] = true
			history = append(history, asDismissed(v, dis))
		}
	}
	var prev *entry.Snapshot
	var recovered *entry.Recovery
	var canaries []canary.Planted
	reports := map[chunk.Hash]int64{}
	var found *entry.Snapshot
	var foundSeq int64
	for _, r := range t.ledger.Records() {
		switch r.Kind {
		case ledger.KindCanary:
			if found == nil {
				var c entry.Canary
				if err := r.Decode(&c); err != nil {
					return job, false, err
				}
				canaries = c.Canaries
			}
		case ledger.KindReport:
			var rep entry.Report
			if err := r.Decode(&rep); err != nil {
				return job, false, err
			}
			reports[rep.Snapshot] = r.Seq
		case ledger.KindRecovery:
			if found != nil {
				continue
			}
			var rec entry.Recovery
			if err := r.Decode(&rec); err != nil {
				return job, false, err
			}
			if rec.Step == entry.StepCutOver {
				recovered = &rec
			}
		case ledger.KindSnapshot:
			if found != nil {
				continue
			}
			var sn entry.Snapshot
			if err := r.Decode(&sn); err != nil {
				return job, false, err
			}
			if !judged[sn.ID] {
				found, foundSeq = &sn, r.Seq
				continue
			}
			prev, recovered = &sn, nil
		}
	}
	if found == nil {
		return job, false, nil
	}
	job = analysisJob{cur: found, prev: prev, recovered: recovered, seq: foundSeq, canaries: canaries, history: history, reportSeq: reports[found.ID]}
	return job, true, nil
}

func (s *Server) analyzeOne(ctx context.Context, t *tracked, job analysisJob) error {
	cl, err := s.cfg.Conn.Chunks(ctx)
	if err != nil {
		return err
	}
	cur, err := s.snapshotOf(ctx, cl, *job.cur)
	if err != nil {
		return err
	}
	in := analyze.Input{Asset: t.asset, Cur: cur, Chunks: cl, Cache: s.cache, Canaries: job.canaries, History: job.history}
	switch {
	case job.recovered != nil:
		rv, err := s.loadTree(ctx, t, *job.recovered)
		if err != nil {
			return err
		}
		in.Prev = &analyze.Snapshot{ID: rv.rec.Tree, Manifest: rv.tree}
		if job.prev != nil {
			in.Prev.At = job.prev.At
		}
	case job.prev != nil:
		p, err := s.snapshotOf(ctx, cl, *job.prev)
		if err != nil {
			return err
		}
		in.Prev = &p
	}
	if job.reportSeq > 0 {
		raw, err := t.ledger.Evidence(ctx, job.reportSeq, entry.ReportEvidence)
		if err != nil {
			return err
		}
		var rep snapshot.Report
		if err := json.Unmarshal(raw, &rep); err != nil {
			return err
		}
		in.Report = &rep
	}
	v, ev, err := analyze.Analyze(ctx, in)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if len(raw) > chunk.Max {
		return errors.New("the measurements do not fit in one chunk")
	}
	if _, _, err := t.ledger.Append(ctx, ledger.KindVerdict, v, map[string][]byte{entry.MeasurementsEvidence: raw}); err != nil {
		return err
	}
	if v.Verdict != entry.Clean {
		s.cfg.Logf("asset %s: snapshot %s is %s (score %d)", t.asset.Name, v.Snapshot, v.Verdict, v.Score)
		if err := s.isolate(ctx, t, v); err != nil {
			return err
		}
		return s.openIncident(ctx, t)
	}
	return nil
}

func (s *Server) snapshotOf(ctx context.Context, cl *client.Cluster, sn entry.Snapshot) (analyze.Snapshot, error) {
	m, err := client.Open(ctx, cl, sn.ID)
	if err != nil {
		return analyze.Snapshot{}, err
	}
	return analyze.Snapshot{ID: sn.ID, At: sn.At, Manifest: m}, nil
}
