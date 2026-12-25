package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/agentapi"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/restore"
)

// recovery is a recovery under way: approved, and not yet cut over or failed.
type recovery struct {
	rec    entry.Recovery // its latest step
	raw    []byte         // the tree's manifest, as the plan recorded it
	tree   manifest.Manifest
	chunks map[chunk.Hash]bool
	// Under Server.mu:
	task    *issued
	retryAt time.Time
}

// Code is what a person types to approve the plan recorded with hash h: it shows
// they read this plan, not another. It is no credential; the operator's token is.
func Code(h ledger.Hash) string {
	s := sha256.Sum256(append([]byte("haven approval\x00"), h[:]...))
	return strings.ToLower(base32.StdEncoding.EncodeToString(s[:5]))
}

// PlanCode is the code that approves an asset's plan recorded at seq.
func (s *Server) PlanCode(name string, seq int64) (string, error) {
	t := s.trackedNamed(name)
	if t == nil {
		return "", fmt.Errorf("no asset %q", name)
	}
	r, h, ok := t.ledger.Get(seq)
	if !ok || r.Kind != ledger.KindPlan {
		return "", fmt.Errorf("record %d is not a plan", seq)
	}
	return Code(h), nil
}

func (s *Server) trackedNamed(name string) *tracked {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assets[name]
}

// Decision is a person's yes or no to a plan.
type Decision struct {
	Asset string
	Plan  int64 // the seq of the plan's record
	Code  string
	// Token is the operator's own.
	Token string
	// Review takes the tree with the files waiting for review; without it, the
	// plan's own tree.
	Review  bool
	Approve bool
}

// Decide records a person's decision on a plan. Once as many people as the
// asset's policy asks have approved the same tree, the recovery starts: its clean
// room is handed to the agent. A plan is decided on only while it is the asset's
// latest, its incident is open, and no snapshot has been recorded since it was
// made; one refusal ends it.
func (s *Server) Decide(ctx context.Context, d Decision) (entry.Approval, error) {
	operator, err := s.operator(d.Token)
	if err != nil {
		return entry.Approval{}, err
	}
	t := s.trackedNamed(d.Asset)
	if t == nil {
		return entry.Approval{}, fmt.Errorf("no asset %q", d.Asset)
	}
	t.recovering.Lock()
	defer t.recovering.Unlock()
	r, h, ok := t.ledger.Get(d.Plan)
	if !ok || r.Kind != ledger.KindPlan {
		return entry.Approval{}, fmt.Errorf("record %d is not a plan", d.Plan)
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(d.Code))), []byte(Code(h))) != 1 {
		return entry.Approval{}, errors.New("that is not the plan's code")
	}
	var p entry.Plan
	if err := r.Decode(&p); err != nil {
		return entry.Approval{}, err
	}
	a := entry.Approval{Plan: d.Plan, Tree: p.Tree, Review: d.Review, Operator: operator, Approve: d.Approve}
	if d.Review {
		a.Tree = p.Review
	}
	if err := s.decidable(t, d.Plan, p, operator); err != nil {
		return a, err
	}
	if _, _, err := t.ledger.Append(ctx, ledger.KindApproval, a, nil); err != nil {
		return a, err
	}
	if !d.Approve {
		s.cfg.Logf("asset %s: %s refused the plan at %d", d.Asset, operator, d.Plan)
		return a, nil
	}
	approvals := map[string]bool{}
	for _, r := range t.ledger.Records() {
		var o entry.Approval
		if r.Kind == ledger.KindApproval && r.Decode(&o) == nil && o.Plan == d.Plan && o.Approve && o.Tree == a.Tree {
			approvals[o.Operator] = true
		}
	}
	if len(approvals) < t.asset.Policy.Approvals {
		return a, nil
	}
	return a, s.start(ctx, t, d.Plan, a, h)
}

// decidable says why a plan cannot be decided on, if it cannot.
func (s *Server) decidable(t *tracked, seq int64, p entry.Plan, operator string) error {
	var newest chunk.Hash
	open := false
	for _, r := range t.ledger.Records() {
		switch r.Kind {
		case ledger.KindPlan:
			if r.Seq > seq {
				return errors.New("a newer plan was made")
			}
		case ledger.KindSnapshot:
			var sn entry.Snapshot
			if r.Decode(&sn) == nil {
				newest = sn.ID
			}
		case ledger.KindIncident:
			var i entry.Incident
			if r.Decode(&i) == nil {
				open = i.Status == "open"
			}
		case ledger.KindApproval:
			var o entry.Approval
			if r.Decode(&o) == nil && o.Plan == seq {
				switch {
				case !o.Approve:
					return fmt.Errorf("%s refused it", o.Operator)
				case o.Operator == operator:
					return fmt.Errorf("%s decided on it already", operator)
				}
			}
		case ledger.KindRecovery:
			var rec entry.Recovery
			if r.Decode(&rec) == nil && rec.Plan == seq {
				return errors.New("it was approved, and its recovery began")
			}
		}
	}
	switch {
	case !open:
		return errors.New("its incident is not open")
	case newest != p.Newest:
		return errors.New("a snapshot was taken since it was made: plan again")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.recovery != nil {
		return errors.New("a recovery is under way")
	}
	return nil
}

// recoveryID names a recovery: its clean room and where the old tree is kept.
func recoveryID(asset string, plan int64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(plan))
	s := sha256.Sum256(append([]byte(asset+"\x00"), b[:]...))
	return hex.EncodeToString(s[:8])
}

// start records a recovery approved, and hands its clean room out.
func (s *Server) start(ctx context.Context, t *tracked, seq int64, a entry.Approval, _ ledger.Hash) error {
	id := recoveryID(t.asset.Name, seq)
	paths, err := restore.PathsFor(t.asset.Path, id)
	if err != nil {
		return err
	}
	rec := entry.Recovery{ID: id, Plan: seq, Step: entry.StepApproved, Tree: a.Tree, Target: paths.Target, Room: paths.Room, Old: paths.Old}
	rv, err := s.loadTree(ctx, t, rec)
	if err != nil {
		return err
	}
	if _, _, err := t.ledger.Append(ctx, ledger.KindRecovery, rec, nil); err != nil {
		return err
	}
	s.mu.Lock()
	t.recovery = rv
	s.mu.Unlock()
	s.cfg.Logf("asset %s: recovery %s approved: the clean room %s is due", t.asset.Name, id, paths.Room)
	return nil
}

// loadTree reads a recovery's tree from its plan's evidence.
func (s *Server) loadTree(ctx context.Context, t *tracked, rec entry.Recovery) (*recovery, error) {
	for _, name := range []string{entry.TreeEvidence, entry.ReviewTreeEvidence} {
		raw, err := t.ledger.Evidence(ctx, rec.Plan, name)
		if err != nil {
			return nil, err
		}
		if chunk.Sum(raw) != rec.Tree {
			continue
		}
		m, err := manifest.Decode(raw)
		if err != nil {
			return nil, err
		}
		rv := &recovery{rec: rec, raw: raw, tree: m, chunks: map[chunk.Hash]bool{}}
		for _, e := range m.Entries {
			for _, h := range e.Chunks {
				rv.chunks[h] = true
			}
		}
		return rv, nil
	}
	return nil, fmt.Errorf("the plan at %d has no tree %s", rec.Plan, rec.Tree)
}

// loadRecovery finds the asset's recovery under way in its ledger, if there is one.
func (s *Server) loadRecovery(ctx context.Context, t *tracked) (*recovery, error) {
	var last *entry.Recovery
	for _, r := range t.ledger.Records() {
		if r.Kind == ledger.KindRecovery {
			var rec entry.Recovery
			if err := r.Decode(&rec); err != nil {
				return nil, err
			}
			last = &rec
		}
	}
	if last == nil || last.Step != entry.StepApproved && last.Step != entry.StepVerified {
		return nil, nil
	}
	return s.loadTree(ctx, t, *last)
}

// recoveryTask is the next step of t's recovery for its agent, if one is due.
// Under s.mu.
func (s *Server) recoveryTask(t *tracked, host string, now time.Time) (agentapi.Task, bool) {
	rv := t.recovery
	if rv.task != nil && now.Sub(rv.task.at) < s.cfg.TaskTimeout || now.Before(rv.retryAt) {
		return agentapi.Task{}, false
	}
	kind := agentapi.KindRestore
	if rv.rec.Step == entry.StepVerified {
		kind = agentapi.KindCutover
	}
	rv.task = &issued{id: newTaskID(), host: host, at: now}
	return agentapi.Task{ID: rv.task.id, Kind: kind, Asset: t.asset, Recovery: &agentapi.Recovery{ID: rv.rec.ID, Tree: rv.rec.Tree}}, true
}

// chunk hands an agent a chunk of its asset's recovery tree, and no other.
func (s *Server) chunk(w http.ResponseWriter, r *http.Request) {
	host, ok := s.agent(w, r)
	if !ok {
		return
	}
	h, err := chunk.ParseHash(r.PathValue("hash"))
	if err != nil {
		http.Error(w, "not a chunk's hash", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	var rv *recovery
	s.mu.Lock()
	for _, t := range s.assets {
		if t.asset.Host == host && t.recovery != nil && t.recovery.rec.ID == id && t.recovery.rec.Step == entry.StepApproved {
			rv = t.recovery
		}
	}
	s.mu.Unlock()
	switch {
	case rv == nil:
		http.Error(w, "no recovery of this host's is restoring", http.StatusNotFound)
		return
	case h == rv.rec.Tree:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(rv.raw)
		return
	case !rv.chunks[h]:
		http.Error(w, "not a chunk of the tree approved", http.StatusForbidden)
		return
	}
	cl, err := s.cfg.Conn.Chunks(r.Context())
	if err == nil {
		var b []byte
		if b, err = cl.Get(r.Context(), h); err == nil {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(b)
			return
		}
	}
	http.Error(w, err.Error(), http.StatusServiceUnavailable)
}

// recoveryDone is what an agent did with a step of a recovery.
func (s *Server) recoveryDone(ctx context.Context, t *tracked, host string, d agentapi.Done) (int, error) {
	t.recovering.Lock()
	defer t.recovering.Unlock()
	s.mu.Lock()
	rv := t.recovery
	ok := rv != nil && rv.task != nil && rv.task.id == d.Task && rv.task.host == host
	s.mu.Unlock()
	if !ok {
		return http.StatusConflict, errors.New("no such task, or it was handed out again")
	}
	if d.Error != "" {
		msg := clean(d.Error, 500)
		if _, _, err := t.ledger.Append(ctx, ledger.KindNote, entry.Failure{Note: "recovery " + rv.rec.ID + ": " + rv.rec.Step + ", and the next step failed", Host: host, Task: d.Task, Error: msg}, nil); err != nil {
			return http.StatusServiceUnavailable, err
		}
		s.mu.Lock()
		rv.task, rv.retryAt = nil, s.cfg.Now().Add(s.cfg.RetryAfter)
		s.mu.Unlock()
		s.cfg.Logf("asset %s: recovery %s: the agent on %s: %s", t.asset.Name, rv.rec.ID, host, msg)
		return http.StatusNoContent, nil
	}
	switch {
	case rv.rec.Step == entry.StepApproved && d.Restored != nil:
		rec, evidence, err := s.verify(ctx, t, rv, *d.Restored)
		if err != nil {
			return http.StatusServiceUnavailable, err
		}
		if _, _, err := t.ledger.Append(ctx, ledger.KindRecovery, rec, evidence); err != nil {
			return http.StatusServiceUnavailable, err
		}
		s.mu.Lock()
		rv.rec, rv.task = rec, nil
		if rec.Step == entry.StepFailed {
			t.recovery = nil
		}
		s.mu.Unlock()
		s.cfg.Logf("asset %s: recovery %s %s: %s", t.asset.Name, rec.ID, rec.Step, strings.Join(rec.Why, "; "))
	case rv.rec.Step == entry.StepVerified && d.CutOver:
		rec := rv.rec
		rec.Step, rec.Why = entry.StepCutOver, []string{"the clean room is the target; the tree it replaced is kept at " + rec.Old}
		if _, _, err := t.ledger.Append(ctx, ledger.KindRecovery, rec, nil); err != nil {
			return http.StatusServiceUnavailable, err
		}
		if inc, ok := lastIncident(t.ledger); ok && inc.Status == "open" {
			inc.Status, inc.Outcome = "closed", entry.OutcomeRecovered
			inc.Why = append(inc.Why, "recovered by "+rec.ID)
			if _, _, err := t.ledger.Append(ctx, ledger.KindIncident, inc, nil); err != nil {
				return http.StatusServiceUnavailable, err
			}
			// A failure here is retried by the next tick.
			if err := s.holds(ctx, t); err != nil {
				s.cfg.Logf("asset %s: holds: %v", t.asset.Name, err)
			}
		}
		s.mu.Lock()
		t.recovery, t.last, t.retryAt = nil, time.Time{}, time.Time{}
		s.mu.Unlock()
		s.cfg.Logf("asset %s: recovery %s cut over; the old tree is at %s", t.asset.Name, rec.ID, rec.Old)
	default:
		return http.StatusBadRequest, fmt.Errorf("the recovery is %s: that is not its next step", rv.rec.Step)
	}
	return http.StatusNoContent, nil
}

// verify judges a clean room: it must read back as the tree, the host's scanner,
// if it has one, must pass it, and the analyzer, comparing the tree with the clean
// point as it would a snapshot, must judge it clean, canaries and all.
func (s *Server) verify(ctx context.Context, t *tracked, rv *recovery, got agentapi.Restored) (entry.Recovery, map[string][]byte, error) {
	rec := rv.rec
	rec.Files, rec.Bytes, rec.Scanner, rec.ScannerSaid = got.Files, got.Bytes, clean(got.Scanner, 200), clean(got.ScannerSaid, 2000)
	var why []string
	if got.Tree != rec.Tree {
		why = append(why, fmt.Sprintf("the clean room reads back as %s, not the tree", got.Tree))
	}
	if got.Scanner != "" && !got.ScannerOK {
		why = append(why, "the host's scanner did not pass it")
	}
	r, _, ok := t.ledger.Get(rec.Plan)
	if !ok {
		return rec, nil, fmt.Errorf("no plan at %d", rec.Plan)
	}
	var p entry.Plan
	if err := r.Decode(&p); err != nil {
		return rec, nil, err
	}
	cl, err := s.cfg.Conn.Chunks(ctx)
	if err != nil {
		return rec, nil, err
	}
	base, err := client.Open(ctx, cl, p.Base)
	if err != nil {
		return rec, nil, err
	}
	var history []entry.Verdict
	var canaries []canary.Planted
	var baseAt time.Time
	dis := dismissed(t.ledger)
	for _, r := range t.ledger.Records() {
		switch r.Kind {
		case ledger.KindVerdict:
			var v entry.Verdict
			if err := r.Decode(&v); err != nil {
				return rec, nil, err
			}
			history = append(history, asDismissed(v, dis))
			if v.Snapshot == p.Base {
				baseAt = v.At
			}
		case ledger.KindCanary:
			var c entry.Canary
			if err := r.Decode(&c); err != nil {
				return rec, nil, err
			}
			canaries = c.Canaries
		}
	}
	v, ev, err := analyze.Analyze(ctx, analyze.Input{Asset: t.asset, Chunks: cl, Cache: s.cache, Canaries: canaries, History: history,
		Prev: &analyze.Snapshot{ID: p.Base, At: baseAt, Manifest: base},
		Cur:  analyze.Snapshot{ID: rec.Tree, At: s.cfg.Now(), Manifest: rv.tree}})
	if err != nil {
		return rec, nil, err
	}
	rec.Verdict, rec.Score = v.Verdict, v.Score
	if v.Verdict != entry.Clean {
		why = append(why, fmt.Sprintf("the analyzer judges the tree %s against the clean point", v.Verdict))
		for _, f := range v.Findings {
			why = append(why, f.Rule+": "+f.Says)
		}
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return rec, nil, err
	}
	rec.Step, rec.Why = entry.StepVerified, []string{"read back as the tree, and judged clean against the clean point"}
	if len(why) > 0 {
		rec.Step, rec.Why = entry.StepFailed, why
	}
	return rec, map[string][]byte{entry.VerificationEvidence: raw}, nil
}
