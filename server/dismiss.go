package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
)

// maxReason is the longest reason a person may give for a dismissal.
const maxReason = 500

// DismissalCode is what a person types to say an incident is a false alarm: it
// shows they read this incident, as it stands, and not another. It is bound to the
// incident's record, the newest snapshot, the latest verdict and the latest plan,
// so that a snapshot, a verdict or a plan made since makes it a different code, and approvals given before it no
// longer count. It is no credential; the operator's token is.
func DismissalCode(incident ledger.Hash, newest chunk.Hash, judged, plan int64) string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(judged))
	binary.BigEndian.PutUint64(b[8:], uint64(plan))
	h := sha256.New()
	h.Write([]byte("haven dismissal\x00"))
	h.Write(incident[:])
	h.Write(newest[:])
	h.Write(b[:])
	return strings.ToLower(base32.StdEncoding.EncodeToString(h.Sum(nil)[:5]))
}

// dismissed is the snapshots a dismissal covered, and whether each teaches the
// baseline.
func dismissed(l *ledger.Ledger) map[chunk.Hash]bool {
	var out map[chunk.Hash]bool
	for _, r := range l.Records() {
		var d entry.Dismissal
		if r.Kind != ledger.KindDismissal || r.Decode(&d) != nil || !d.Done {
			continue
		}
		if out == nil {
			out = map[chunk.Hash]bool{}
		}
		for _, id := range d.Covered {
			out[id] = d.Teach
		}
	}
	return out
}

// asDismissed is a verdict as the baseline and the finding of incidents see it:
// as a false alarm that was dismissed, if it was.
func asDismissed(v entry.Verdict, dis map[chunk.Hash]bool) entry.Verdict {
	if teach, ok := dis[v.Snapshot]; ok {
		return analyze.Dismissed(v, teach)
	}
	return v
}

// dismissalState is what a dismissal is made against, and why it cannot be.
type dismissalState struct {
	inc     entry.Incident
	incSeq  int64
	incHash ledger.Hash
	newest  chunk.Hash
	judged  int64
	plan    int64
	// approvals are what operators have said of exactly this state.
	approvals []entry.Dismissal
	// refusal says why the incident cannot be dismissed, if it cannot.
	refusal string
}

func (s *Server) dismissalState(t *tracked) dismissalState {
	var st dismissalState
	recs := t.ledger.Records()
	for _, r := range recs {
		switch r.Kind {
		case ledger.KindIncident:
			var i entry.Incident
			if r.Decode(&i) == nil {
				st.inc, st.incSeq = i, r.Seq
			}
		case ledger.KindSnapshot:
			var sn entry.Snapshot
			if r.Decode(&sn) == nil {
				st.newest = sn.ID
			}
		case ledger.KindVerdict:
			st.judged = r.Seq
		case ledger.KindPlan:
			st.plan = r.Seq
		}
	}
	if st.incSeq == 0 {
		st.refusal = "there is no incident"
		return st
	}
	_, st.incHash, _ = t.ledger.Get(st.incSeq)
	for _, r := range recs {
		var d entry.Dismissal
		if r.Kind == ledger.KindDismissal && r.Seq > st.incSeq && r.Decode(&d) == nil && !d.Done &&
			d.IncidentSeq == st.incSeq && d.Newest == st.newest && d.Judged == st.judged && d.Plan == st.plan {
			st.approvals = append(st.approvals, d)
		}
	}
	switch {
	case st.inc.Status != "open" && st.inc.Outcome == entry.OutcomeDismissed:
		st.refusal = "its incident was dismissed"
	case st.inc.Status != "open":
		st.refusal = "its incident was recovered from"
	default:
		s.mu.Lock()
		underWay := t.recovery != nil
		s.mu.Unlock()
		if underWay {
			st.refusal = "a recovery is under way"
		}
	}
	return st
}

// DismissalView is what a person is shown before dismissing an incident.
type DismissalView struct {
	Incident  entry.Incident
	Code      string
	Needed    int
	Approvals []entry.Dismissal
	// Covers is how many snapshots not judged clean the dismissal would cover.
	Covers int
	// HoldUntil is when the hold on them ends if it is not renewed again.
	HoldUntil time.Time
	// Refusal is why it cannot be dismissed, if it cannot.
	Refusal string
}

// Dismissal describes where an asset's latest incident stands for a dismissal.
func (s *Server) Dismissal(name string) (DismissalView, error) {
	t := s.trackedNamed(name)
	if t == nil {
		return DismissalView{}, fmt.Errorf("no asset %q", name)
	}
	st := s.dismissalState(t)
	v := DismissalView{Incident: st.inc, Needed: t.asset.Policy.Approvals, Approvals: st.approvals, Refusal: st.refusal}
	if st.incSeq != 0 {
		v.Code = DismissalCode(st.incHash, st.newest, st.judged, st.plan)
		v.Covers = len(covered(t.ledger, st.inc, st.judged))
		v.HoldUntil = holdUntil(t.ledger, st.inc)
	}
	return v, nil
}

// covered is the snapshots not judged clean that an incident spans: those from its
// first on, as the analyzer had judged them by the verdict with seq judged.
func covered(l *ledger.Ledger, inc entry.Incident, judged int64) []chunk.Hash {
	var out []chunk.Hash
	started := false
	for _, r := range l.Records() {
		var v entry.Verdict
		if r.Kind != ledger.KindVerdict || r.Seq > judged || r.Decode(&v) != nil {
			continue
		}
		if v.Snapshot == inc.First {
			started = true
		}
		if started && v.Verdict != entry.Clean && !slices.Contains(out, v.Snapshot) {
			out = append(out, v.Snapshot)
		}
	}
	return out
}

// DismissRequest is one operator's word that an incident is a false alarm.
type DismissRequest struct {
	Asset string
	Code  string
	// Token is the operator's own.
	Token  string
	Reason string
	// Teach lets the baseline learn that the change dismissed is normal.
	Teach bool
}

// Dismiss records an operator's word that an asset's incident is a false alarm.
// Once as many different operators as the asset's policy asks have said so of the
// same state, the incident is dismissed: it is closed, and its hold is no longer
// renewed, so it lapses. An incident is dismissed only while it is open and no
// recovery is under way, and what was approved is the state it was shown: a
// snapshot or a plan made since needs approving again.
func (s *Server) Dismiss(ctx context.Context, d DismissRequest) (entry.Dismissal, error) {
	operator, err := s.operator(d.Token)
	if err != nil {
		return entry.Dismissal{}, err
	}
	t := s.trackedNamed(d.Asset)
	if t == nil {
		return entry.Dismissal{}, fmt.Errorf("no asset %q", d.Asset)
	}
	reason := strings.TrimSpace(clean(d.Reason, maxReason+1))
	switch {
	case reason == "":
		return entry.Dismissal{}, errors.New("a dismissal needs a reason")
	case len(reason) > maxReason:
		return entry.Dismissal{}, fmt.Errorf("a reason is at most %d characters", maxReason)
	}
	t.recovering.Lock()
	defer t.recovering.Unlock()
	st := s.dismissalState(t)
	if st.refusal != "" {
		return entry.Dismissal{}, errors.New(st.refusal)
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(d.Code))), []byte(DismissalCode(st.incHash, st.newest, st.judged, st.plan))) != 1 {
		return entry.Dismissal{}, errors.New("that is not the incident's code")
	}
	for _, a := range st.approvals {
		if a.Operator == operator {
			return entry.Dismissal{}, fmt.Errorf("%s has said so already", operator)
		}
	}
	rec := entry.Dismissal{Incident: st.inc.Onset, IncidentSeq: st.incSeq, Newest: st.newest, Judged: st.judged, Plan: st.plan, Operator: operator, Reason: reason, Teach: d.Teach}
	if _, _, err := t.ledger.Append(ctx, ledger.KindDismissal, rec, nil); err != nil {
		return rec, err
	}
	approvals := append(slices.Clone(st.approvals), rec)
	if len(approvals) < t.asset.Policy.Approvals {
		s.cfg.Logf("asset %s: %s says the incident is a false alarm (%d of %d)", d.Asset, operator, len(approvals), t.asset.Policy.Approvals)
		return rec, nil
	}
	done := entry.Dismissal{Incident: st.inc.Onset, IncidentSeq: st.incSeq, Newest: st.newest, Judged: st.judged, Plan: st.plan, Operator: operator, Reason: reason,
		Teach: true, Done: true, Covered: covered(t.ledger, st.inc, st.judged), HoldUntil: holdUntil(t.ledger, st.inc)}
	for _, a := range approvals {
		done.Operators = append(done.Operators, a.Operator)
		done.Teach = done.Teach && a.Teach
	}
	if _, _, err := t.ledger.Append(ctx, ledger.KindDismissal, done, nil); err != nil {
		return done, err
	}
	if err := s.closeDismissed(ctx, t); err != nil {
		return done, err
	}
	s.cfg.Logf("asset %s: the incident is dismissed by %s; its hold is not renewed and ends by %s", d.Asset, strings.Join(done.Operators, ", "), done.HoldUntil.Format(time.DateOnly))
	return done, nil
}

// closeDismissed closes the latest incident if it was dismissed and is still open:
// after a crash between the two records, the next tick does it.
func (s *Server) closeDismissed(ctx context.Context, t *tracked) error {
	inc, seq, ok := latestIncident(t.ledger)
	if !ok || inc.Status != "open" {
		return nil
	}
	var done *entry.Dismissal
	for _, r := range t.ledger.Records() {
		var d entry.Dismissal
		if r.Kind == ledger.KindDismissal && r.Seq > seq && r.Decode(&d) == nil && d.Done && d.IncidentSeq == seq {
			done = &d
		}
	}
	if done == nil {
		return nil
	}
	inc.Status, inc.Outcome = "closed", entry.OutcomeDismissed
	inc.Why = append(slices.Clone(inc.Why), fmt.Sprintf("dismissed as a false alarm by %s: %s", strings.Join(done.Operators, ", "), done.Reason))
	_, _, err := t.ledger.Append(ctx, ledger.KindIncident, inc, nil)
	return err
}

// latestIncident is the asset's latest incident record, and its seq.
func latestIncident(l *ledger.Ledger) (entry.Incident, int64, bool) {
	var last entry.Incident
	var seq int64
	for _, r := range l.Records() {
		var i entry.Incident
		if r.Kind == ledger.KindIncident && r.Decode(&i) == nil {
			last, seq = i, r.Seq
		}
	}
	return last, seq, seq != 0
}

func (s *Server) showDismissal(w http.ResponseWriter, r *http.Request, _, _ string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	v, err := s.Dismissal(t.asset.Name)
	if err != nil {
		apiError(w, http.StatusNotFound, err)
		return
	}
	if v.Approvals == nil {
		v.Approvals = []entry.Dismissal{}
	}
	writeJSON(w, api.Dismissal{Incident: v.Incident, Code: v.Code, Approvals: v.Approvals, Needed: v.Needed, Covers: v.Covers, HoldUntil: v.HoldUntil, Dismissable: v.Refusal})
}

func (s *Server) dismiss(w http.ResponseWriter, r *http.Request, _, token string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	var d api.Dismiss
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	teach := d.Teach == nil || *d.Teach
	if _, err := s.Dismiss(r.Context(), DismissRequest{Asset: t.asset.Name, Code: d.Code, Token: token, Reason: d.Reason, Teach: teach}); err != nil {
		code := http.StatusConflict
		if errors.Is(err, ErrNotOperator) {
			code = http.StatusUnauthorized
		}
		apiError(w, code, err)
		return
	}
	s.showDismissal(w, r, "", "")
}
