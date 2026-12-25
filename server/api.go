package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/plan"
)

// routes adds the API for people to mux.
func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+api.AssetsPath, s.reader(s.listAssets))
	mux.HandleFunc("GET "+api.TimelinePath, s.reader(s.timeline))
	mux.HandleFunc("POST "+api.PlansPath, s.operatorOnly(s.makePlan))
	mux.HandleFunc("GET "+api.PlanPath, s.reader(s.showPlan))
	mux.HandleFunc("POST "+api.DecisionPath, s.operatorOnly(s.decide))
	mux.HandleFunc("GET "+api.RecoveryPath, s.reader(s.showRecovery))
	mux.HandleFunc("GET "+api.DismissalPath, s.reader(s.showDismissal))
	mux.HandleFunc("POST "+api.DismissalPath, s.operatorOnly(s.dismiss))
	s.investigation(mux)
}

type operatorHandler func(w http.ResponseWriter, r *http.Request, person, token string)

// operatorOnly serves a request only with an operator's token.
func (s *Server) operatorOnly(h operatorHandler) http.HandlerFunc { return s.withRole(h, RoleOperator) }

// reader serves a request with an operator's token or a reader's.
func (s *Server) reader(h operatorHandler) http.HandlerFunc { return s.withRole(h, "") }

func (s *Server) withRole(h operatorHandler, need string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		operator, role, err := s.person(token)
		if err == nil && need != "" && role != need {
			err = fmt.Errorf("a %s's token is needed, not a %s's", need, role)
		}
		if err != nil {
			apiError(w, http.StatusUnauthorized, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r, operator, token)
	}
}

func apiError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(api.Error{Error: err.Error()})
}

// asset is the asset a request names, or a 404.
func (s *Server) asset(w http.ResponseWriter, r *http.Request) *tracked {
	t := s.trackedNamed(r.PathValue("asset"))
	if t == nil || t.removed {
		apiError(w, http.StatusNotFound, fmt.Errorf("no asset %q", r.PathValue("asset")))
		return nil
	}
	return t
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request, _, _ string) {
	out := []api.Asset{}
	for _, t := range s.tracked() {
		a := api.Asset{Name: t.asset.Name, Host: t.asset.Host, Path: t.asset.Path}
		for _, rec := range t.ledger.Records() {
			switch rec.Kind {
			case ledger.KindVerdict:
				var v entry.Verdict
				if rec.Decode(&v) == nil {
					a.Snapshot, a.At, a.Verdict, a.Score = v.Snapshot, v.At, v.Verdict, v.Score
				}
			case ledger.KindIncident:
				var i entry.Incident
				if rec.Decode(&i) == nil {
					a.Incident = i.Status
					if i.Outcome == entry.OutcomeDismissed {
						a.Incident = entry.OutcomeDismissed
					}
				}
			case ledger.KindRecovery:
				var rv entry.Recovery
				if rec.Decode(&rv) == nil {
					a.Recovery = rv.Step
				}
			}
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y api.Asset) int { return strings.Compare(x.Name, y.Name) })
	writeJSON(w, out)
}

func (s *Server) timeline(w http.ResponseWriter, r *http.Request, _, _ string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 5000 {
			apiError(w, http.StatusBadRequest, errors.New("limit is between 1 and 5000"))
			return
		}
		limit = n
	}
	recs := t.ledger.Records()
	tl := api.Timeline{Asset: t.asset.Name, Events: []api.Event{}}
	for i := len(recs) - 1; i >= 0 && len(tl.Events) < limit; i-- {
		tl.Events = append(tl.Events, event(recs[i]))
	}
	tl.More = len(recs) > limit
	writeJSON(w, tl)
}

// event tells a record briefly.
func event(r ledger.Record) api.Event {
	e := api.Event{Seq: r.Seq, At: r.At, Kind: string(r.Kind)}
	switch r.Kind {
	case ledger.KindAsset:
		var b entry.Asset
		if r.Decode(&b) == nil {
			e.Says = fmt.Sprintf("registered: %s on %s, a snapshot every %v", b.Asset.Path, b.Asset.Host, b.Asset.Policy.Every)
		}
	case ledger.KindSnapshot:
		var b entry.Snapshot
		if r.Decode(&b) == nil {
			e.Snapshot = b.ID
			e.Says = fmt.Sprintf("a snapshot: %d files, %d bytes", b.Files, b.Bytes)
		}
	case ledger.KindReport:
		var b entry.Report
		if r.Decode(&b) == nil {
			e.Snapshot = b.Snapshot
			e.Says = fmt.Sprintf("the agent's report: %d added, %d modified, %d deleted, %d renamed, %d turned random", b.Added, b.Modified, b.Deleted, b.Renamed, b.BecameRandom)
		}
	case ledger.KindCanary:
		var b entry.Canary
		if r.Decode(&b) == nil {
			e.Snapshot = b.Snapshot
			e.Says = fmt.Sprintf("%d canaries found planted", len(b.Canaries))
		}
	case ledger.KindVerdict:
		var b entry.Verdict
		if r.Decode(&b) == nil {
			e.Snapshot, e.Verdict, e.Score = b.Snapshot, b.Verdict, b.Score
			e.Says = fmt.Sprintf("judged %s, score %d", b.Verdict, b.Score)
			if b.Learning {
				e.Says += ", while learning"
			}
			for _, f := range b.Findings {
				e.Details = append(e.Details, fmt.Sprintf("%s (%d points): %s", f.Rule, f.Points, f.Says))
			}
		}
	case ledger.KindIsolation:
		var b entry.Isolation
		if r.Decode(&b) == nil {
			e.Snapshot = b.Snapshot
			switch {
			case b.Renewal:
				e.Says = fmt.Sprintf("hold renewed: %d snapshots locked until %s", len(b.Locked), b.Until.Format(time.DateOnly))
			case b.Evidence:
				e.Says = fmt.Sprintf("kept as evidence: %d snapshots locked until %s", len(b.Locked), b.Until.Format(time.DateOnly))
			default:
				e.Says = fmt.Sprintf("isolated: %d snapshots held until %s", len(b.Locked), b.Until.Format(time.DateOnly))
			}
		}
	case ledger.KindIncident:
		var b entry.Incident
		if r.Decode(&b) == nil {
			e.Snapshot = b.Onset
			e.Says = "incident " + b.Status
			e.Details = b.Why
		}
	case ledger.KindDismissal:
		var b entry.Dismissal
		if r.Decode(&b) == nil {
			e.Snapshot = b.Incident
			if b.Done {
				e.Says = fmt.Sprintf("incident dismissed as a false alarm by %s: %s", strings.Join(b.Operators, ", "), b.Reason)
			} else {
				e.Says = fmt.Sprintf("%s says the incident is a false alarm: %s", b.Operator, b.Reason)
			}
		}
	case ledger.KindPlan:
		var b entry.Plan
		if r.Decode(&b) == nil {
			e.Snapshot = b.Base
			e.Says = fmt.Sprintf("a recovery plan: %d files, %d taken from after the clean point, %d put back, %d waiting for review", b.Files, b.Later, b.Restored, b.Waiting)
		}
	case ledger.KindApproval:
		var b entry.Approval
		if r.Decode(&b) == nil {
			verb := "refused"
			if b.Approve {
				verb = "approved"
			}
			e.Says = fmt.Sprintf("%s %s the plan at %d", b.Operator, verb, b.Plan)
			if b.Review {
				e.Says += ", with the files waiting for review"
			}
		}
	case ledger.KindRecovery:
		var b entry.Recovery
		if r.Decode(&b) == nil {
			e.Says = fmt.Sprintf("recovery %s: %s", b.ID, b.Step)
			e.Verdict, e.Score, e.Details = b.Verdict, b.Score, b.Why
		}
	case ledger.KindNote:
		var b entry.Failure
		if r.Decode(&b) == nil {
			e.Says = b.Note
			if b.Error != "" {
				e.Details = []string{b.Error}
			}
		}
	}
	return e
}

func (s *Server) makePlan(w http.ResponseWriter, r *http.Request, _, _ string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	_, seq, err := s.Plan(r.Context(), t.asset.Name)
	if err != nil {
		apiError(w, http.StatusConflict, err)
		return
	}
	s.writePlan(w, r, t, seq)
}

func (s *Server) showPlan(w http.ResponseWriter, r *http.Request, _, _ string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	seq, ok := planSeq(w, r, t)
	if ok {
		s.writePlan(w, r, t, seq)
	}
}

// planSeq is the plan a request names: by seq, or the latest.
func planSeq(w http.ResponseWriter, r *http.Request, t *tracked) (int64, bool) {
	if v := r.PathValue("seq"); v != "latest" {
		seq, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			apiError(w, http.StatusBadRequest, errors.New("a plan is named by its seq, or latest"))
			return 0, false
		}
		return seq, true
	}
	recs := t.ledger.Records()
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Kind == ledger.KindPlan {
			return recs[i].Seq, true
		}
	}
	apiError(w, http.StatusNotFound, errors.New("no plan has been made"))
	return 0, false
}

func (s *Server) writePlan(w http.ResponseWriter, r *http.Request, t *tracked, seq int64) {
	rec, h, ok := t.ledger.Get(seq)
	if !ok || rec.Kind != ledger.KindPlan {
		apiError(w, http.StatusNotFound, fmt.Errorf("record %d is not a plan", seq))
		return
	}
	out := api.Plan{Seq: seq, At: rec.At, Code: Code(h), Needed: t.asset.Policy.Approvals, Decisions: []entry.Approval{}}
	if err := rec.Decode(&out.Record); err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	raw, err := t.ledger.Evidence(r.Context(), seq, entry.PlanEvidence)
	if err != nil {
		apiError(w, http.StatusServiceUnavailable, err)
		return
	}
	var p plan.Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	out.Items = p.Items
	out.Incident, _ = lastIncident(t.ledger)
	for _, r := range t.ledger.Records() {
		var a entry.Approval
		if r.Kind == ledger.KindApproval && r.Decode(&a) == nil && a.Plan == seq {
			out.Decisions = append(out.Decisions, a)
		}
	}
	if err := s.decidable(t, seq, out.Record, ""); err != nil {
		out.Decidable = err.Error()
	}
	writeJSON(w, out)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, _, token string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	seq, ok := planSeq(w, r, t)
	if !ok {
		return
	}
	var d api.Decision
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	if _, err := s.Decide(r.Context(), Decision{Asset: t.asset.Name, Plan: seq, Code: d.Code, Token: token, Review: d.Review, Approve: d.Approve}); err != nil {
		code := http.StatusConflict
		if errors.Is(err, ErrNotOperator) {
			code = http.StatusUnauthorized
		}
		apiError(w, code, err)
		return
	}
	s.writePlan(w, r, t, seq)
}

func (s *Server) showRecovery(w http.ResponseWriter, r *http.Request, _, _ string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	out := api.Recovery{Steps: []entry.Recovery{}}
	for _, r := range t.ledger.Records() {
		var rec entry.Recovery
		if r.Kind != ledger.KindRecovery || r.Decode(&rec) != nil {
			continue
		}
		if len(out.Steps) > 0 && out.Steps[0].ID != rec.ID {
			out.Steps = out.Steps[:0]
		}
		out.Steps = append(out.Steps, rec)
	}
	writeJSON(w, out)
}
