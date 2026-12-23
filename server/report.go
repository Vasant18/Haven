package server

import (
	"encoding/json"
	"net/http"

	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/plan"
	"github.com/Vasant18/haven/report"
)

// report is the asset's incident report, in Markdown.
func (s *Server) report(w http.ResponseWriter, r *http.Request, _, _ string) {
	t := s.asset(w, r)
	if t == nil {
		return
	}
	recs := t.ledger.Records()
	in := report.Input{Asset: t.asset, Records: recs, Now: s.cfg.Now()}
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Kind != ledger.KindPlan {
			continue
		}
		raw, err := t.ledger.Evidence(r.Context(), recs[i].Seq, entry.PlanEvidence)
		if err != nil {
			apiError(w, http.StatusServiceUnavailable, err)
			return
		}
		var p plan.Plan
		if err := json.Unmarshal(raw, &p); err != nil {
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		in.Plan = &p
		break
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Write([]byte(report.Write(in)))
}
