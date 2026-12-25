package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/entry"
)

// get decodes what the API answers path with into out, and says the status.
func (e *env) get(method, path, token string, body, out any) int {
	e.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, e.http.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	must(e.t, err)
	defer resp.Body.Close()
	if out != nil && resp.StatusCode/100 == 2 {
		must(e.t, json.NewDecoder(resp.Body).Decode(out))
	}
	return resp.StatusCode
}

func TestTheAPITakesAPersonThroughARecovery(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	_, _, _ = e.attacked(state)
	op, _ := AddOperator(e.dir, "alice")
	// A host's token, or none, reads nothing.
	for _, tok := range []string{e.token, "", "hvo_not-a-token"} {
		for _, p := range []string{api.AssetsPath, api.Path(api.TimelinePath, "docs", ""), api.Path(api.PlanPath, "docs", "latest")} {
			if code := e.get("GET", p, tok, nil, nil); code != 401 {
				t.Errorf("%s with %q: %d", p, tok, code)
			}
		}
	}
	var assets []api.Asset
	if e.get("GET", api.AssetsPath, op, nil, &assets) != 200 || len(assets) != 1 || assets[0].Verdict != entry.Infected || assets[0].Incident != "open" {
		t.Fatalf("%+v", assets)
	}
	var tl api.Timeline
	e.get("GET", api.Path(api.TimelinePath, "docs", "")+"?limit=5", op, nil, &tl)
	if len(tl.Events) != 5 || !tl.More || tl.Events[0].Seq < tl.Events[4].Seq {
		t.Fatalf("%+v", tl)
	}
	e.get("GET", api.Path(api.TimelinePath, "docs", ""), op, nil, &tl)
	found := false
	for _, ev := range tl.Events {
		if ev.Kind == "verdict" && ev.Verdict == entry.Infected && len(ev.Details) > 0 && strings.Contains(strings.Join(ev.Details, " "), "canary") {
			found = true
		}
	}
	if !found {
		t.Errorf("no infected verdict with its findings: %+v", tl.Events)
	}
	if e.get("GET", api.Path(api.TimelinePath, "nobody", ""), op, nil, nil) != 404 {
		t.Error("an asset that is not")
	}
	// Plan, again through the API, and decide.
	var p api.Plan
	if e.get("POST", api.Path(api.PlansPath, "docs", ""), op, nil, &p) != 200 || p.Code == "" || len(p.Items) == 0 || p.Decidable != "" || p.Needed != 1 {
		t.Fatalf("%+v", p)
	}
	var latest api.Plan
	e.get("GET", api.Path(api.PlanPath, "docs", "latest"), op, nil, &latest)
	if latest.Seq != p.Seq || latest.Code != p.Code {
		t.Fatalf("%+v", latest)
	}
	seq := api.Path(api.DecisionPath, "docs", itoa(p.Seq))
	if code := e.get("POST", seq, op, api.Decision{Code: "zzzzzzzz", Approve: true}, nil); code != 409 {
		t.Errorf("a wrong code: %d", code)
	}
	if code := e.get("POST", seq, e.token, api.Decision{Code: p.Code, Approve: true}, nil); code != 401 {
		t.Errorf("a host's token: %d", code)
	}
	var after api.Plan
	if code := e.get("POST", seq, op, api.Decision{Code: p.Code, Approve: true}, &after); code != 200 || len(after.Decisions) != 1 || after.Decidable == "" {
		t.Fatalf("%d %+v", code, after)
	}
	var rec api.Recovery
	e.get("GET", api.Path(api.RecoveryPath, "docs", ""), op, nil, &rec)
	if len(rec.Steps) != 1 || rec.Steps[0].Step != entry.StepApproved {
		t.Fatalf("%+v", rec)
	}
	e.runAgentWith(state, "")
	e.waitFor("the cutover", func() bool {
		e.get("GET", api.Path(api.RecoveryPath, "docs", ""), op, nil, &rec)
		return rec.Steps[len(rec.Steps)-1].Step == entry.StepCutOver
	})
	e.get("GET", api.AssetsPath, op, nil, &assets)
	if assets[0].Incident != "closed" || assets[0].Recovery != entry.StepCutOver {
		t.Errorf("%+v", assets)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// The page loads nothing but itself and calls nothing but this server.
func TestThePageIsServedUnderAStrictPolicy(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/", "/app.js", "/style.css"} {
		resp, err := http.Get(e.http.URL + p)
		must(t, err)
		resp.Body.Close()
		csp := resp.Header.Get("Content-Security-Policy")
		if resp.StatusCode != 200 || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") ||
			resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %q", p, resp.StatusCode, csp)
		}
	}
	page, _ := web.ReadFile("web/app.js")
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if bytes.Contains(page, []byte(bad)) {
			t.Errorf("the page uses %s", bad)
		}
	}
}

// The page, run against this server with a stand-in for a browser's document:
// signing in, the incident, a plan made and approved with the page's own buttons.
func TestThePageTakesAPersonThroughAPlan(t *testing.T) {
	pageFlow(t, "")
}

// The page's own dismissal button closes an incident that is a false alarm.
func TestThePageDismissesAFalseAlarm(t *testing.T) {
	pageFlow(t, "dismiss")
}

func pageFlow(t *testing.T, mode string) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node to run the page with")
	}
	e := newEnv(t)
	if mode == "dismiss" {
		state := t.TempDir()
		e.honest(state)
		e.honest(state)
		e.falseAlarm(state)
	} else {
		e.attacked(t.TempDir())
	}
	op, _ := AddOperator(e.dir, "alice")
	out, err := exec.Command(node, "testdata/page.mjs", e.http.URL, op, "web/app.js", mode).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if mode == "dismiss" {
		if inc, _ := e.lastIncident(); inc.Outcome != entry.OutcomeDismissed {
			t.Errorf("the page's dismissal closed nothing: %+v", inc)
		}
		return
	}
	if e.step() != entry.StepApproved {
		t.Errorf("the page's approval started nothing: %q", e.step())
	}
}
