package server

import (
	"strings"
	"testing"

	"github.com/Vasant18/haven/agentapi"
	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/internal/arktest"
)

// Every endpoint, with every credential there is: each is taken only where it is
// meant to be. A host's token reaches the agents' API and no other; a reader's,
// the reading and the account; an operator's, all of the people's API and none of
// the agents'; ARK's tokens and made-up ones, nothing.
func TestEveryCredentialIsTakenOnlyWhereItIsMeantToBe(t *testing.T) {
	e := newEnv(t)
	e.attacked(t.TempDir())
	desktop, _ := AddHost(e.dir, "desktop")
	e.srv.reload(ctx)
	reader, _ := AddReader(e.dir, "investigator")
	op, _ := AddOperator(e.dir, "alice")
	var p api.Plan
	e.get("GET", api.Path(api.PlanPath, "docs", "latest"), op, nil, &p)
	var snaps []api.Snapshot
	e.get("GET", api.Path(api.SnapshotsPath, "docs", ""), op, nil, &snaps)
	snap := snaps[len(snaps)-1].ID.String()

	creds := map[string]string{
		"none": "", "made up": "hvo_" + strings.Repeat("0", 64), "host": e.token, "another host": desktop,
		"ARK's put-only token": arktest.PutToken, "ARK's cluster token": arktest.Token, "reader": reader, "operator": op,
	}
	type endpoint struct {
		method, path string
		body         any
		takes        []string // the credentials it takes
	}
	people := []string{"reader", "operator"}
	endpoints := []endpoint{
		{"GET", agentapi.WorkPath + "?wait=0s", nil, []string{"host", "another host"}},
		{"POST", agentapi.DonePath, agentapi.Done{Task: "x", Asset: "docs"}, []string{"host"}},
		{"GET", strings.NewReplacer("{id}", "0000000000000000", "{hash}", snap).Replace(agentapi.ChunkPath), nil, []string{"host", "another host"}},
		{"GET", api.AssetsPath, nil, people},
		{"GET", api.Path(api.TimelinePath, "docs", ""), nil, people},
		{"GET", api.Path(api.PlanPath, "docs", "latest"), nil, people},
		{"GET", api.Path(api.RecoveryPath, "docs", ""), nil, people},
		{"GET", api.Path(api.SnapshotsPath, "docs", ""), nil, people},
		{"GET", api.Path(api.SnapshotPath, "docs", snap), nil, people},
		{"GET", api.Path(api.ChangesPath, "docs", "") + "?from=" + snap + "&to=" + snap, nil, people},
		{"GET", api.Path(api.HistoryPath, "docs", "") + "?path=notes.txt", nil, people},
		{"GET", api.Path(api.SamplePath, "docs", "") + "?snapshot=" + snap + "&path=notes.txt", nil, people},
		{"GET", api.Path(api.ReportPath, "docs", ""), nil, people},
		{"POST", api.Path(api.AccountsPath, "docs", ""), api.Account{Text: "an account"}, people},
		{"POST", api.Path(api.DecisionPath, "docs", itoa(p.Seq)), api.Decision{Code: "wrongcod", Approve: false}, []string{"operator"}},
		{"POST", api.Path(api.PlansPath, "docs", ""), nil, []string{"operator"}},
	}
	for _, ep := range endpoints {
		for name, tok := range creds {
			code := e.get(ep.method, ep.path, tok, ep.body, nil)
			taken := code != 401 && code != 403
			if want := contains(ep.takes, name); taken != want {
				t.Errorf("%s %s with %s: %d", ep.method, ep.path, name, code)
			}
		}
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
