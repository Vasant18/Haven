package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/haven/agent"
	"github.com/Vasant18/haven/agentapi"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/internal/arktest"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/snapshot"
)

var ctx = context.Background()

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type env struct {
	t     *testing.T
	c     *arktest.Cluster
	dir   string // the control plane's
	tree  string // the asset's
	token string
	clock *clock
	srv   *Server
	http  *httptest.Server
}

func newEnv(t *testing.T) *env {
	return newEnvWith(t, arktest.Options{})
}

func newEnvWith(t *testing.T, o arktest.Options) *env {
	return newEnvPolicy(t, o, nil)
}

// newEnvPolicy is newEnvWith with the asset's policy changed by tweak first.
func newEnvPolicy(t *testing.T, o arktest.Options, tweak func(*asset.Policy)) *env {
	t.Helper()
	e := &env{t: t, c: arktest.New(t, 3, o), dir: filepath.Join(t.TempDir(), "cp"), clock: &clock{now: time.Now()}}
	must(t, Init(e.dir))
	tok, err := AddHost(e.dir, "laptop")
	must(t, err)
	e.token = tok
	e.tree = filepath.Join(t.TempDir(), "docs")
	must(t, os.MkdirAll(filepath.Join(e.tree, "reports"), 0o755))
	must(t, os.WriteFile(filepath.Join(e.tree, "notes.txt"), bytes.Repeat([]byte("notes on the budget\n"), 200), 0o644))
	must(t, os.WriteFile(filepath.Join(e.tree, "reports/q1.txt"), bytes.Repeat([]byte("the first quarter\n"), 500), 0o644))
	reg, err := asset.OpenRegistry(filepath.Join(e.dir, assetsDir))
	must(t, err)
	a := asset.Asset{Name: "docs", Host: "laptop", Path: e.tree}
	a.Policy.Every = asset.Duration(time.Minute)
	a.Policy.Canaries = 3
	if tweak != nil {
		tweak(&a.Policy)
	}
	_, err = reg.Put(a)
	must(t, err)
	e.open()
	return e
}

func (e *env) open() {
	e.t.Helper()
	s, err := Open(ctx, Config{Dir: e.dir, Conn: e.c.Conn(), Now: e.clock.Now, MaxWait: time.Second, RetryAfter: time.Minute, Logf: e.t.Logf, PutToken: arktest.PutToken})
	must(e.t, err)
	e.srv = s
	if e.http != nil {
		e.http.Close()
	}
	e.http = httptest.NewServer(s.Handler())
	e.t.Cleanup(e.http.Close)
}

// runAgent runs an agent for the asset's host until the test ends.
func (e *env) runAgent() {
	e.runAgentWith(e.t.TempDir(), "")
}

// runAgentWith runs an agent with its state in state and scanner, if any, run
// over clean rooms; it returns a stop that waits for it to stop.
func (e *env) runAgentWith(state, scanner string) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	stopped := sync.OnceFunc(func() { cancel(); <-done })
	e.t.Cleanup(stopped)
	go func() {
		defer close(done)
		agent.Run(ctx, agent.Config{Server: e.http.URL, Token: e.token, Host: "laptop", State: state, Wait: 300 * time.Millisecond, Logf: e.t.Logf, Scanner: scanner})
	}()
	return stopped
}

func (e *env) records(kind ledger.Kind) []ledger.Record {
	l, ok := e.srv.Ledger("docs")
	if !ok {
		e.t.Fatal("no ledger for docs")
	}
	var out []ledger.Record
	for _, r := range l.Records() {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

func (e *env) waitFor(what string, ok func() bool) {
	e.t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			e.t.Fatalf("waited 15 s for %s", what)
		}
	}
}

func TestSnapshotsAreTakenOnScheduleAndRecorded(t *testing.T) {
	e := newEnv(t)
	if n := len(e.records(ledger.KindAsset)); n != 1 {
		t.Fatalf("%d asset records", n)
	}
	e.runAgent()
	e.waitFor("the first snapshot and its canaries", func() bool { return len(e.records(ledger.KindCanary)) == 1 })
	snaps, reps := e.records(ledger.KindSnapshot), e.records(ledger.KindReport)
	if len(snaps) != 1 || len(reps) != 1 {
		t.Fatalf("%d snapshots, %d reports", len(snaps), len(reps))
	}
	var sn entry.Snapshot
	var rp entry.Report
	var cn entry.Canary
	must(t, snaps[0].Decode(&sn))
	must(t, reps[0].Decode(&rp))
	must(t, e.records(ledger.KindCanary)[0].Decode(&cn))
	if rp.Snapshot != sn.ID || sn.Files != 5 || !rp.First || rp.Host != "laptop" || len(cn.Canaries) != 3 || cn.Snapshot != sn.ID {
		t.Fatalf("snapshot %+v\nreport %+v\ncanaries %+v", sn, rp, cn)
	}
	// The report is kept whole, as evidence.
	l, _ := e.srv.Ledger("docs")
	raw, err := l.Evidence(ctx, reps[0].Seq, entry.ReportEvidence)
	must(t, err)
	var full snapshot.Report
	must(t, json.Unmarshal(raw, &full))
	if full.Snapshot != sn.ID || len(full.Planted) != 3 {
		t.Errorf("%+v", full)
	}

	// Not due yet: nothing more.
	e.clock.Add(30 * time.Second)
	time.Sleep(800 * time.Millisecond)
	if n := len(e.records(ledger.KindSnapshot)); n != 1 {
		t.Fatalf("%d snapshots half way to the next", n)
	}
	// Due, and something changed: a new snapshot, a new report, no more canaries.
	must(t, os.WriteFile(filepath.Join(e.tree, "reports/q2.txt"), []byte("the second quarter\n"), 0o644))
	e.clock.Add(31 * time.Second)
	e.waitFor("the second snapshot", func() bool { return len(e.records(ledger.KindReport)) == 2 })
	if n := len(e.records(ledger.KindSnapshot)); n != 2 {
		t.Fatalf("%d snapshots", n)
	}
	var rp2 entry.Report
	must(t, e.records(ledger.KindReport)[1].Decode(&rp2))
	if rp2.Added != 1 || rp2.First {
		t.Errorf("%+v", rp2)
	}
	if n := len(e.records(ledger.KindCanary)); n != 1 {
		t.Errorf("canaries recorded %d times", n)
	}
	// Due, and nothing changed: the same tree, and nothing new in the ledger.
	before := e.srv.assets["docs"].ledger.Len()
	e.clock.Add(61 * time.Second)
	e.waitFor("the unchanged snapshot", func() bool {
		e.srv.mu.Lock()
		defer e.srv.mu.Unlock()
		return e.srv.assets["docs"].task == nil && e.srv.assets["docs"].last.Equal(e.clock.Now())
	})
	if after := e.srv.assets["docs"].ledger.Len(); after != before {
		t.Errorf("an unchanged snapshot added %d records", after-before)
	}
}

func (e *env) do(method, path, token string, body any) *http.Response {
	e.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, e.http.URL+path, bytes.NewReader(b))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	must(e.t, err)
	resp.Body.Close()
	return resp
}

func (e *env) claimTask() agentapi.Task {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.http.URL+agentapi.WorkPath+"?wait=1s", nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := http.DefaultClient.Do(req)
	must(e.t, err)
	defer resp.Body.Close()
	var w agentapi.Work
	must(e.t, json.NewDecoder(resp.Body).Decode(&w))
	if len(w.Tasks) != 1 {
		e.t.Fatalf("%d tasks", len(w.Tasks))
	}
	return w.Tasks[0]
}

// An agent's token lets it ask for its host's work and say what it did, and
// nothing about any other host's assets; what it says is checked against ARK.
func TestAnAgentIsHeldToItsOwnWorkAndToTheCatalog(t *testing.T) {
	e := newEnv(t)
	other, err := AddHost(e.dir, "server2")
	must(t, err)
	e.srv.Tick(ctx)
	if r := e.do("GET", agentapi.WorkPath, "", nil); r.StatusCode != 401 {
		t.Errorf("no token: %d", r.StatusCode)
	}
	if r := e.do("GET", agentapi.WorkPath, "hv_wrong", nil); r.StatusCode != 401 {
		t.Errorf("a wrong token: %d", r.StatusCode)
	}
	if tasks := e.srv.claim("server2"); len(tasks) != 0 {
		t.Fatalf("another host was given %+v", tasks)
	}
	task := e.claimTask()
	if len(task.Baits) != 3 || task.Asset.Name != "docs" {
		t.Fatalf("%+v", task)
	}
	// One task out at a time, until it has been waited for long enough.
	if tasks := e.srv.claim("laptop"); len(tasks) != 0 {
		t.Fatalf("a second task while the first is out: %+v", tasks)
	}
	// The task holds the put-only token, never the cluster's.
	if task.PutToken != arktest.PutToken || task.PutToken == arktest.Token || len(task.Nodes) != 3 || task.Writes != 2 {
		t.Fatalf("%+v", task)
	}
	// A real snapshot, so that only the checks below make a report fail.
	res := build(t, task)
	good := agentapi.Done{Task: task.ID, Asset: "docs", Snapshot: res.ID, Manifest: res.Manifest, Report: &res.Report}

	if r := e.do("POST", agentapi.DonePath, other, good); r.StatusCode != 403 {
		t.Errorf("another host reporting for docs: %d", r.StatusCode)
	}
	stale := good
	stale.Task = "0123"
	if r := e.do("POST", agentapi.DonePath, e.token, stale); r.StatusCode != 409 {
		t.Errorf("a task not handed out: %d", r.StatusCode)
	}
	notThere := good
	notThere.Snapshot = chunk.Sum([]byte("no such backup"))
	rep := res.Report
	rep.Snapshot = notThere.Snapshot
	notThere.Report = &rep
	if r := e.do("POST", agentapi.DonePath, e.token, notThere); r.StatusCode != 400 {
		t.Errorf("a manifest that is not the snapshot's: %d", r.StatusCode)
	}
	// A manifest naming a chunk nobody stored.
	m, err := manifest.Decode(res.Manifest)
	must(t, err)
	for i, en := range m.Entries {
		if en.Kind == manifest.File && len(en.Chunks) > 0 {
			m.Entries[i].Chunks[0] = chunk.Sum([]byte("a chunk nobody stored"))
			break
		}
	}
	forged, err := manifest.Encode(m)
	must(t, err)
	rep3 := res.Report
	rep3.Snapshot = chunk.Sum(forged)
	if r := e.do("POST", agentapi.DonePath, e.token, agentapi.Done{Task: task.ID, Asset: "docs", Snapshot: rep3.Snapshot, Manifest: forged, Report: &rep3}); r.StatusCode != 409 {
		t.Errorf("a manifest naming a chunk the cluster does not hold: %d", r.StatusCode)
	}
	var f entry.Failure
	if notes := e.records(ledger.KindNote); len(notes) != 1 || notes[0].Decode(&f) != nil || f.Note != "chunks missing" {
		t.Errorf("the missing chunks were not noted: %+v", notes)
	}
	// That task is gone; the good report needs the next one.
	task = e.claimPrepared("laptop")[0]
	res = build(t, task)
	good = agentapi.Done{Task: task.ID, Asset: "docs", Snapshot: res.ID, Manifest: res.Manifest, Report: &res.Report}
	if bs, _ := e.c.Meta.Backups(ctx, "haven/docs"); len(bs) != 0 {
		t.Fatalf("committed %d backups from refused reports", len(bs))
	}
	lying := good
	rep2 := res.Report
	rep2.Host = "server2"
	lying.Report = &rep2
	if r := e.do("POST", agentapi.DonePath, e.token, lying); r.StatusCode != 400 {
		t.Errorf("a report of another host: %d", r.StatusCode)
	}
	var extra map[string]any
	b, _ := json.Marshal(good)
	json.Unmarshal(b, &extra)
	extra["verdict"] = "clean"
	if r := e.do("POST", agentapi.DonePath, e.token, extra); r.StatusCode != 400 {
		t.Errorf("a report with a field it may not have: %d", r.StatusCode)
	}
	if n := len(e.records(ledger.KindReport)); n != 0 {
		t.Fatalf("%d reports kept from refused requests", n)
	}
	if r := e.do("POST", agentapi.DonePath, e.token, good); r.StatusCode != 204 {
		t.Fatalf("the good report: %d", r.StatusCode)
	}
	if len(e.records(ledger.KindReport)) != 1 || len(e.records(ledger.KindCanary)) != 1 {
		t.Error("the good report was not recorded")
	}
	if r := e.do("POST", agentapi.DonePath, e.token, good); r.StatusCode != 409 {
		t.Errorf("the same task reported twice: %d", r.StatusCode)
	}
}

// build takes a snapshot for a task as an agent does, with the put-only token.
func build(t *testing.T, task agentapi.Task) snapshot.Result {
	t.Helper()
	cl, err := client.NewCluster(task.Nodes, task.PutToken, task.Replicas, task.Writes)
	must(t, err)
	res, err := snapshot.Build(ctx, snapshot.Options{Asset: task.Asset, State: t.TempDir(), Host: "laptop", Baits: task.Baits}, cl)
	must(t, err)
	return res
}

func (e *env) claimPrepared(host string) []agentapi.Task {
	e.t.Helper()
	tasks := e.srv.claim(host)
	for i := range tasks {
		must(e.t, e.srv.prepare(ctx, &tasks[i]))
	}
	return tasks
}

func TestATaskNotReportedOnIsHandedOutAgain(t *testing.T) {
	e := newEnv(t)
	first := e.claimPrepared("laptop")
	if len(first) != 1 {
		t.Fatal(first)
	}
	// Its agent says it is still at it: not handed out again, however long.
	for range 3 {
		e.clock.Add(90 * time.Second)
		if r := e.do("POST", agentapi.BeatPath, e.token, agentapi.Working{Task: first[0].ID, Asset: "docs"}); r.StatusCode != 204 {
			t.Fatalf("a beat: %d", r.StatusCode)
		}
		if again := e.srv.claim("laptop"); len(again) != 0 {
			t.Fatalf("handed out again while its agent is at it: %+v", again)
		}
	}
	if r := e.do("POST", agentapi.BeatPath, e.token, agentapi.Working{Task: "another", Asset: "docs"}); r.StatusCode != 409 {
		t.Errorf("a beat for a task that is not out: %d", r.StatusCode)
	}
	// It falls silent: two minutes on, the task is handed out again.
	e.clock.Add(time.Minute)
	if again := e.srv.claim("laptop"); len(again) != 0 {
		t.Fatalf("handed out again after a minute's silence: %+v", again)
	}
	e.clock.Add(90 * time.Second)
	again := e.claimPrepared("laptop")
	if len(again) != 1 || again[0].ID == first[0].ID {
		t.Fatalf("%+v", again)
	}
	// The first task's report is now too late.
	res := build(t, again[0])
	if r := e.do("POST", agentapi.DonePath, e.token, agentapi.Done{Task: first[0].ID, Asset: "docs", Snapshot: res.ID, Manifest: res.Manifest, Report: &res.Report}); r.StatusCode != 409 {
		t.Errorf("a task handed out again was reported on under its old id: %d", r.StatusCode)
	}
}

// A backup committed to the asset's set by anyone is recorded, from the catalog.
func TestASnapshotCommittedWithoutTheAgentIsRecorded(t *testing.T) {
	e := newEnv(t)
	cl, err := e.c.Conn().Chunks(ctx)
	must(t, err)
	b, err := e.c.Meta.Backup(ctx, cl, "haven/docs", e.tree)
	must(t, err)
	e.srv.Tick(ctx)
	snaps := e.records(ledger.KindSnapshot)
	if len(snaps) != 1 {
		t.Fatalf("%d snapshots", len(snaps))
	}
	var sn entry.Snapshot
	must(t, snaps[0].Decode(&sn))
	if sn.ID != b.ID || len(e.records(ledger.KindReport)) != 0 {
		t.Errorf("%+v", sn)
	}
	e.srv.Tick(ctx)
	if n := len(e.records(ledger.KindSnapshot)); n != 1 {
		t.Errorf("recorded %d times", n)
	}
}

func TestARestartedControlPlaneCarriesOn(t *testing.T) {
	e := newEnv(t)
	e.runAgent()
	e.waitFor("the first snapshot", func() bool { return len(e.records(ledger.KindCanary)) == 1 })
	l, _ := e.srv.Ledger("docs")
	head := l.Head()

	e.open()
	l2, _ := e.srv.Ledger("docs")
	if l2.Head() != head {
		t.Fatal("reopened with another ledger")
	}
	// Not due again straight away, and the canaries are not sent again.
	if tasks := e.srv.claim("laptop"); len(tasks) != 0 {
		t.Fatalf("a task straight after the restart: %+v", tasks)
	}
	e.clock.Add(61 * time.Second)
	tasks := e.srv.claim("laptop")
	if len(tasks) != 1 || len(tasks[0].Baits) != 0 {
		t.Fatalf("%+v", tasks)
	}
	if n := len(e.records(ledger.KindAsset)); n != 1 {
		t.Errorf("the asset recorded %d times", n)
	}
}

func TestAFailedSnapshotIsRecordedAndTriedAgainLater(t *testing.T) {
	e := newEnv(t)
	must(t, os.RemoveAll(e.tree))
	e.runAgent()
	e.waitFor("the failure", func() bool { return len(e.records(ledger.KindNote)) == 1 })
	var f entry.Failure
	must(t, e.records(ledger.KindNote)[0].Decode(&f))
	if f.Note != "snapshot failed" || f.Host != "laptop" || !strings.Contains(f.Error, "no such file") {
		t.Errorf("%+v", f)
	}
	time.Sleep(700 * time.Millisecond)
	if n := len(e.records(ledger.KindNote)); n != 1 {
		t.Fatalf("tried again %d times within the retry time", n-1)
	}
	must(t, os.MkdirAll(e.tree, 0o755))
	must(t, os.WriteFile(filepath.Join(e.tree, "back.txt"), []byte("back again\n"), 0o644))
	e.clock.Add(61 * time.Second)
	e.waitFor("the snapshot after the retry", func() bool { return len(e.records(ledger.KindSnapshot)) == 1 })
}

func TestTheAssetsPolicyIsSetInARK(t *testing.T) {
	e := newEnv(t)
	pols, err := e.c.Meta.Policies(ctx)
	must(t, err)
	a := e.srv.assets["docs"].asset
	if p := pols["haven/docs"]; p.Lock != a.Policy.Lock.D() || p.KeepLast != a.Policy.KeepLast || p.KeepDaily != a.Policy.KeepDaily {
		t.Errorf("the snapshots' policy %+v", p)
	}
	if p := pols["haven/docs/ledger"]; p.Lock != a.Policy.LedgerLock.D() || p.KeepLast != 0 {
		t.Errorf("the ledger's policy %+v", p)
	}
	// A policy with a shorter lock changes the keep rules and leaves the lock.
	reg, _ := asset.OpenRegistry(filepath.Join(e.dir, assetsDir))
	a.Policy.Lock = asset.Duration(2 * time.Hour)
	a.Policy.KeepLast = 5
	_, err = reg.Put(a)
	must(t, err)
	e.srv.Tick(ctx)
	pols, _ = e.c.Meta.Policies(ctx)
	if p := pols["haven/docs"]; p.Lock != 30*24*time.Hour || p.KeepLast != 5 {
		t.Errorf("after the change %+v", p)
	}
	if n := len(e.records(ledger.KindAsset)); n != 2 {
		t.Errorf("the change was recorded %d times", n-1)
	}
}

// An upload that a sweep of ARK's collection overlapped is not committed: the
// agent is told to take it again, and the next task does.
func TestASweptUploadIsTakenAgain(t *testing.T) {
	e := newEnvWith(t, arktest.Options{Grace: 300 * time.Millisecond})
	task := e.claimPrepared("laptop")[0]
	res := build(t, task)
	// Something for collection to sweep, and time for it to.
	cl, err := e.c.Conn().Chunks(ctx)
	must(t, err)
	garbage := chunk.Sum([]byte("garbage"))
	must(t, cl.Put(ctx, garbage, []byte("garbage")))
	e.waitFor("a sweep", func() bool { return e.c.Held(garbage) == 0 })
	r := e.do("POST", agentapi.DonePath, e.token, agentapi.Done{Task: task.ID, Asset: "docs", Snapshot: res.ID, Manifest: res.Manifest, Report: &res.Report})
	if r.StatusCode != 409 {
		t.Fatalf("a swept upload: %d", r.StatusCode)
	}
	if bs, _ := e.c.Meta.Backups(ctx, "haven/docs"); len(bs) != 0 {
		t.Fatal("a swept upload was committed")
	}
	again := e.claimPrepared("laptop")
	if len(again) != 1 {
		t.Fatalf("no task after the sweep: %+v", again)
	}
	res2 := build(t, again[0])
	if r := e.do("POST", agentapi.DonePath, e.token, agentapi.Done{Task: again[0].ID, Asset: "docs", Snapshot: res2.ID, Manifest: res2.Manifest, Report: &res2.Report}); r.StatusCode != 204 {
		t.Fatalf("the snapshot taken again: %d", r.StatusCode)
	}
}

// snapshotNow takes and reports a snapshot as an agent would, from the same agent
// state each time, and lets the control plane judge it.
func (e *env) snapshotNow(state string) {
	e.snapshotWith(state, nil)
}

// snapshotWith is snapshotNow, with the report changed by lie before it is sent.
func (e *env) snapshotWith(state string, lie func(*snapshot.Report)) {
	e.t.Helper()
	e.clock.Add(61 * time.Minute)
	tasks := e.claimPrepared("laptop")
	if len(tasks) != 1 {
		e.t.Fatalf("%d tasks", len(tasks))
	}
	cl, err := client.NewCluster(tasks[0].Nodes, tasks[0].PutToken, tasks[0].Replicas, tasks[0].Writes)
	must(e.t, err)
	res, err := snapshot.Build(ctx, snapshot.Options{Asset: tasks[0].Asset, State: state, Host: "laptop", Baits: tasks[0].Baits}, cl)
	must(e.t, err)
	if lie != nil {
		lie(&res.Report)
	}
	if r := e.do("POST", agentapi.DonePath, e.token, agentapi.Done{Task: tasks[0].ID, Asset: "docs", Snapshot: res.ID, Manifest: res.Manifest, Report: &res.Report}); r.StatusCode != 204 {
		e.t.Fatalf("done: %d", r.StatusCode)
	}
	must(e.t, res.Keep())
	e.srv.Tick(ctx)
}

func (e *env) verdicts() []entry.Verdict {
	var out []entry.Verdict
	for _, r := range e.records(ledger.KindVerdict) {
		var v entry.Verdict
		must(e.t, r.Decode(&v))
		out = append(out, v)
	}
	return out
}

// Every snapshot is judged, in order, against the one before; a canary touched on
// the host makes the next snapshot infected.
func TestSnapshotsAreJudgedAndATouchedCanaryIsInfected(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	e.snapshotNow(state)
	must(t, os.WriteFile(filepath.Join(e.tree, "notes.txt"), bytes.Repeat([]byte("notes on the budget, revised\n"), 200), 0o644))
	e.snapshotNow(state)
	vs := e.verdicts()
	if len(vs) != 2 || vs[0].Verdict != entry.Clean || !vs[0].Previous.IsZero() || vs[1].Verdict != entry.Clean || vs[1].Previous != vs[0].Snapshot || vs[1].Stats.Modified != 1 {
		t.Fatalf("%+v", vs)
	}
	l, _ := e.srv.Ledger("docs")
	raw, err := l.Evidence(ctx, e.records(ledger.KindVerdict)[1].Seq, entry.MeasurementsEvidence)
	must(t, err)
	if !strings.Contains(string(raw), `"path":"notes.txt"`) {
		t.Errorf("the measurements: %s", raw)
	}
	var cn entry.Canary
	must(t, e.records(ledger.KindCanary)[0].Decode(&cn))
	must(t, os.WriteFile(filepath.Join(e.tree, cn.Canaries[0].Path), bytes.Repeat([]byte{0x5a, 0xa5, 0x3c}, 2000), 0o644))
	e.snapshotNow(state)
	vs = e.verdicts()
	last := vs[len(vs)-1]
	if last.Verdict != entry.Infected || last.Findings[0].Rule != "canary" || last.Findings[0].Files[0] != cn.Canaries[0].Path {
		t.Fatalf("%+v", last)
	}
}

// A snapshot recorded and not yet judged when the control plane stopped is judged
// once it is back, and nothing is judged twice.
func TestARestartedControlPlaneJudgesWhatWasLeft(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	e.snapshotNow(state)
	cl, err := e.c.Conn().Chunks(ctx)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(e.tree, "later.txt"), []byte("written later\n"), 0o644))
	_, err = e.c.Meta.Backup(ctx, cl, "haven/docs", e.tree)
	must(t, err)
	must(t, e.srv.syncCatalog(ctx, e.srv.assets["docs"]))
	if n := len(e.verdicts()); n != 1 {
		t.Fatalf("%d verdicts before the restart", n)
	}
	e.open()
	e.srv.Tick(ctx)
	e.srv.Tick(ctx)
	vs := e.verdicts()
	if len(vs) != 2 || vs[1].Stats.Added != 1 {
		t.Fatalf("%+v", vs)
	}
}

// The agent's report goes to the analyzer: one that hides what changed is a
// finding.
func TestAReportThatHidesAChangeIsAFinding(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	e.snapshotNow(state)
	must(t, os.WriteFile(filepath.Join(e.tree, "new.txt"), []byte("a new file\n"), 0o644))
	e.snapshotWith(state, func(r *snapshot.Report) { r.Added, r.Changes = 0, nil })
	vs := e.verdicts()
	last := vs[len(vs)-1]
	if last.Verdict != entry.Suspect || !slices.ContainsFunc(last.Findings, func(f entry.Finding) bool { return f.Rule == "report" }) {
		t.Fatalf("%+v", last)
	}
}

func (e *env) isolations() []entry.Isolation {
	var out []entry.Isolation
	for _, r := range e.records(ledger.KindIsolation) {
		var i entry.Isolation
		must(e.t, r.Decode(&i))
		out = append(out, i)
	}
	return out
}

// A snapshot judged not clean is isolated: it, and the snapshots before it, are
// held for the isolation hold, and cannot be forgotten.
func TestASnapshotNotJudgedCleanIsIsolated(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	e.snapshotNow(state)
	must(t, os.WriteFile(filepath.Join(e.tree, "notes.txt"), []byte("revised\n"), 0o644))
	e.snapshotNow(state)
	if n := len(e.isolations()); n != 0 {
		t.Fatalf("%d isolations of clean snapshots", n)
	}
	var cn entry.Canary
	must(t, e.records(ledger.KindCanary)[0].Decode(&cn))
	must(t, os.WriteFile(filepath.Join(e.tree, cn.Canaries[0].Path), bytes.Repeat([]byte{0x5a, 0xa5, 0x3c}, 2000), 0o644))
	e.snapshotNow(state)
	vs := e.verdicts()
	if vs[2].Verdict != entry.Infected {
		t.Fatalf("%+v", vs[2])
	}
	is := e.isolations()
	if len(is) != 1 || is[0].Snapshot != vs[2].Snapshot || is[0].Verdict != entry.Infected || len(is[0].Locked) != 3 || len(is[0].Missing) != 0 {
		t.Fatalf("%+v", is)
	}
	if is[0].Locked[2] != vs[2].Snapshot || is[0].Locked[0] != vs[0].Snapshot {
		t.Errorf("locked %v", is[0].Locked)
	}
	bs, err := e.c.Meta.Backups(ctx, "haven/docs")
	must(t, err)
	a := e.srv.assets["docs"].asset
	for _, b := range bs {
		if b.LockUntil.Before(time.Now().Add(a.Policy.IsolationHold.D() - time.Hour)) {
			t.Errorf("backup %s locked only until %v", b.ID, b.LockUntil)
		}
		if err := e.c.Meta.Forget(ctx, b.Set, b.ID); err == nil {
			t.Errorf("an isolated snapshot %s was forgotten", b.ID)
		}
	}
	// Done once: the next tick does not isolate again.
	e.srv.Tick(ctx)
	if n := len(e.isolations()); n != 1 {
		t.Errorf("%d isolations after a tick", n)
	}
}

// A verdict whose isolation was not recorded (a crash between the two) is isolated
// at the next tick.
func TestAnIsolationLeftUndoneIsDoneAtTheNextTick(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	e.snapshotNow(state)
	l, _ := e.srv.Ledger("docs")
	var first entry.Verdict
	must(t, e.records(ledger.KindVerdict)[0].Decode(&first))
	// A suspect verdict, recorded as the analyzer would, and nothing after it.
	v := first
	v.Verdict, v.Score = entry.Suspect, 40
	_, _, err := l.Append(ctx, ledger.KindVerdict, v, nil)
	must(t, err)
	e.srv.Tick(ctx)
	is := e.isolations()
	if len(is) != 1 || is[0].Snapshot != v.Snapshot || is[0].Verdict != entry.Suspect {
		t.Fatalf("%+v", is)
	}
	// And the incident, once.
	e.srv.Tick(ctx)
	if incs := e.records(ledger.KindIncident); len(incs) != 1 {
		t.Fatalf("%d incidents", len(incs))
	}
}

// Retention takes what no rule keeps once its lock ends: an isolated snapshot is
// locked, and stays. With a lock of a minute, this takes a minute.
func TestRetentionCannotTakeAnIsolatedSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a lock of a minute to end")
	}
	c := arktest.New(t, 3, arktest.Options{Grace: time.Second})
	dir := filepath.Join(t.TempDir(), "cp")
	must(t, Init(dir))
	tree := filepath.Join(t.TempDir(), "docs")
	must(t, os.MkdirAll(tree, 0o755))
	reg, err := asset.OpenRegistry(filepath.Join(dir, assetsDir))
	must(t, err)
	a := asset.Asset{Name: "docs", Host: "laptop", Path: tree}
	a.Policy.Every, a.Policy.Lock, a.Policy.KeepLast = asset.Duration(time.Minute), asset.Duration(time.Minute), 1
	_, err = reg.Put(a)
	must(t, err)
	s, err := Open(ctx, Config{Dir: dir, Conn: c.Conn(), Logf: t.Logf, PutToken: arktest.PutToken, IsolateBefore: 1})
	must(t, err)
	cl, err := c.Conn().Chunks(ctx)
	must(t, err)
	var ids []chunk.Hash
	for i := range 4 {
		must(t, os.WriteFile(filepath.Join(tree, "f.txt"), []byte(fmt.Sprintf("version %d\n", i)), 0o644))
		b, err := c.Meta.Backup(ctx, cl, "haven/docs", tree)
		must(t, err)
		ids = append(ids, b.ID)
		must(t, s.syncCatalog(ctx, s.assets["docs"]))
	}
	// The third judged suspect: it and the second are isolated.
	l, _ := s.Ledger("docs")
	_, _, err = l.Append(ctx, ledger.KindVerdict, entry.Verdict{Snapshot: ids[2], Verdict: entry.Suspect, Rules: "test"}, nil)
	must(t, err)
	must(t, s.isolateAll(ctx, s.assets["docs"]))
	gone := func(id chunk.Hash) bool {
		bs, _ := c.Meta.Backups(ctx, "haven/docs")
		return !slices.ContainsFunc(bs, func(b meta.Backup) bool { return b.ID == id })
	}
	for deadline := time.Now().Add(90 * time.Second); !gone(ids[0]); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("retention never took the first snapshot")
		}
	}
	if gone(ids[1]) || gone(ids[2]) || gone(ids[3]) {
		t.Errorf("retention took an isolated snapshot, or the newest: %v %v %v", gone(ids[1]), gone(ids[2]), gone(ids[3]))
	}
}

// An infected snapshot opens an incident; a plan made from it takes the clean
// point, keeps the honest work after it, leaves the attack out, and is recorded.
func TestAnIncidentIsOpenedAndARecoveryPlanned(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	if _, _, err := e.srv.Plan(ctx, "docs"); err == nil {
		t.Fatal("a plan with no incident")
	}
	e.snapshotNow(state)
	must(t, os.WriteFile(filepath.Join(e.tree, "reports/q2.txt"), []byte("the second quarter, written before the attack\n"), 0o644))
	e.snapshotNow(state)
	must(t, os.WriteFile(filepath.Join(e.tree, "reports/q3.txt"), []byte("the third quarter, written the hour before\n"), 0o644))
	e.snapshotNow(state)
	// The attack, and honest work beside it.
	original, _ := os.ReadFile(filepath.Join(e.tree, "notes.txt"))
	ciphertext := make([]byte, len(original))
	for i := range ciphertext {
		ciphertext[i] = byte(i*131 + 7)
	}
	must(t, os.WriteFile(filepath.Join(e.tree, "notes.txt"), ciphertext, 0o644))
	var cn entry.Canary
	must(t, e.records(ledger.KindCanary)[0].Decode(&cn))
	must(t, os.WriteFile(filepath.Join(e.tree, cn.Canaries[0].Path), bytes.Repeat([]byte{0x5a, 0xa5, 0x3c}, 2000), 0o644))
	must(t, os.WriteFile(filepath.Join(e.tree, "minutes.txt"), []byte("minutes of the meeting held during the attack\n"), 0o644))
	e.snapshotNow(state)
	vs := e.verdicts()
	if vs[3].Verdict != entry.Infected {
		t.Fatalf("%+v", vs[3])
	}
	var incs []entry.Incident
	for _, r := range e.records(ledger.KindIncident) {
		var i entry.Incident
		must(t, r.Decode(&i))
		incs = append(incs, i)
	}
	if len(incs) != 1 || incs[0].Status != "open" || incs[0].Onset != vs[3].Snapshot || incs[0].CleanPoint != vs[1].Snapshot {
		t.Fatalf("%+v", incs)
	}
	// More of the attack: another alarm in the same incident, and no new record.
	must(t, os.WriteFile(filepath.Join(e.tree, "reports/q2.txt"), ciphertext, 0o644))
	e.snapshotNow(state)
	e.srv.Tick(ctx)
	if vs = e.verdicts(); len(vs) != 5 || vs[4].Verdict == entry.Clean {
		t.Fatalf("%+v", vs)
	}
	if n := len(e.records(ledger.KindIncident)); n != 1 {
		t.Fatalf("%d incidents", n)
	}
	p, seq, err := e.srv.Plan(ctx, "docs")
	must(t, err)
	if p.Base != vs[1].Snapshot || p.Newest != vs[4].Snapshot {
		t.Fatalf("%+v", p)
	}
	want := map[string]string{
		"notes.txt":         string(original),
		"reports/q2.txt":    "the second quarter, written before the attack\n",
		"reports/q3.txt":    "the third quarter, written the hour before\n",
		"minutes.txt":       "minutes of the meeting held during the attack\n",
		cn.Canaries[0].Path: "",
	}
	cl, _ := e.c.Conn().Chunks(ctx)
	for _, en := range p.Tree.Entries {
		w, ok := want[en.Path]
		if !ok || en.Kind != manifest.File {
			continue
		}
		var got []byte
		for _, h := range en.Chunks {
			b, err := cl.Get(ctx, h)
			must(t, err)
			got = append(got, b...)
		}
		if w == "" {
			if chunk.Sum(got) != cn.Canaries[0].Hash {
				t.Errorf("the canary is not put back as planted")
			}
		} else if string(got) != w {
			t.Errorf("%s in the plan: %.40q", en.Path, got)
		}
		delete(want, en.Path)
	}
	if len(want) != 0 {
		t.Errorf("not in the plan: %v", want)
	}
	l, _ := e.srv.Ledger("docs")
	r, _, _ := l.Get(seq)
	var rec entry.Plan
	must(t, r.Decode(&rec))
	raw, err := l.Evidence(ctx, seq, entry.TreeEvidence)
	must(t, err)
	if r.Kind != ledger.KindPlan || rec.Tree != p.ID || chunk.Sum(raw) != rec.Tree || rec.Later < 2 {
		t.Errorf("%+v", rec)
	}
}

func TestCleanLeavesNothingHidden(t *testing.T) {
	in := "a\r\x1b[2Kb\u202ec\u2800d\u200be\u0085f\u1d159g"
	if got := clean(in, 500); strings.ContainsAny(got, "\r\x1b\u202e\u2800\u200b\u0085") {
		t.Errorf("%q still holds a hidden character", got)
	}
}
