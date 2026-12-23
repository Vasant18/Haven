package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/ark/place"
	"github.com/Vasant18/haven/agentapi"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/internal/arktest"
)

// fake is a control plane that hands out one task at a time and answers each
// report with the next of answers.
type fake struct {
	mu      sync.Mutex
	task    agentapi.Task
	answers []int
	dones   []agentapi.Done
	handed  int
	allow   int // how many tasks may be handed out so far
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer hv_agent" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case agentapi.WorkPath:
		work := agentapi.Work{Tasks: []agentapi.Task{}}
		if f.handed < f.allow && f.handed == len(f.dones) {
			f.handed++
			work.Tasks = append(work.Tasks, f.task)
		}
		json.NewEncoder(w).Encode(work)
	case agentapi.DonePath:
		var d agentapi.Done
		json.NewDecoder(r.Body).Decode(&d)
		f.dones = append(f.dones, d)
		w.WriteHeader(f.answers[len(f.dones)-1])
	}
}

func (f *fake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.dones)
}

func TestTheStatCacheIsKeptOnlyOnceTheSnapshotIsCommitted(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	dir := filepath.Join(t.TempDir(), "docs")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), bytes.Repeat([]byte("hello\n"), 100), 0o644)
	var nodes []place.Member
	for _, m := range c.PutOnly().Status(context.Background()) {
		nodes = append(nodes, m.Member)
	}
	a := asset.Asset{Name: "docs", Host: "laptop", Path: dir}.WithDefaults()
	f := &fake{task: agentapi.Task{ID: "t1", Asset: a, Nodes: nodes, PutToken: arktest.PutToken, Replicas: 3, Writes: 2},
		answers: []int{http.StatusConflict, http.StatusNoContent}, allow: 1}
	srv := httptest.NewServer(f)
	defer srv.Close()
	state := t.TempDir()
	cache := filepath.Join(state, "cache", "docs.json")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, Config{Server: srv.URL, Token: "hv_agent", Host: "laptop", State: state, Wait: 100 * time.Millisecond, Logf: t.Logf})
	}()
	defer func() { cancel(); <-done }()
	wait := func(n int) {
		for deadline := time.Now().Add(10 * time.Second); f.count() < n; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("waited for report %d", n)
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	wait(1)
	if _, err := os.Stat(cache); err == nil {
		t.Fatal("the stat cache was kept for a snapshot the control plane did not commit")
	}
	d := f.dones[0]
	if d.Report == nil || len(d.Manifest) == 0 || d.Report.Snapshot != d.Snapshot || d.Error != "" {
		t.Fatalf("%+v", d)
	}
	f.mu.Lock()
	f.allow = 2
	f.mu.Unlock()
	wait(2)
	if _, err := os.Stat(cache); err != nil {
		t.Fatal("the stat cache was not kept once the snapshot was committed")
	}
}

// While it is at a task, the agent says so, so the task is not handed out again
// under it; once it is done, it stops.
func TestTheAgentSaysItIsStillAtATask(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	dir := filepath.Join(t.TempDir(), "docs")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\n"), 0o644)
	var nodes []place.Member
	for _, m := range c.PutOnly().Status(context.Background()) {
		nodes = append(nodes, m.Member)
	}
	a := asset.Asset{Name: "docs", Host: "laptop", Path: dir}.WithDefaults()
	var mu sync.Mutex
	var beats []agentapi.Working
	handed, reported := false, make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case agentapi.WorkPath:
			mu.Lock()
			work := agentapi.Work{Tasks: []agentapi.Task{}}
			if !handed {
				handed = true
				work.Tasks = append(work.Tasks, agentapi.Task{ID: "t1", Asset: a, Nodes: nodes, PutToken: arktest.PutToken, Replicas: 3, Writes: 2})
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(work)
		case agentapi.BeatPath:
			var b agentapi.Working
			json.NewDecoder(r.Body).Decode(&b)
			mu.Lock()
			beats = append(beats, b)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case agentapi.DonePath:
			time.Sleep(400 * time.Millisecond) // a long task, as it looks from here
			w.WriteHeader(http.StatusNoContent)
			close(reported)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, Config{Server: srv.URL, Token: "hv_agent", Host: "laptop", State: t.TempDir(), Wait: 100 * time.Millisecond, Beat: 50 * time.Millisecond, Logf: t.Logf})
	}()
	defer func() { cancel(); <-done }()
	<-reported
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	n := len(beats)
	mu.Unlock()
	if n < 3 || beats[0] != (agentapi.Working{Task: "t1", Asset: "docs"}) {
		t.Fatalf("%d beats: %+v", n, beats)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(beats) != n {
		t.Errorf("beats after the task was done: %d, then %d", n, len(beats))
	}
}
