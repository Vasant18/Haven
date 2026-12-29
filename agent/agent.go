// Package agent is what runs on a protected host: it asks the control plane for
// work, takes the snapshots it is given into ARK, and says what it did.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/haven/agentapi"
	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/restore"
	"github.com/Vasant18/haven/snapshot"
)

// Config is an agent.
type Config struct {
	// Server is the control plane's address, as http://host:port.
	Server string
	// Token is the agent's own, from haven-server host add.
	Token string
	// Host is the agent's name; it is checked against the token by the control plane.
	Host string
	// State is the agent's own directory.
	State string
	// FullEvery reads every file every this many snapshots (0: 24).
	FullEvery int
	HTTP      *http.Client
	// Wait is how long a request for work is held open (0: 25 s).
	Wait time.Duration
	// Beat is how often the agent says it is still at a task (0: agentapi.Beat).
	Beat time.Duration
	// Scanner is a program of the host's own, run over a recovery's clean room
	// with its path as the one argument: it must exit 0 for the recovery to go on.
	Scanner string
	Logf    func(format string, args ...any)
}

// Run asks for work and does it until ctx ends.
func Run(ctx context.Context, c Config) error {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 2 * time.Minute}
	}
	if c.Wait == 0 {
		c.Wait = 25 * time.Second
	}
	if c.Logf == nil {
		c.Logf = api.Logf
	}
	backoff := time.Second
	for ctx.Err() == nil {
		work, err := c.fetch(ctx)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			c.Logf("asking for work: %v", err)
			sleep(ctx, backoff)
			backoff = min(2*backoff, 30*time.Second)
			continue
		}
		backoff = time.Second
		for _, t := range work.Tasks {
			c.do(ctx, t)
		}
	}
	return nil
}

// do does one task and says how it went, saying all the while that it is at it.
func (c Config) do(ctx context.Context, t agentapi.Task) {
	stop := c.beat(ctx, t)
	defer stop()
	switch t.Kind {
	case agentapi.KindSnapshot:
		c.snapshot(ctx, t)
	case agentapi.KindRestore, agentapi.KindCutover:
		if t.Recovery == nil {
			c.Logf("asset %s: a %s task with no recovery", t.Asset.Name, t.Kind)
			return
		}
		if t.Kind == agentapi.KindRestore {
			c.send(ctx, t, c.restore(ctx, t), nil)
		} else {
			c.send(ctx, t, c.cutover(t), nil)
		}
	default:
		c.Logf("asset %s: a task of a kind this agent does not know: %q", t.Asset.Name, t.Kind)
	}
}

// snapshot takes one snapshot. The stat cache is kept only once the control plane
// has committed it.
func (c Config) snapshot(ctx context.Context, t agentapi.Task) {
	done := agentapi.Done{Task: t.ID, Asset: t.Asset.Name}
	var r snapshot.Result
	cl, err := client.NewCluster(t.Nodes, t.PutToken, t.Replicas, t.Writes)
	if err == nil {
		r, err = snapshot.Build(ctx, snapshot.Options{Asset: t.Asset, State: c.State, FullEvery: c.FullEvery, Baits: t.Baits, Host: c.Host}, cl)
	}
	if err != nil {
		done.Error = err.Error()
		c.Logf("asset %s: %v", t.Asset.Name, err)
	} else {
		done.Snapshot, done.Manifest, done.Report = r.ID, r.Manifest, &r.Report
		c.Logf("asset %s: snapshot %s, %d files (%d read, %d sent)", t.Asset.Name, r.ID, r.Files, r.Read, r.Sent)
	}
	c.send(ctx, t, done, func() {
		if err := r.Keep(); err != nil {
			c.Logf("asset %s: the stat cache: %v", t.Asset.Name, err)
		}
	})
}

// send says what became of a task, trying again while the control plane cannot
// take it; kept runs once it has taken a task done.
func (c Config) send(ctx context.Context, t agentapi.Task, done agentapi.Done, kept func()) {
	for attempt, wait := 0, time.Second; attempt < 5 && ctx.Err() == nil; attempt, wait = attempt+1, 2*wait {
		err := c.report(ctx, done)
		var gone statusError
		if err == nil && done.Error == "" {
			if kept != nil {
				kept()
			}
			return
		}
		if err == nil || errors.As(err, &gone) && gone.code < 500 {
			if err != nil {
				c.Logf("asset %s: the control plane did not take the report: %v", t.Asset.Name, err)
			}
			return
		}
		c.Logf("asset %s: sending the report: %v", t.Asset.Name, err)
		sleep(ctx, wait)
	}
}

// restore writes a recovery's clean room from the chunks the control plane hands
// out, reads it back, and runs the host's scanner over it.
func (c Config) restore(ctx context.Context, t agentapi.Task) agentapi.Done {
	done := agentapi.Done{Task: t.ID, Asset: t.Asset.Name}
	p, err := restore.PathsFor(t.Asset.Path, t.Recovery.ID)
	if err != nil {
		done.Error = err.Error()
		return done
	}
	src := restore.Checked(func(ctx context.Context, h chunk.Hash) (io.ReadCloser, error) {
		path := strings.NewReplacer("{id}", url.PathEscape(t.Recovery.ID), "{hash}", h.String()).Replace(agentapi.ChunkPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Server, "/")+path, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.call(req)
		if err != nil {
			return nil, err
		}
		return resp.Body, nil
	})
	r, err := restore.CleanRoom(ctx, src, t.Recovery.Tree, p.Room)
	if err != nil && !errors.Is(err, restore.ErrNotTheTree) {
		done.Error = err.Error()
		c.Logf("asset %s: recovery %s: the clean room: %v", t.Asset.Name, t.Recovery.ID, err)
		return done
	}
	done.Restored = &agentapi.Restored{Tree: r.Tree, Files: r.Files, Bytes: r.Bytes}
	if c.Scanner != "" {
		sctx, cancel := context.WithTimeout(ctx, time.Hour)
		out, err := exec.CommandContext(sctx, c.Scanner, p.Room).CombinedOutput()
		cancel()
		done.Restored.Scanner, done.Restored.ScannerOK = c.Scanner, err == nil
		done.Restored.ScannerSaid = string(out[:min(len(out), 2000)])
		if err != nil {
			done.Restored.ScannerSaid += "\n" + err.Error()
		}
	}
	c.Logf("asset %s: recovery %s: the clean room %s holds %d files", t.Asset.Name, t.Recovery.ID, p.Room, r.Files)
	return done
}

// cutover puts a recovery's clean room in its target's place.
func (c Config) cutover(t agentapi.Task) agentapi.Done {
	done := agentapi.Done{Task: t.ID, Asset: t.Asset.Name}
	p, err := restore.PathsFor(t.Asset.Path, t.Recovery.ID)
	if err == nil {
		err = restore.Cutover(p)
	}
	if err != nil {
		done.Error = err.Error()
		c.Logf("asset %s: recovery %s: the cutover: %v", t.Asset.Name, t.Recovery.ID, err)
		return done
	}
	done.CutOver = true
	c.Logf("asset %s: recovery %s cut over; the old tree is at %s", t.Asset.Name, t.Recovery.ID, p.Old)
	return done
}

// beat says every Beat that the agent is at t, until stop is called.
func (c Config) beat(ctx context.Context, t agentapi.Task) (stop func()) {
	every := c.Beat
	if every == 0 {
		every = agentapi.Beat
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		body, _ := json.Marshal(agentapi.Working{Task: t.ID, Asset: t.Asset.Name})
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			bctx, bcancel := context.WithTimeout(ctx, every)
			req, err := http.NewRequestWithContext(bctx, http.MethodPost, strings.TrimRight(c.Server, "/")+agentapi.BeatPath, bytes.NewReader(body))
			if err == nil {
				var resp *http.Response
				if resp, err = c.call(req); err == nil {
					resp.Body.Close()
				}
			}
			bcancel()
			if err != nil && ctx.Err() == nil {
				c.Logf("asset %s: saying the task is still being done: %v", t.Asset.Name, err)
			}
		}
	}()
	return func() { cancel(); <-done }
}

type statusError struct {
	code int
	msg  string
}

func (e statusError) Error() string { return fmt.Sprintf("%d %s", e.code, e.msg) }

func (c Config) fetch(ctx context.Context) (agentapi.Work, error) {
	var w agentapi.Work
	ctx, cancel := context.WithTimeout(ctx, c.Wait+30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Server, "/")+agentapi.WorkPath+"?wait="+url.QueryEscape(c.Wait.String()), nil)
	if err != nil {
		return w, err
	}
	resp, err := c.call(req)
	if err != nil {
		return w, err
	}
	defer resp.Body.Close()
	err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&w)
	return w, err
}

func (c Config) report(ctx context.Context, d agentapi.Done) error {
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Server, "/")+agentapi.DonePath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.call(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c Config) call(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, statusError{resp.StatusCode, strings.TrimSpace(string(b))}
	}
	return resp, nil
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
