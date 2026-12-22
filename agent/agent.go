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
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/haven/agentapi"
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
	Logf func(format string, args ...any)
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
		c.Logf = log.Printf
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

// do takes one snapshot and says how it went. The stat cache is kept only once
// the control plane has committed the snapshot.
func (c Config) do(ctx context.Context, t agentapi.Task) {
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
	for attempt, wait := 0, time.Second; attempt < 5 && ctx.Err() == nil; attempt, wait = attempt+1, 2*wait {
		err := c.report(ctx, done)
		var gone statusError
		if err == nil && done.Error == "" {
			if err := r.Keep(); err != nil {
				c.Logf("asset %s: the stat cache: %v", t.Asset.Name, err)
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
