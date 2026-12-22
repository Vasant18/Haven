// Package arktest runs an ARK cluster in the test's process: one metadata replica
// and some storage nodes, heartbeating, repairing and collecting as a real cluster
// does, with the timers turned down.
package arktest

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/ark/node"
	"github.com/Vasant18/ark/place"
	"github.com/Vasant18/ark/repair"
	"github.com/Vasant18/haven/cluster"
)

// Token is the cluster's token, and PutToken a put-only one every node takes.
const (
	Token    = "a-cluster-token-for-tests"
	PutToken = "a-put-only-token-for-tests"
)

// Node is one storage node.
type Node struct {
	ID     string
	Store  *node.Store
	ts     *httptest.Server
	h      atomic.Pointer[http.Handler]
	cancel context.CancelFunc
}

// Cluster is a running cluster.
type Cluster struct {
	t     testing.TB
	URL   string // the metadata's
	Meta  *meta.Client
	Nodes []*Node
}

// Options turn the cluster's collection on: every 200 ms, taking what no backup
// uses after Grace. Zero means collection that waits an hour.
type Options struct {
	Grace time.Duration
}

// New starts a cluster of nodes storage nodes, stopped when the test ends.
func New(t testing.TB, nodes int, opts Options) *Cluster {
	t.Helper()
	if opts.Grace == 0 {
		opts.Grace = time.Hour
	}
	c := &Cluster{t: t}
	var srv atomic.Pointer[meta.Server]
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s := srv.Load(); s != nil {
			s.Handler().ServeHTTP(w, r)
			return
		}
		http.Error(w, "starting", http.StatusServiceUnavailable)
	}))
	t.Cleanup(ts.Close)
	priv, pub, err := meta.NewRaftKey()
	must(t, err)
	s, err := meta.Open(meta.Config{ID: 1, Peers: map[uint64]string{1: ts.URL}, Dir: t.TempDir(), Token: Token, Key: priv,
		PeerKeys: map[uint64]ed25519.PublicKey{1: pub}, Tick: 20 * time.Millisecond,
		SuspectAfter: 500 * time.Millisecond, DeadAfter: 2 * time.Second, DetectEvery: 50 * time.Millisecond,
		Replicas: 3, RepairEvery: 100 * time.Millisecond, ListEvery: 200 * time.Millisecond, TaskTimeout: 3 * time.Second, TasksPerBeat: 64,
		GCEvery: 200 * time.Millisecond, Grace: opts.Grace})
	must(t, err)
	srv.Store(s)
	t.Cleanup(func() { s.Close() })
	c.URL = ts.URL
	c.Meta = meta.NewClient([]string{ts.URL}, Token)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := c.Meta.Members(context.Background()); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the metadata never came up: %v", err)
		}
	}
	for range nodes {
		c.Add()
	}
	return c
}

// Add starts one more storage node.
func (c *Cluster) Add() *Node {
	c.t.Helper()
	n := &Node{ID: "n" + strconv.Itoa(len(c.Nodes))}
	n.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := n.h.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	c.t.Cleanup(func() { c.Kill(n); n.ts.Close() })
	st, err := node.Open(c.t.TempDir())
	must(c.t, err)
	srv, err := node.NewServer(st, Token)
	must(c.t, err)
	must(c.t, srv.AllowPuts(PutToken))
	srv.ID = n.ID
	ctx, cancel := context.WithCancel(context.Background())
	w := repair.NewWorker(n.ID, st, Token)
	w.Timeout, w.Expire = 2*time.Second, time.Second
	n.Store, n.cancel = st, cancel
	go w.Run(ctx, 4)
	go c.Meta.Beat(ctx, n.ID, st, w, 50*time.Millisecond)
	go srv.Scrub(ctx, time.Hour, 0)
	h := srv.Handler()
	n.h.Store(&h)
	must(c.t, c.Meta.AddMember(context.Background(), n.ID, n.ts.URL))
	c.Nodes = append(c.Nodes, n)
	return n
}

// Kill stops a node: it drops every connection from now on.
func (c *Cluster) Kill(n *Node) {
	if n.h.Swap(nil) == nil {
		return
	}
	n.ts.CloseClientConnections()
	n.cancel()
}

// Conn is a fresh connection to the cluster, as another process would make.
func (c *Cluster) Conn() *cluster.Conn {
	return cluster.Dial([]string{c.URL}, Token)
}

// PutOnly is a client for the live storage nodes that holds only the put-only
// token, as an agent does.
func (c *Cluster) PutOnly() *client.Cluster {
	c.t.Helper()
	var ms []place.Member
	for _, n := range c.Nodes {
		if n.h.Load() != nil {
			ms = append(ms, place.Member{ID: n.ID, URL: n.ts.URL})
		}
	}
	cl, err := client.NewCluster(ms, PutToken, min(3, len(ms)), min(2, len(ms)))
	must(c.t, err)
	return cl
}

// Held is how many live nodes hold the chunk h, by looking at their disks.
func (c *Cluster) Held(h [32]byte) int {
	n := 0
	for _, x := range c.Nodes {
		if x.h.Load() != nil && x.Store.Has(h) {
			n++
		}
	}
	return n
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
