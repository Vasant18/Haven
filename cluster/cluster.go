// Package cluster is Haven's connection to ARK: the metadata, the storage nodes,
// and committing a manifest of Haven's own (a ledger record, an isolation mark) to
// a set.
package cluster

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/ark/place"
)

// Conn is an ARK cluster: its metadata, and a client for its storage nodes.
type Conn struct {
	Meta *meta.Client
	// Nodes is asked afresh now and then, since the nodes' health changes; see
	// NodesOf for the usual one.
	Nodes func(ctx context.Context) (*client.Cluster, error)

	mu   sync.Mutex
	cl   *client.Cluster
	clAt time.Time
}

// Dial is a Conn on the metadata at urls, with the cluster's token.
func Dial(urls []string, token string) *Conn {
	m := meta.NewClient(urls, token)
	return &Conn{Meta: m, Nodes: NodesOf(m, token)}
}

// NodesOf is the usual Conn.Nodes: the nodes the metadata lists, but for dead
// ones, since a dead node's address may be somebody else's and every call carries
// the cluster token; suspect nodes are read but not written to.
func NodesOf(m *meta.Client, token string) func(context.Context) (*client.Cluster, error) {
	return func(ctx context.Context) (*client.Cluster, error) {
		all, err := m.Members(ctx)
		if err != nil {
			return nil, err
		}
		var ms []place.Member
		var avoid []string
		for _, x := range all {
			switch x.Health {
			case meta.Dead:
				continue
			case meta.Suspect:
				avoid = append(avoid, x.ID)
			}
			ms = append(ms, place.Member{ID: x.ID, URL: x.URL})
		}
		if len(ms) == 0 {
			return nil, errors.New("the metadata lists no live storage node")
		}
		c, err := client.NewCluster(ms, token, min(3, len(ms)), min(2, len(ms)))
		if err != nil {
			return nil, err
		}
		c.Avoid(avoid...)
		return c, nil
	}
}

const clientTTL = 20 * time.Second

// Chunks is a client for the storage nodes, remade when it is a little old.
func (c *Conn) Chunks(ctx context.Context) (*client.Cluster, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cl != nil && time.Since(c.clAt) < clientTTL {
		return c.cl, nil
	}
	cl, err := c.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	c.cl, c.clAt = cl, time.Now()
	return cl, nil
}

// Commit stores a manifest of entries, with the chunks in data that they use, and
// commits it to set as a backup. files and bytes are what the catalog shows for
// it. It returns the manifest's id.
func (c *Conn) Commit(ctx context.Context, set string, entries []manifest.Entry, data map[chunk.Hash][]byte, files int, bytes int64) (chunk.Hash, error) {
	return c.CommitWith(ctx, set, func(ctx context.Context, cl *client.Cluster) (Built, error) {
		// Only what is put after Begin is safe from a sweep this commit overlaps,
		// so whatever the cluster no longer has is sent again inside the session.
		for h, d := range data {
			if have, err := cl.Has(ctx, h); err == nil && have {
				continue
			}
			if err := cl.Put(ctx, h, d); err != nil {
				return Built{}, err
			}
		}
		return Built{Entries: entries, Files: files, Bytes: bytes}, nil
	})
}

// Built is what a build in CommitWith made: a manifest's entries, whose chunks it
// has made sure the cluster holds, and what the catalog shows for them.
type Built struct {
	Entries []manifest.Entry
	Files   int
	Bytes   int64
}

// CommitWith opens an upload session, runs build in it, and commits the manifest
// of what build returns to set. build must make sure, inside the session, that the
// cluster holds every chunk the entries use: put it, or see that it is there. A
// commit that a sweep of the cluster's collection overlapped is refused by ARK,
// and build runs again in a new session, as ARK requires. It returns the
// manifest's id.
func (c *Conn) CommitWith(ctx context.Context, set string, build func(ctx context.Context, cl *client.Cluster) (Built, error)) (chunk.Hash, error) {
	for range 5 {
		cl, err := c.Chunks(ctx)
		if err != nil {
			return chunk.Hash{}, err
		}
		se, err := c.begin(ctx)
		if err != nil {
			return chunk.Hash{}, err
		}
		b, err := build(ctx, cl)
		if err != nil {
			return chunk.Hash{}, err
		}
		raw, err := manifest.Encode(manifest.Manifest{Entries: WithDirs(b.Entries)})
		if err != nil {
			return chunk.Hash{}, err
		}
		id := chunk.Sum(raw)
		if err := cl.Put(ctx, id, raw); err != nil {
			return id, fmt.Errorf("the manifest: %w", err)
		}
		err = c.Meta.RecordBackup(ctx, meta.Backup{Set: set, ID: id, Files: b.Files, Bytes: b.Bytes}, se.Session)
		if !errors.Is(err, meta.ErrSwept) {
			if err != nil {
				return id, fmt.Errorf("stored as %s but not recorded in the catalog: %w", id, err)
			}
			return id, nil
		}
	}
	return chunk.Hash{}, errors.New("the cluster's collection kept overlapping the commit")
}

// Begin opens an upload session, waiting while a sweep is under way. A backup
// committed in it was safe from collection from this moment.
func (c *Conn) Begin(ctx context.Context) (meta.Began, error) { return c.begin(ctx) }

// LiveNodes is the storage nodes a writer should send chunks to: the members the
// metadata lists, but for dead and suspect ones.
func (c *Conn) LiveNodes(ctx context.Context) ([]place.Member, error) {
	all, err := c.Meta.Members(ctx)
	if err != nil {
		return nil, err
	}
	var out []place.Member
	for _, m := range all {
		if m.Health != meta.Dead && m.Health != meta.Suspect {
			out = append(out, place.Member{ID: m.ID, URL: m.URL})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the metadata lists no live storage node")
	}
	return out, nil
}

func (c *Conn) begin(ctx context.Context) (meta.Began, error) {
	wait := 100 * time.Millisecond
	for {
		se, err := c.Meta.Begin(ctx)
		if !errors.Is(err, meta.ErrSweeping) {
			return se, err
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return se, fmt.Errorf("waiting for a sweep to finish: %w", ctx.Err())
		}
		wait = min(2*wait, 2*time.Second)
	}
}

// WithDirs adds the directories the entries' paths are in, which a manifest lists too.
func WithDirs(entries []manifest.Entry) []manifest.Entry {
	have := map[string]bool{}
	for _, e := range entries {
		have[e.Path] = true
	}
	out := slices.Clone(entries)
	for _, e := range entries {
		for d := parent(e.Path); d != ""; d = parent(d) {
			if !have[d] {
				have[d] = true
				out = append(out, manifest.Entry{Path: d, Kind: manifest.Dir, Mode: 0o500})
			}
		}
	}
	return out
}

func parent(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return ""
	}
	return p[:i]
}

// Manifests reads the manifests of bs, a few at a time, in the order of bs.
func (c *Conn) Manifests(ctx context.Context, bs []meta.Backup) ([]manifest.Manifest, error) {
	cl, err := c.Chunks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Manifest, len(bs))
	errs := make([]error, len(bs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, b := range bs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i], errs[i] = client.Open(ctx, cl, b.ID)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("the manifest of backup %s: %w", bs[i].ID, err)
		}
	}
	return out, nil
}
