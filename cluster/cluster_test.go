package cluster_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/cluster"
	"github.com/Vasant18/haven/internal/arktest"
)

var ctx = context.Background()

func TestACommitIsReadBackFromItsManifest(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	conn := c.Conn()
	data := []byte("a line of the ledger")
	h := chunk.Sum(data)
	id, err := conn.Commit(ctx, "haven/x", []manifest.Entry{{Path: "a/b/c", Kind: manifest.File, Mode: 0o400, Size: int64(len(data)), Chunks: []chunk.Hash{h}}},
		map[chunk.Hash][]byte{h: data}, 7, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	bs, err := c.Meta.Backups(ctx, "haven/x")
	if err != nil || len(bs) != 1 || bs[0].ID != id || bs[0].Files != 7 {
		t.Fatalf("%+v %v", bs, err)
	}
	ms, err := c.Conn().Manifests(ctx, bs)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, e := range ms[0].Entries {
		paths = append(paths, e.Path)
	}
	if !slices.Equal(paths, []string{"a", "a/b", "a/b/c"}) {
		t.Errorf("%v", paths)
	}
	if c.Held(h) < 2 {
		t.Errorf("the chunk is on %d nodes", c.Held(h))
	}
}

func TestADeadNodeIsLeftOut(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	c.Kill(c.Nodes[1])
	nodes := cluster.NodesOf(c.Meta, arktest.Token)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		cl, err := nodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, s := range cl.Status(ctx) {
			ids = append(ids, s.Member.ID)
		}
		if !slices.Contains(ids, c.Nodes[1].ID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the dead node is still asked: %v", ids)
		}
	}
}
