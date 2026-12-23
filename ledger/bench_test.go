package ledger

import (
	"testing"
	"time"

	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/internal/arktest"
)

type benchBody struct {
	Snapshot string `json:"snapshot"`
	Score    int    `json:"score"`
}

// A record appended: signed, chained, and committed to where the ledger is kept.
func BenchmarkAppend(b *testing.B) {
	b.Run("in memory", func(b *testing.B) {
		l, err := Open(ctx, &Memory{}, "docs", key)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, _, err := l.Append(ctx, KindNote, benchBody{"s", 1}, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("in ARK, three nodes", func(b *testing.B) {
		c := arktest.New(b, 3, arktest.Options{})
		be, err := NewARK(ctx, c.Conn(), asset.LedgerSet("docs"), ARKOptions{Lock: time.Hour})
		if err != nil {
			b.Fatal(err)
		}
		l, err := Open(ctx, be, "docs", key)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, _, err := l.Append(ctx, KindNote, benchBody{"s", 1}, map[string][]byte{"e.json": []byte(`{"files":[]}`)}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
