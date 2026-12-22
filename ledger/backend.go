package ledger

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/Vasant18/ark/chunk"
)

// Memory is a backend in memory, for tests and dry runs.
type Memory struct {
	mu       sync.Mutex
	stored   []Stored
	evidence map[Hash][]byte
}

func (m *Memory) Describe() string { return "in memory" }

func (m *Memory) Load(ctx context.Context) ([]Stored, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.stored), nil
}

func (m *Memory) Commit(ctx context.Context, seq int64, line []byte, evidence map[string][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.stored {
		if s.Seq >= seq {
			return ErrConflict
		}
	}
	m.add(seq, line, evidence)
	return nil
}

// Inject keeps a record without the check Commit makes, as a second writer that
// committed at the same moment would.
func (m *Memory) Inject(seq int64, line []byte, evidence map[string][]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.add(seq, line, evidence)
}

func (m *Memory) add(seq int64, line []byte, evidence map[string][]byte) {
	if m.evidence == nil {
		m.evidence = map[Hash][]byte{}
	}
	names := map[string]Hash{}
	for name, data := range evidence {
		h := chunk.Sum(data)
		names[name] = h
		m.evidence[h] = slices.Clone(data)
	}
	m.stored = append(m.stored, Stored{Seq: seq, Line: slices.Clone(line), Evidence: names})
}

func (m *Memory) Fetch(ctx context.Context, h Hash) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.evidence[h]
	if !ok {
		return nil, fmt.Errorf("no evidence %s", h)
	}
	return slices.Clone(d), nil
}
