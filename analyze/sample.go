package analyze

import (
	"context"
	"sync"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/haven/measure"
)

// Chunks is where the analyzer reads chunks from: ARK, never the host.
type Chunks interface {
	Get(ctx context.Context, h chunk.Hash) ([]byte, error)
}

// sample is what the start of a chunk measures as.
type sample struct {
	Entropy float64
	// Random is random and not compressed: what ciphertext looks like.
	Random     bool
	Compressed bool
	Zero       bool // every byte of it is zero
	Size       int
	// Format is the kind of file the chunk starts as, if it is a file's first.
	Format string
}

// Cache remembers what chunks measured as, so the old side of a change, which was
// the new side of the snapshot before, is not read again. It is safe for
// concurrent use, and forgets everything when it grows past its size.
type Cache struct {
	mu  sync.Mutex
	m   map[chunk.Hash]sample
	max int
}

// NewCache is a cache of up to max chunks' measurements (0: 200,000).
func NewCache(max int) *Cache {
	if max == 0 {
		max = 200000
	}
	return &Cache{m: map[chunk.Hash]sample{}, max: max}
}

func (c *Cache) get(h chunk.Hash) (sample, bool) {
	if c == nil {
		return sample{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.m[h]
	return s, ok
}

func (c *Cache) put(h chunk.Hash, s sample) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		c.m = map[chunk.Hash]sample{}
	}
	c.m[h] = s
}

func measureSample(b []byte) sample {
	b = b[:min(len(b), measure.Sample)]
	zero := len(b) > 0
	for _, x := range b {
		if x != 0 {
			zero = false
			break
		}
	}
	compressed := measure.Compressed(b)
	return sample{Entropy: measure.Entropy(b), Random: measure.Random(b) && !compressed, Compressed: compressed, Zero: zero, Size: len(b), Format: measure.Format(b)}
}

// sampler reads chunks, a few at a time, within a budget of bytes.
type sampler struct {
	cs     Chunks
	cache  *Cache
	mu     sync.Mutex
	budget int64
	read   int64
}

// errBudget is a chunk not read for the budget being spent.
type errBudget struct{}

func (errBudget) Error() string { return "the analysis read as much as it may" }

func (s *sampler) measure(ctx context.Context, h chunk.Hash) (sample, error) {
	if m, ok := s.cache.get(h); ok {
		return m, nil
	}
	s.mu.Lock()
	if s.read >= s.budget {
		s.mu.Unlock()
		return sample{}, errBudget{}
	}
	s.mu.Unlock()
	b, err := s.cs.Get(ctx, h)
	if err != nil {
		return sample{}, err
	}
	s.mu.Lock()
	s.read += int64(len(b))
	s.mu.Unlock()
	m := measureSample(b)
	s.cache.put(h, m)
	return m, nil
}

// readText reads a small chunk whole, for its words.
func (s *sampler) readText(ctx context.Context, h chunk.Hash) (string, error) {
	b, err := s.cs.Get(ctx, h)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.read += int64(len(b))
	s.mu.Unlock()
	return string(b), nil
}
