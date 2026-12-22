package ledger

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/haven/cluster"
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

// ARK keeps a ledger in an ARK set. Each record is a backup of the set whose
// manifest lists two kinds of file: "r/<seq>", the record's line, and
// "e/<seq>/<name>", each piece of its evidence. The catalog shows the record's
// number as the backup's file count, which is how a writer sees that another has
// appended before it commits.
//
// The set's lock (a compliance lock: it only grows) keeps every record, and so
// everything it names, from being forgotten.
type ARK struct {
	conn *cluster.Conn
	set  string
}

// NewARK is a ledger in set, every record of which is locked for lock (0: as
// the set's policy already says).
func NewARK(ctx context.Context, conn *cluster.Conn, set string, lock time.Duration) (*ARK, error) {
	if lock > 0 {
		pols, err := conn.Meta.Policies(ctx)
		if err != nil {
			return nil, err
		}
		if pols[set].Lock < lock {
			if err := conn.Meta.SetPolicy(ctx, set, meta.Policy{Lock: lock}); err != nil {
				return nil, fmt.Errorf("locking %s: %w", set, err)
			}
		}
	}
	return &ARK{conn: conn, set: set}, nil
}

func (a *ARK) Describe() string { return "ARK set " + a.set }

const recordPrefix, evidencePrefix = "r/", "e/"

func recordPath(seq int64) string { return fmt.Sprintf("%s%012d", recordPrefix, seq) }

func (a *ARK) Load(ctx context.Context) ([]Stored, error) {
	bs, err := a.conn.Meta.Backups(ctx, a.set)
	if err != nil {
		return nil, err
	}
	ms, err := a.conn.Manifests(ctx, bs)
	if err != nil {
		return nil, err
	}
	cl, err := a.conn.Chunks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Stored, len(ms))
	errs := make([]error, len(ms))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, m := range ms {
		s, line, err := parseManifest(m)
		if err != nil {
			return nil, fmt.Errorf("backup %s: %w", bs[i].ID, err)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			data, err := cl.Get(ctx, line)
			if err != nil {
				errs[i] = fmt.Errorf("record %d: %w", s.Seq, err)
				return
			}
			s.Line = data
			out[i] = s
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// parseManifest reads one backup of the set: one record's line, by the chunk that
// holds it, and the record's evidence.
func parseManifest(m manifest.Manifest) (Stored, chunk.Hash, error) {
	s := Stored{Evidence: map[string]Hash{}}
	var line chunk.Hash
	evidenceAt := map[string]int64{}
	for _, e := range m.Entries {
		if e.Kind == manifest.Dir {
			continue
		}
		switch {
		case strings.HasPrefix(e.Path, recordPrefix):
			seq, err := strconv.ParseInt(strings.TrimPrefix(e.Path, recordPrefix), 10, 64)
			if err != nil || seq < 1 || recordPath(seq) != e.Path || len(e.Chunks) != 1 {
				return s, line, fmt.Errorf("an entry %q that is not a record", e.Path)
			}
			if s.Seq != 0 {
				return s, line, errors.New("two records in one backup")
			}
			s.Seq, line = seq, e.Chunks[0]
		case strings.HasPrefix(e.Path, evidencePrefix):
			at, name, _ := strings.Cut(strings.TrimPrefix(e.Path, evidencePrefix), "/")
			seq, err := strconv.ParseInt(at, 10, 64)
			if err != nil || seq < 1 || evidencePath(seq, name) != e.Path || checkEvidenceName(name) != nil || len(e.Chunks) > 1 {
				return s, line, fmt.Errorf("an entry %q that is not evidence", e.Path)
			}
			h := chunk.Sum(nil)
			if len(e.Chunks) == 1 {
				h = e.Chunks[0]
			} else if e.Size != 0 {
				return s, line, fmt.Errorf("evidence %q of %d bytes in no chunk", e.Path, e.Size)
			}
			s.Evidence[name], evidenceAt[name] = h, seq
		default:
			return s, line, fmt.Errorf("an entry %q in a ledger's set", e.Path)
		}
	}
	if s.Seq == 0 {
		return s, line, errors.New("a backup with no record in it")
	}
	for name, seq := range evidenceAt {
		if seq != s.Seq {
			return s, line, fmt.Errorf("evidence %s of record %d in the backup of record %d", name, seq, s.Seq)
		}
	}
	return s, line, nil
}

func evidencePath(seq int64, name string) string {
	return fmt.Sprintf("%s%012d/%s", evidencePrefix, seq, name)
}

func (a *ARK) Commit(ctx context.Context, seq int64, line []byte, evidence map[string][]byte) error {
	// A look before committing, not a lock: the cluster has none to give.
	bs, err := a.conn.Meta.Backups(ctx, a.set)
	if err != nil {
		return err
	}
	for _, b := range bs {
		if int64(b.Files) >= seq {
			return ErrConflict
		}
	}
	lh := chunk.Sum(line)
	entries := []manifest.Entry{{Path: recordPath(seq), Kind: manifest.File, Mode: 0o400, Size: int64(len(line)), Chunks: []chunk.Hash{lh}}}
	data := map[chunk.Hash][]byte{lh: line}
	total := int64(len(line))
	for _, name := range slices.Sorted(maps.Keys(evidence)) {
		d := evidence[name]
		e := manifest.Entry{Path: evidencePath(seq, name), Kind: manifest.File, Mode: 0o400, Size: int64(len(d))}
		if len(d) > 0 {
			h := chunk.Sum(d)
			e.Chunks = []chunk.Hash{h}
			data[h] = d
		}
		entries = append(entries, e)
		total += int64(len(d))
	}
	_, err = a.conn.Commit(ctx, a.set, entries, data, int(seq), total)
	return err
}

func (a *ARK) Fetch(ctx context.Context, h Hash) ([]byte, error) {
	if h == chunk.Sum(nil) {
		return []byte{}, nil
	}
	cl, err := a.conn.Chunks(ctx)
	if err != nil {
		return nil, err
	}
	return cl.Get(ctx, h)
}
