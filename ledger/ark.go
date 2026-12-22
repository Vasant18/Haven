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
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/haven/cluster"
)

// ARK keeps a ledger in two ARK sets.
//
// A record is committed the moment it is appended, as a backup of its own in the
// tail set ("<set>/tail"), locked for a short while. Every so often the records
// not yet in a segment are written together as one backup of the ledger's set, a
// segment, locked for the ledger's long lock; a segment's manifest lists the same
// chunks as the tail's, so nothing is uploaded twice. Tail backups that a segment
// covers are forgotten once their short lock has ended. ARK's catalog holds a
// bounded number of backups, and this keeps a ledger's share of it to a day's
// records and a few segments a year.
//
// Every backup lists two kinds of file: "r/<seq>", a record's line, and
// "e/<seq>/<name>", each piece of its evidence. A segment holds a run of records
// without a gap. The catalog shows the last record's number as the backup's file
// count, which is how a writer sees that another has appended before it commits.
type ARK struct {
	conn       *cluster.Conn
	set, tail  string
	opts       ARKOptions
	mu         sync.Mutex
	segmented  int64     // the last record in a segment
	pending    []pending // records in the tail and in no segment
	compactErr error
}

// ARKOptions say how a ledger in ARK is kept.
type ARKOptions struct {
	// Lock is how long a segment is locked (0: as the set's policy already says).
	Lock time.Duration
	// TailLock is how long a record is locked in the tail (0: a day). It must
	// outlast the time it takes to write a segment, and the time a control plane
	// may be down for.
	TailLock time.Duration
	// SegmentRecords and SegmentAge say when the pending records are written as a
	// segment: when there are this many, or the oldest is this old (0: 64, and an
	// hour).
	SegmentRecords int
	SegmentAge     time.Duration
	Now            func() time.Time
	// ReadOnly reads the ledger and changes nothing: no policy is set, and appends
	// are refused.
	ReadOnly bool
}

type pending struct {
	seq      int64
	line     chunk.Hash
	size     int64
	evidence map[string]Hash
	sizes    map[string]int64
	at       time.Time
}

// NewARK is a ledger kept in set and set's tail.
func NewARK(ctx context.Context, conn *cluster.Conn, set string, opts ARKOptions) (*ARK, error) {
	if opts.TailLock == 0 {
		opts.TailLock = 24 * time.Hour
	}
	if opts.SegmentRecords == 0 {
		opts.SegmentRecords = 64
	}
	if opts.SegmentAge == 0 {
		opts.SegmentAge = time.Hour
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	a := &ARK{conn: conn, set: set, tail: set + "/tail", opts: opts}
	if opts.ReadOnly {
		return a, nil
	}
	pols, err := conn.Meta.Policies(ctx)
	if err != nil {
		return nil, err
	}
	for set, lock := range map[string]time.Duration{a.set: opts.Lock, a.tail: opts.TailLock} {
		if lock > 0 && pols[set].Lock < lock {
			if err := conn.Meta.SetPolicy(ctx, set, meta.Policy{Lock: lock}); err != nil {
				return nil, fmt.Errorf("locking %s: %w", set, err)
			}
		}
	}
	return a, nil
}

func (a *ARK) Describe() string { return "ARK set " + a.set }

const recordPrefix, evidencePrefix = "r/", "e/"

func recordPath(seq int64) string { return fmt.Sprintf("%s%012d", recordPrefix, seq) }

func evidencePath(seq int64, name string) string {
	return fmt.Sprintf("%s%012d/%s", evidencePrefix, seq, name)
}

func (a *ARK) Load(ctx context.Context) ([]Stored, error) {
	segs, err := a.conn.Meta.Backups(ctx, a.set)
	if err != nil {
		return nil, err
	}
	tails, err := a.conn.Meta.Backups(ctx, a.tail)
	if err != nil {
		return nil, err
	}
	cl, err := a.conn.Chunks(ctx)
	if err != nil {
		return nil, err
	}
	segRecs, err := a.read(ctx, segs, false)
	if err != nil {
		return nil, err
	}
	tailRecs, err := a.read(ctx, tails, true)
	if err != nil {
		return nil, err
	}
	var segmented int64
	for _, r := range segRecs {
		segmented = max(segmented, r.seq)
	}
	var waiting []pending
	for _, r := range tailRecs {
		if r.seq > segmented {
			waiting = append(waiting, r)
		}
	}
	slices.SortFunc(waiting, func(x, y pending) int { return int(x.seq - y.seq) })
	all := append(segRecs, tailRecs...)
	out := make([]Stored, len(all))
	errs := make([]error, len(all))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, r := range all {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			data, err := cl.Get(ctx, r.line)
			if err != nil {
				errs[i] = fmt.Errorf("record %d: %w", r.seq, err)
				return
			}
			out[i] = Stored{Seq: r.seq, Line: data, Evidence: r.evidence}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.segmented, a.pending = segmented, waiting
	a.mu.Unlock()
	return out, nil
}

// read reads the manifests of bs: a segment's run of records, or one tail record.
func (a *ARK) read(ctx context.Context, bs []meta.Backup, tail bool) ([]pending, error) {
	ms, err := a.conn.Manifests(ctx, bs)
	if err != nil {
		return nil, err
	}
	var out []pending
	for i, m := range ms {
		recs, err := parseManifest(m)
		if err == nil && tail && len(recs) != 1 {
			err = fmt.Errorf("%d records in a backup of the tail", len(recs))
		}
		if err == nil && int64(bs[i].Files) != recs[len(recs)-1].seq {
			err = fmt.Errorf("the catalog numbers it %d, and its last record is %d", bs[i].Files, recs[len(recs)-1].seq)
		}
		if err != nil {
			set := a.set
			if tail {
				set = a.tail
			}
			return nil, fmt.Errorf("backup %s of %s: %w", bs[i].ID, set, err)
		}
		for _, r := range recs {
			r.at = bs[i].At
			out = append(out, r)
		}
	}
	return out, nil
}

// parseManifest reads one backup of a ledger: a run of records' lines, by the
// chunks that hold them, and each record's evidence.
func parseManifest(m manifest.Manifest) ([]pending, error) {
	recs := map[int64]*pending{}
	type ev struct {
		seq  int64
		name string
		hash chunk.Hash
		size int64
	}
	var evs []ev
	for _, e := range m.Entries {
		if e.Kind == manifest.Dir {
			continue
		}
		switch {
		case strings.HasPrefix(e.Path, recordPrefix):
			seq, err := strconv.ParseInt(strings.TrimPrefix(e.Path, recordPrefix), 10, 64)
			if err != nil || seq < 1 || recordPath(seq) != e.Path || len(e.Chunks) != 1 {
				return nil, fmt.Errorf("an entry %q that is not a record", e.Path)
			}
			recs[seq] = &pending{seq: seq, line: e.Chunks[0], size: e.Size, evidence: map[string]Hash{}, sizes: map[string]int64{}}
		case strings.HasPrefix(e.Path, evidencePrefix):
			at, name, _ := strings.Cut(strings.TrimPrefix(e.Path, evidencePrefix), "/")
			seq, err := strconv.ParseInt(at, 10, 64)
			if err != nil || seq < 1 || evidencePath(seq, name) != e.Path || checkEvidenceName(name) != nil || len(e.Chunks) > 1 {
				return nil, fmt.Errorf("an entry %q that is not evidence", e.Path)
			}
			h := chunk.Sum(nil)
			if len(e.Chunks) == 1 {
				h = e.Chunks[0]
			} else if e.Size != 0 {
				return nil, fmt.Errorf("evidence %q of %d bytes in no chunk", e.Path, e.Size)
			}
			evs = append(evs, ev{seq, name, h, e.Size})
		default:
			return nil, fmt.Errorf("an entry %q in a ledger's set", e.Path)
		}
	}
	if len(recs) == 0 {
		return nil, errors.New("a backup with no record in it")
	}
	for _, e := range evs {
		r, ok := recs[e.seq]
		if !ok {
			return nil, fmt.Errorf("evidence %s of record %d, which this backup does not hold", e.name, e.seq)
		}
		r.evidence[e.name], r.sizes[e.name] = e.hash, e.size
	}
	seqs := slices.Sorted(maps.Keys(recs))
	if seqs[len(seqs)-1]-seqs[0] != int64(len(seqs)-1) {
		return nil, fmt.Errorf("records %d to %d with a gap", seqs[0], seqs[len(seqs)-1])
	}
	out := make([]pending, len(seqs))
	for i, s := range seqs {
		out[i] = *recs[s]
	}
	return out, nil
}

func (a *ARK) Commit(ctx context.Context, seq int64, line []byte, evidence map[string][]byte) error {
	if a.opts.ReadOnly {
		return errors.New("the ledger was opened to be read")
	}
	// A look before committing, not a lock: the cluster has none to give.
	for _, set := range []string{a.set, a.tail} {
		bs, err := a.conn.Meta.Backups(ctx, set)
		if err != nil {
			return err
		}
		for _, b := range bs {
			if int64(b.Files) >= seq {
				return ErrConflict
			}
		}
	}
	p := pending{seq: seq, line: chunk.Sum(line), size: int64(len(line)), evidence: map[string]Hash{}, sizes: map[string]int64{}, at: a.opts.Now()}
	data := map[chunk.Hash][]byte{p.line: line}
	total := int64(len(line))
	for name, d := range evidence {
		h := chunk.Sum(d)
		p.evidence[name], p.sizes[name] = h, int64(len(d))
		if len(d) > 0 {
			data[h] = d
		}
		total += int64(len(d))
	}
	if _, err := a.conn.Commit(ctx, a.tail, entries([]pending{p}), data, int(seq), total); err != nil {
		return err
	}
	a.mu.Lock()
	a.pending = append(a.pending, p)
	due := len(a.pending) >= a.opts.SegmentRecords || a.opts.Now().Sub(a.pending[0].at) >= a.opts.SegmentAge
	a.mu.Unlock()
	if due {
		// The record is kept in the tail whatever happens here; a segment that
		// fails is tried again with the next record.
		a.mu.Lock()
		a.compactErr = a.compact(ctx)
		a.mu.Unlock()
	}
	return nil
}

func entries(ps []pending) []manifest.Entry {
	var out []manifest.Entry
	for _, p := range ps {
		out = append(out, manifest.Entry{Path: recordPath(p.seq), Kind: manifest.File, Mode: 0o400, Size: p.size, Chunks: []chunk.Hash{p.line}})
		for _, name := range slices.Sorted(maps.Keys(p.evidence)) {
			e := manifest.Entry{Path: evidencePath(p.seq, name), Kind: manifest.File, Mode: 0o400, Size: p.sizes[name]}
			if p.sizes[name] > 0 {
				e.Chunks = []chunk.Hash{p.evidence[name]}
			}
			out = append(out, e)
		}
	}
	return out
}

// Compact writes the records not yet in a segment as one, now, and forgets the
// tail backups that segments cover and whose locks have ended.
func (a *ARK) Compact(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.compact(ctx)
}

func (a *ARK) compact(ctx context.Context) error {
	if a.opts.ReadOnly {
		return nil
	}
	if len(a.pending) > 0 {
		ps := slices.Clone(a.pending)
		var total int64
		var hashes []chunk.Hash
		for _, p := range ps {
			total += p.size
			hashes = append(hashes, p.line)
			for name, h := range p.evidence {
				total += p.sizes[name]
				if p.sizes[name] > 0 {
					hashes = append(hashes, h)
				}
			}
		}
		last := ps[len(ps)-1].seq
		_, err := a.conn.CommitWith(ctx, a.set, func(ctx context.Context, cl *client.Cluster) (cluster.Built, error) {
			// The tail's backups hold these chunks, and are locked, so they are
			// there; this is a check that they are.
			for _, h := range hashes {
				if have, err := cl.Has(ctx, h); err != nil || !have {
					return cluster.Built{}, fmt.Errorf("chunk %s of the tail is not on the cluster: %v", h, err)
				}
			}
			return cluster.Built{Entries: entries(ps), Files: int(last), Bytes: total}, nil
		})
		if err != nil {
			return fmt.Errorf("writing records %d to %d as a segment: %w", ps[0].seq, last, err)
		}
		a.segmented, a.pending = last, a.pending[len(ps):]
	}
	tails, err := a.conn.Meta.Backups(ctx, a.tail)
	if err != nil {
		return err
	}
	now := a.opts.Now()
	var errs []error
	for _, b := range tails {
		if int64(b.Files) <= a.segmented && b.LockUntil.Before(now) {
			if err := a.conn.Meta.Forget(ctx, a.tail, b.ID); err != nil && !errors.Is(err, meta.ErrLocked) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// CompactErr is the last error a segment met, if the last attempt failed.
func (a *ARK) CompactErr() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.compactErr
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
