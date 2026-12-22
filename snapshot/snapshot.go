// Package snapshot backs up a protected directory into ARK, as the agent on its
// host does: it walks the tree, sends the chunks ARK does not have, and commits the
// backup to the asset's set. While the bytes go past, it sums up what changed since
// the last snapshot (the sensor's report).
//
// The report is a hint, not a witness. A host that is compromised can write
// anything in it, and the control plane measures the snapshot from ARK itself.
//
// A file whose size, modification time, change time, inode and mode are as they
// were is not read again: its chunks from the last snapshot are used, once the
// cluster is seen to still hold them. The change time is the one a program cannot
// set back, so a file rewritten to the same size with its modification time put
// back is still read. Every so many snapshots, every file is read regardless.
package snapshot

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/cluster"
	"github.com/Vasant18/haven/measure"
)

// Options say what to snapshot and where.
type Options struct {
	Asset asset.Asset
	// State is the agent's own directory, where it keeps the stat cache. If it is
	// inside the asset's directory it is left out of the snapshot.
	State string
	// FullEvery reads every file every this many snapshots (0: 24, and 1 reads
	// every file every time).
	FullEvery int
	// Baits are canaries to plant before the walk.
	Baits []canary.Bait
	// Host is the agent's name, for the report.
	Host string
	Now  func() time.Time
}

// Result is what a snapshot did.
type Result struct {
	ID chunk.Hash
	// Manifest is the snapshot's manifest, as ARK keeps it: its hash is ID.
	Manifest []byte
	Files    int
	Bytes    int64
	Report   Report
	// Read files were read; the others came from the stat cache.
	Read, Reused int
	// Chunks and bytes sent; the rest the cluster had.
	Sent      int
	SentBytes int64

	cachePath string
	cache     cacheFile
}

// Keep saves the stat cache of a snapshot once it is committed. A snapshot that is
// not committed must not be kept: the next would take its chunks for stored.
func (r *Result) Keep() error {
	return saveCache(r.cachePath, r.cache)
}

// Report is the sensor's account of a snapshot, sent with it to the control plane.
type Report struct {
	Asset    string     `json:"asset"`
	Host     string     `json:"host"`
	Snapshot chunk.Hash `json:"snapshot"`
	// Previous is the snapshot the changes are counted against: the agent's last
	// committed one. Zero for the first.
	Previous chunk.Hash `json:"previous,omitzero"`
	Started  time.Time  `json:"started"`
	Finished time.Time  `json:"finished"`
	Files    int        `json:"files"`
	Bytes    int64      `json:"bytes"`
	// First is a snapshot with nothing before it to compare with: no changes are
	// counted.
	First bool `json:"first,omitempty"`
	// FullRead is a snapshot that read every file.
	FullRead     bool `json:"full_read,omitempty"`
	Added        int  `json:"added"`
	Modified     int  `json:"modified"`
	Deleted      int  `json:"deleted"`
	Renamed      int  `json:"renamed"`
	BecameRandom int  `json:"became_random"`
	// Changes lists the changes, up to MaxChanges of them; Truncated says how many
	// more there were.
	Changes   []Change         `json:"changes,omitempty"`
	Truncated int              `json:"truncated,omitempty"`
	Skipped   []string         `json:"skipped,omitempty"`
	SkipCount int              `json:"skip_count,omitempty"`
	Planted   []canary.Planted `json:"planted,omitempty"`
}

// Change is one file that changed.
type Change struct {
	Path string `json:"path"`
	// Kind is added, modified, deleted or renamed.
	Kind    string `json:"kind"`
	From    string `json:"from,omitempty"`
	Size    int64  `json:"size"`
	OldSize int64  `json:"old_size,omitempty"`
	// Entropy and Random describe the first measure.Sample bytes of the new
	// contents, WasRandom the old ones.
	Entropy   float64 `json:"entropy,omitempty"`
	Random    bool    `json:"random,omitempty"`
	WasRandom bool    `json:"was_random,omitempty"`
}

const (
	// MaxChanges is how many changes a report lists.
	MaxChanges = 2000
	maxSkipped = 100
	uploads    = 8
	checks     = 16
)

// key is what, besides size, mode and modification time, says a file is unchanged.
type key struct {
	Ctime    int64
	Ino, Dev uint64
}

type cached struct {
	Size    int64        `json:"size"`
	Mode    uint32       `json:"mode"`
	Mtime   int64        `json:"mtime"`
	Key     key          `json:"key"`
	HasKey  bool         `json:"has_key"`
	Chunks  []chunk.Hash `json:"chunks,omitempty"`
	Random  bool         `json:"random,omitempty"`
	Entropy float64      `json:"entropy,omitempty"`
}

type cacheFile struct {
	Asset string `json:"asset"`
	Path  string `json:"path"`
	// Count is how many snapshots this cache has seen.
	Count int `json:"count"`
	// Last is the last snapshot committed.
	Last  chunk.Hash        `json:"last,omitzero"`
	Files map[string]cached `json:"files"`
}

// Build snapshots the asset into the chunks cs holds: it sends every chunk cs does
// not have, and returns the manifest, which it does not commit. cs may be a
// put-only client: Build asks only whether a chunk is held, and stores chunks.
// Whoever commits the manifest must have begun the upload session before Build
// ran, as ARK requires, and calls Keep once it is committed.
func Build(ctx context.Context, o Options, cs client.Chunks) (Result, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.FullEvery == 0 {
		o.FullEvery = 24
	}
	a := o.Asset
	var res Result
	root, err := os.OpenRoot(a.Path)
	if err != nil {
		return res, err
	}
	defer root.Close()
	if rel, err := filepath.Rel(o.State, a.Path); o.State == "" || err == nil && !outside(rel) {
		return res, fmt.Errorf("the agent's directory %q holds the asset's %q, or is it", o.State, a.Path)
	}
	excluded := excluder(a, o.State)
	started := o.Now().UTC()
	var planted []canary.Planted
	if len(o.Baits) > 0 {
		if planted, err = canary.Plant(root, excluded, o.Baits); err != nil {
			return res, err
		}
	}
	cachePath := filepath.Join(o.State, "cache", a.Name+".json")
	prev := loadCache(cachePath, a)
	full := prev.Count%o.FullEvery == 0
	w := &walk{root: root, excluded: excluded, prev: prev.Files, full: full, cl: cs}
	if err := w.run(ctx); err != nil {
		return res, err
	}
	raw, err := manifest.Encode(manifest.Manifest{Entries: cluster.WithDirs(w.entries)})
	if errors.Is(err, manifest.ErrTooBig) {
		return res, fmt.Errorf("%s has more files than ARK lists in one backup (its manifest is one chunk of %d bytes): %w", a.Path, chunk.Max, err)
	}
	if err != nil {
		return res, err
	}
	id := chunk.Sum(raw)
	rep := w.report(prev.Count == 0 && len(prev.Files) == 0)
	rep.Asset, rep.Host, rep.Snapshot, rep.Previous = a.Name, o.Host, id, prev.Last
	rep.Started, rep.Finished = started, o.Now().UTC()
	rep.FullRead, rep.Planted = full, planted
	return Result{ID: id, Manifest: raw, Files: w.files, Bytes: w.bytes, Report: rep, Read: w.read, Reused: w.reused,
		Sent: w.up.sent, SentBytes: w.up.sentBytes,
		cachePath: cachePath, cache: cacheFile{Asset: a.Name, Path: a.Path, Count: prev.Count + 1, Last: id, Files: w.now}}, nil
}

// Take snapshots the asset and commits it to its set, holding the cluster's token
// as conn does, and keeps the stat cache.
func Take(ctx context.Context, o Options, conn *cluster.Conn) (Result, error) {
	var res Result
	id, err := conn.CommitWith(ctx, o.Asset.SnapshotSet(), func(ctx context.Context, cl *client.Cluster) (cluster.Built, error) {
		var err error
		if res, err = Build(ctx, o, cl); err != nil {
			return cluster.Built{}, err
		}
		m, err := manifest.Decode(res.Manifest)
		if err != nil {
			return cluster.Built{}, err
		}
		return cluster.Built{Entries: m.Entries, Files: res.Files, Bytes: res.Bytes}, nil
	})
	if err != nil {
		return res, err
	}
	if id != res.ID {
		return res, fmt.Errorf("committed as %s, built as %s", id, res.ID)
	}
	if err := res.Keep(); err != nil {
		return res, fmt.Errorf("committed as %s, but the stat cache was not saved: %w", id, err)
	}
	return res, nil
}

// excluder says whether a path in the tree is left out: by the asset's policy, or
// for being the agent's own directory.
func excluder(a asset.Asset, state string) func(string) bool {
	var own string
	if state != "" {
		if rel, err := filepath.Rel(a.Path, state); err == nil && !outside(rel) {
			own = filepath.ToSlash(rel)
		}
	}
	return func(rel string) bool {
		if own != "" && (rel == own || strings.HasPrefix(rel, own+"/")) {
			return true
		}
		return a.Excluded(rel)
	}
}

// outside reports whether a path relative to a directory leads out of it.
func outside(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type walk struct {
	root     *os.Root
	excluded func(string) bool
	prev     map[string]cached
	full     bool
	cl       client.Chunks

	entries []manifest.Entry
	now     map[string]cached
	files   int
	bytes   int64
	read    int
	reused  int
	up      *uploader
	skipped []string
	skips   int
}

type found struct {
	rel  string
	info fs.FileInfo
	key  key
	has  bool
}

func (w *walk) run(ctx context.Context) error {
	w.now = map[string]cached{}
	var files []found
	err := fs.WalkDir(w.root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if w.excluded(rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := w.root.Lstat(rel)
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			w.entries = append(w.entries, manifest.Entry{Path: rel, Kind: manifest.Dir, Mode: uint32(info.Mode().Perm())})
		case info.Mode().IsRegular():
			k, has := statKey(info)
			files = append(files, found{rel, info, k, has})
		default:
			w.skips++
			if len(w.skipped) < maxSkipped {
				w.skipped = append(w.skipped, rel)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Which files may come from the cache: unchanged by every measure there is, and
	// their chunks still on the cluster.
	reuse := map[string]cached{}
	if !w.full {
		var hashes []chunk.Hash
		for _, f := range files {
			if c, ok := w.prev[f.rel]; ok && unchanged(c, f) {
				reuse[f.rel] = c
				hashes = append(hashes, c.Chunks...)
			}
		}
		missing, err := w.missing(ctx, hashes)
		if err != nil {
			return err
		}
		for rel, c := range reuse {
			if slices.ContainsFunc(c.Chunks, func(h chunk.Hash) bool { return missing[h] }) {
				delete(reuse, rel)
			}
		}
	}
	w.up = newUploader(ctx, w.cl)
	for _, f := range files {
		c, ok := reuse[f.rel]
		if ok {
			w.reused++
		} else {
			var err error
			if c, err = w.readFile(f); err != nil {
				return errors.Join(fmt.Errorf("%s: %w", f.rel, err), w.up.wait())
			}
			w.read++
		}
		w.now[f.rel] = c
		w.entries = append(w.entries, manifest.Entry{Path: f.rel, Kind: manifest.File, Mode: c.Mode, Size: c.Size, Chunks: c.Chunks})
		w.files++
		w.bytes += c.Size
	}
	return w.up.wait()
}

func unchanged(c cached, f found) bool {
	return c.HasKey && f.has && c.Size == f.info.Size() && c.Mode == uint32(f.info.Mode().Perm()) &&
		c.Mtime == f.info.ModTime().UnixNano() && c.Key == f.key
}

// missing asks the cluster which of hashes it does not hold.
func (w *walk) missing(ctx context.Context, hashes []chunk.Hash) (map[chunk.Hash]bool, error) {
	slices.SortFunc(hashes, func(a, b chunk.Hash) int { return bytes.Compare(a[:], b[:]) })
	hashes = slices.Compact(hashes)
	out := map[chunk.Hash]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var first error
	sem := make(chan struct{}, checks)
	for _, h := range hashes {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			have, err := w.cl.Has(ctx, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && first == nil {
				first = err
			}
			if !have {
				out[h] = true
			}
		})
	}
	wg.Wait()
	return out, first
}

// readFile reads one file, sends its chunks, and measures the start of it.
func (w *walk) readFile(f found) (cached, error) {
	file, err := w.root.OpenFile(f.rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return cached{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return cached{}, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, f.info) {
		return cached{}, errors.New("it changed while the snapshot ran")
	}
	c := cached{Mode: uint32(info.Mode().Perm()), Mtime: info.ModTime().UnixNano()}
	c.Key, c.HasKey = statKey(info)
	var sample []byte
	err = chunk.Split(file, func(b []byte) error {
		h := chunk.Sum(b)
		c.Chunks = append(c.Chunks, h)
		c.Size += int64(len(b))
		if len(sample) < measure.Sample {
			sample = append(sample, b[:min(len(b), measure.Sample-len(sample))]...)
		}
		return w.up.send(h, b)
	})
	if err != nil {
		return cached{}, err
	}
	// Compressed data looks random and is not ciphertext.
	c.Entropy, c.Random = measure.Entropy(sample), measure.Random(sample) && !measure.Compressed(sample)
	return c, nil
}

// report compares what was found with the snapshot before.
func (w *walk) report(first bool) Report {
	rep := Report{Files: w.files, Bytes: w.bytes, First: first, SkipCount: w.skips, Skipped: w.skipped}
	if first {
		return rep
	}
	var added, deleted []string
	for rel := range w.now {
		if _, ok := w.prev[rel]; !ok {
			added = append(added, rel)
		}
	}
	// A file excluded since is gone from the snapshot, and is counted as ARK will see
	// it: deleted.
	for rel := range w.prev {
		if _, ok := w.now[rel]; !ok {
			deleted = append(deleted, rel)
		}
	}
	// A file added with exactly the contents of one deleted was moved.
	gone := map[string][]string{}
	for _, rel := range slices.Sorted(slices.Values(deleted)) {
		if c := w.prev[rel]; c.Size > 0 {
			k := contentKey(c)
			gone[k] = append(gone[k], rel)
		}
	}
	moved := map[string]bool{}
	var changes []Change
	for _, rel := range slices.Sorted(slices.Values(added)) {
		c := w.now[rel]
		k := contentKey(c)
		if from := gone[k]; c.Size > 0 && len(from) > 0 {
			gone[k] = from[1:]
			moved[from[0]] = true
			rep.Renamed++
			changes = append(changes, Change{Path: rel, Kind: "renamed", From: from[0], Size: c.Size, Entropy: c.Entropy, Random: c.Random, WasRandom: w.prev[from[0]].Random})
			continue
		}
		rep.Added++
		if c.Random {
			rep.BecameRandom++
		}
		changes = append(changes, Change{Path: rel, Kind: "added", Size: c.Size, Entropy: c.Entropy, Random: c.Random})
	}
	for _, rel := range deleted {
		if moved[rel] {
			continue
		}
		rep.Deleted++
		c := w.prev[rel]
		changes = append(changes, Change{Path: rel, Kind: "deleted", OldSize: c.Size, WasRandom: c.Random})
	}
	for rel, c := range w.now {
		p, ok := w.prev[rel]
		if !ok || slices.Equal(p.Chunks, c.Chunks) && p.Mode == c.Mode {
			continue
		}
		rep.Modified++
		if c.Random && !p.Random {
			rep.BecameRandom++
		}
		changes = append(changes, Change{Path: rel, Kind: "modified", Size: c.Size, OldSize: p.Size, Entropy: c.Entropy, Random: c.Random, WasRandom: p.Random})
	}
	slices.SortFunc(changes, func(a, b Change) int { return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Kind, b.Kind)) })
	if len(changes) > MaxChanges {
		rep.Truncated = len(changes) - MaxChanges
		changes = changes[:MaxChanges]
	}
	rep.Changes = changes
	return rep
}

func contentKey(c cached) string {
	var b strings.Builder
	for _, h := range c.Chunks {
		b.Write(h[:])
	}
	return b.String()
}

func loadCache(p string, a asset.Asset) cacheFile {
	empty := cacheFile{Asset: a.Name, Path: a.Path, Files: map[string]cached{}}
	b, err := os.ReadFile(p)
	if err != nil {
		return empty
	}
	var c cacheFile
	if json.Unmarshal(b, &c) != nil || c.Asset != a.Name || c.Path != a.Path || c.Files == nil {
		return empty
	}
	for rel := range c.Files {
		if !fs.ValidPath(rel) || rel == "." {
			return empty
		}
	}
	return c
}

func saveCache(p string, c cacheFile) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}

// uploader sends chunks a few at a time, each once, and stops at the first error.
type uploader struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	cl     client.Chunks
	slots  chan struct{}
	wg     sync.WaitGroup

	mu        sync.Mutex
	seen      map[chunk.Hash]bool
	sent      int
	sentBytes int64
}

func newUploader(ctx context.Context, cl client.Chunks) *uploader {
	ctx, cancel := context.WithCancelCause(ctx)
	return &uploader{ctx: ctx, cancel: cancel, cl: cl, slots: make(chan struct{}, uploads), seen: map[chunk.Hash]bool{}}
}

func (u *uploader) send(h chunk.Hash, c []byte) error {
	u.mu.Lock()
	dup := u.seen[h]
	u.seen[h] = true
	u.mu.Unlock()
	if dup {
		return nil
	}
	select {
	case u.slots <- struct{}{}:
	case <-u.ctx.Done():
		return context.Cause(u.ctx)
	}
	data := bytes.Clone(c)
	u.wg.Go(func() {
		defer func() { <-u.slots }()
		have, err := u.cl.Has(u.ctx, h)
		if err == nil && !have {
			if err = u.cl.Put(u.ctx, h, data); err == nil {
				u.mu.Lock()
				u.sent++
				u.sentBytes += int64(len(data))
				u.mu.Unlock()
			}
		}
		if err != nil {
			u.cancel(fmt.Errorf("chunk %s: %w", h, err))
		}
	})
	return nil
}

func (u *uploader) wait() error {
	u.wg.Wait()
	err := context.Cause(u.ctx)
	u.cancel(nil)
	return err
}
