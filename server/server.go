// Package server is Haven's control plane: it keeps each asset's ledger, decides
// when a snapshot is due, hands the work to the asset's agent, and records what
// ARK's catalog shows was committed.
//
// The control plane believes ARK, not the agents. A snapshot is recorded because
// it is in the catalog, whoever committed it; an agent's report is kept as a hint
// beside it; the canaries planted are found in the snapshot's manifest.
//
// The control plane is the only holder of the ARK cluster's token. An agent stores
// chunks with a put-only token and sends the manifest back; the control plane
// checks the manifest's chunks are held and commits it, in the upload session it
// opened when it handed the task out. Every ledger record is signed with the
// control plane's key.
package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/haven/agentapi"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/cluster"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
	"github.com/Vasant18/haven/snapshot"
)

// Config is a control plane.
type Config struct {
	// Dir is the control plane's own directory (Init makes it).
	Dir  string
	Conn *cluster.Conn
	// Poll is how often the catalog is read for new snapshots and the registry for
	// new assets (0: 5 s).
	Poll time.Duration
	// TaskTimeout is how long a task is waited for with no word from its agent,
	// which says it is still at it every agentapi.Beat, before it is taken back and
	// handed out again (0: two minutes).
	TaskTimeout time.Duration
	// RetryAfter is how long after a failed snapshot the next is tried (0: a minute).
	RetryAfter time.Duration
	// MaxWait is the longest an agent's request for work is held open (0: 30 s).
	MaxWait time.Duration
	// Ledger says how ledgers are kept in ARK; its Lock is set per asset.
	Ledger ledger.ARKOptions
	// PutToken is the put-only token the storage nodes take, which tasks hand to
	// agents.
	PutToken string
	// IsolateBefore is how many snapshots before one judged not clean are locked
	// with it, as what a recovery will be taken from (0: 48).
	IsolateBefore int
	Now           func() time.Time
	Logf          func(format string, args ...any)
}

// Server is a running control plane.
type Server struct {
	cfg    Config
	secret []byte
	key    ledger.Key
	cache  *analyze.Cache
	// kick asks Run to analyze an asset now, rather than at the next poll.
	kick chan string

	mu     sync.Mutex
	assets map[string]*tracked
	hosts  hostsDoc
}

// tracked is what the control plane knows of one asset, all of it read back from
// the asset's ledger when the control plane starts.
type tracked struct {
	asset      asset.Asset
	ledger     *ledger.Ledger
	sync       sync.Mutex // one reading of the catalog at a time
	analyzing  sync.Mutex // one analysis at a time
	recovering sync.Mutex // one change to a recovery at a time

	// Under Server.mu:
	recorded map[chunk.Hash]bool // snapshots in the ledger
	last     time.Time           // the last snapshot recorded, or report kept
	lastID   chunk.Hash          // the newest snapshot an agent reported
	canaries bool                // canaries were found in a snapshot
	task     *issued
	retryAt  time.Time
	removed  bool      // gone from the registry
	recovery *recovery // under way; no snapshots are taken meanwhile
}

type issued struct {
	id, host string
	at       time.Time // handed out, or last said to be worked on
	baits    []canary.Bait
	session  string // the ARK upload session the snapshot is committed in
}

// Open opens the control plane in cfg.Dir: its assets, their ledgers, the hosts.
func Open(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.Poll == 0 {
		cfg.Poll = 5 * time.Second
	}
	if cfg.TaskTimeout == 0 {
		cfg.TaskTimeout = 2 * time.Minute
	}
	if cfg.RetryAfter == 0 {
		cfg.RetryAfter = time.Minute
	}
	if cfg.MaxWait == 0 {
		cfg.MaxWait = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.IsolateBefore == 0 {
		cfg.IsolateBefore = 48
	}
	if cfg.Logf == nil {
		cfg.Logf = api.Logf
	}
	secret, err := os.ReadFile(filepath.Join(cfg.Dir, canaryFile))
	if err != nil {
		return nil, fmt.Errorf("%s is not a control plane's directory (haven-server init makes one): %w", cfg.Dir, err)
	}
	if len(secret) != canary.SecretSize {
		return nil, fmt.Errorf("%s is not %d bytes", canaryFile, canary.SecretSize)
	}
	if len(cfg.PutToken) < 16 {
		return nil, errors.New("the put-only token the storage nodes take is needed, for the agents")
	}
	key, err := LedgerKey(cfg.Dir, true)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, secret: secret, key: key, assets: map[string]*tracked{}, cache: analyze.NewCache(0), kick: make(chan string, 64)}
	if err := s.reload(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// reload reads the registry and the hosts again: an asset new or changed is set up
// in ARK and recorded in its ledger.
func (s *Server) reload(ctx context.Context) error {
	hosts, err := loadHosts(s.cfg.Dir)
	if err != nil {
		return err
	}
	reg, err := asset.OpenRegistry(filepath.Join(s.cfg.Dir, assetsDir))
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.hosts = hosts
	seen := map[string]bool{}
	var changed []asset.Asset
	for _, a := range reg.List() {
		seen[a.Name] = true
		t, ok := s.assets[a.Name]
		if !ok || !sameAsset(t.asset, a) || t.removed {
			changed = append(changed, a)
		}
	}
	for name, t := range s.assets {
		t.removed = !seen[name]
	}
	s.mu.Unlock()
	var errs []error
	for _, a := range changed {
		if err := s.setUp(ctx, a); err != nil {
			errs = append(errs, fmt.Errorf("asset %s: %w", a.Name, err))
		}
	}
	return errors.Join(errs...)
}

func sameAsset(a, b asset.Asset) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// setUp makes ARK keep the asset as its policy says, opens its ledger, reads back
// what the ledger says, and records the asset if this is new.
func (s *Server) setUp(ctx context.Context, a asset.Asset) error {
	if err := s.setPolicy(ctx, a.SnapshotSet(), a.SnapshotPolicy()); err != nil {
		return err
	}
	opts := s.cfg.Ledger
	opts.Lock = a.LedgerPolicy().Lock
	b, err := ledger.NewARK(ctx, s.cfg.Conn, a.LedgerSet(), opts)
	if err != nil {
		return err
	}
	l, err := ledger.Open(ctx, b, a.Name, s.key)
	if err != nil {
		return err
	}
	l.Now = s.cfg.Now
	t := &tracked{asset: a, ledger: l, recorded: map[chunk.Hash]bool{}}
	var registered asset.Asset
	for _, r := range l.Records() {
		switch r.Kind {
		case ledger.KindAsset:
			var e entry.Asset
			if err := r.Decode(&e); err != nil {
				return err
			}
			registered = e.Asset
		case ledger.KindSnapshot:
			var e entry.Snapshot
			if err := r.Decode(&e); err != nil {
				return err
			}
			t.recorded[e.ID] = true
			t.last = later(t.last, r.At)
		case ledger.KindReport:
			var e entry.Report
			if err := r.Decode(&e); err != nil {
				return err
			}
			t.last, t.lastID = later(t.last, r.At), e.Snapshot
		case ledger.KindCanary:
			t.canaries = true
		}
	}
	if !sameAsset(registered, a) {
		if _, _, err := l.Append(ctx, ledger.KindAsset, entry.Asset{Asset: a}, nil); err != nil {
			return err
		}
	}
	rv, err := s.loadRecovery(ctx, t)
	if err != nil {
		return err
	}
	t.recovery = rv
	s.mu.Lock()
	if old, ok := s.assets[a.Name]; ok {
		t.task, t.retryAt = old.task, old.retryAt
		if rv != nil && old.recovery != nil && old.recovery.rec.ID == rv.rec.ID {
			rv.task, rv.retryAt = old.recovery.task, old.recovery.retryAt
		}
	}
	s.assets[a.Name] = t
	s.mu.Unlock()
	return s.syncCatalog(ctx, t)
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// setPolicy sets a set's retention, never asking for a shorter lock than it has:
// ARK refuses that, and an asset whose lock was made shorter keeps what it kept.
func (s *Server) setPolicy(ctx context.Context, set string, p meta.Policy) error {
	pols, err := s.cfg.Conn.Meta.Policies(ctx)
	if err != nil {
		return err
	}
	have := pols[set]
	p.Lock = max(p.Lock, have.Lock)
	if have == p {
		return nil
	}
	return s.cfg.Conn.Meta.SetPolicy(ctx, set, p)
}

// syncCatalog records every snapshot in the asset's set that the ledger does not
// have yet, oldest first.
func (s *Server) syncCatalog(ctx context.Context, t *tracked) error {
	t.sync.Lock()
	defer t.sync.Unlock()
	bs, err := s.cfg.Conn.Meta.Backups(ctx, t.asset.SnapshotSet())
	if err != nil {
		return err
	}
	slices.SortStableFunc(bs, func(a, b meta.Backup) int { return a.At.Compare(b.At) })
	for _, b := range bs {
		s.mu.Lock()
		have := t.recorded[b.ID]
		s.mu.Unlock()
		if have {
			continue
		}
		r, _, err := t.ledger.Append(ctx, ledger.KindSnapshot, entry.Snapshot{ID: b.ID, At: b.At, Files: b.Files, Bytes: b.Bytes}, nil)
		if err != nil {
			return err
		}
		s.mu.Lock()
		t.recorded[b.ID] = true
		t.last = later(t.last, r.At)
		s.mu.Unlock()
	}
	return nil
}

// Run reads the registry and the catalog every Poll until ctx ends, analyzes what
// is new, and writes the ledgers' segments.
func (s *Server) Run(ctx context.Context) error {
	tick := time.NewTicker(s.cfg.Poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			s.Tick(ctx)
		case name := <-s.kick:
			s.mu.Lock()
			t := s.assets[name]
			s.mu.Unlock()
			if t != nil {
				if err := s.analyzeAll(ctx, t); err != nil {
					s.cfg.Logf("asset %s: analysis: %v", name, err)
				}
				if err := s.isolateAll(ctx, t); err != nil {
					s.cfg.Logf("asset %s: isolation: %v", name, err)
				}
				if err := s.holds(ctx, t); err != nil {
					s.cfg.Logf("asset %s: holds: %v", name, err)
				}
			}
		}
	}
}

// Tick does once what Run does every Poll.
func (s *Server) Tick(ctx context.Context) {
	if err := s.reload(ctx); err != nil {
		s.cfg.Logf("reading the registry: %v", err)
	}
	for _, t := range s.tracked() {
		if err := s.syncCatalog(ctx, t); err != nil {
			s.cfg.Logf("asset %s: reading the catalog: %v", t.asset.Name, err)
		}
		if err := s.analyzeAll(ctx, t); err != nil {
			s.cfg.Logf("asset %s: analysis: %v", t.asset.Name, err)
		}
		if err := s.isolateAll(ctx, t); err != nil {
			s.cfg.Logf("asset %s: isolation: %v", t.asset.Name, err)
		}
		if err := s.holds(ctx, t); err != nil {
			s.cfg.Logf("asset %s: holds: %v", t.asset.Name, err)
		}
		if err := t.ledger.Compact(ctx); err != nil {
			s.cfg.Logf("asset %s: writing the ledger's segment: %v", t.asset.Name, err)
		}
	}
}

func (s *Server) tracked() []*tracked {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*tracked, 0, len(s.assets))
	for _, t := range s.assets {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b *tracked) int { return cmp.Compare(a.asset.Name, b.asset.Name) })
	return out
}

// Ledger is an asset's ledger.
func (s *Server) Ledger(name string) (*ledger.Ledger, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.assets[name]
	if !ok {
		return nil, false
	}
	return t.ledger, true
}

// claim hands out the snapshots due on host's assets, and the steps of their
// recoveries, as tasks.
func (s *Server) claim(host string) []agentapi.Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	var out []agentapi.Task
	for _, name := range slices.Sorted(maps.Keys(s.assets)) {
		t := s.assets[name]
		if t.removed || t.asset.Host != host {
			continue
		}
		if t.recovery != nil {
			if task, ok := s.recoveryTask(t, host, now); ok {
				out = append(out, task)
			}
			continue
		}
		if now.Before(t.retryAt) {
			continue
		}
		if t.task != nil && now.Sub(t.task.at) < s.cfg.TaskTimeout {
			continue
		}
		if !t.last.IsZero() && now.Sub(t.last) < t.asset.Policy.Every.D() {
			continue
		}
		if t.task != nil {
			s.cfg.Logf("asset %s: the agent on %s fell silent on a task; it is handed out again", name, t.task.host)
		}
		t.task = &issued{id: newTaskID(), host: host, at: now}
		if !t.canaries {
			t.task.baits = canary.Make(s.secret, name, t.asset.Policy.Canaries)
		}
		out = append(out, agentapi.Task{ID: t.task.id, Asset: t.asset, Baits: t.task.baits})
	}
	return out
}

func newTaskID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// prepare opens a task's upload session and says where its chunks go. A task that
// cannot be prepared is taken back.
func (s *Server) prepare(ctx context.Context, task *agentapi.Task) error {
	se, err := s.cfg.Conn.Begin(ctx)
	if err == nil {
		task.Nodes, err = s.cfg.Conn.LiveNodes(ctx)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.assets[task.Asset.Name]
	if t == nil || t.task == nil || t.task.id != task.ID {
		return errors.New("the task was taken back")
	}
	if err != nil {
		t.task = nil
		return err
	}
	t.task.session = se.Session
	task.PutToken = s.cfg.PutToken
	task.Replicas, task.Writes = min(3, len(task.Nodes)), min(2, len(task.Nodes))
	return nil
}

// Handler serves the agents' API, the API for people, and the web page.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+agentapi.WorkPath, s.work)
	mux.HandleFunc("POST "+agentapi.DonePath, s.done)
	mux.HandleFunc("POST "+agentapi.BeatPath, s.beat)
	mux.HandleFunc("GET "+agentapi.ChunkPath, s.chunk)
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	s.routes(mux)
	mux.HandleFunc("GET /{$}", page("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /app.js", page("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /style.css", page("style.css", "text/css; charset=utf-8"))
	return mux
}

func (s *Server) agent(w http.ResponseWriter, r *http.Request) (string, bool) {
	s.mu.Lock()
	host, ok := s.hosts.host(r.Header.Get("Authorization"))
	s.mu.Unlock()
	if !ok {
		http.Error(w, "an agent's token is needed", http.StatusUnauthorized)
	}
	return host, ok
}

func (s *Server) work(w http.ResponseWriter, r *http.Request) {
	host, ok := s.agent(w, r)
	if !ok {
		return
	}
	wait := s.cfg.MaxWait
	if v := r.URL.Query().Get("wait"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			http.Error(w, "wait is a duration", http.StatusBadRequest)
			return
		}
		wait = min(wait, d)
	}
	deadline := time.Now().Add(wait)
	for {
		tasks := s.claim(host)
		ready := []agentapi.Task{}
		for i := range tasks {
			if tasks[i].Kind != agentapi.KindSnapshot {
				ready = append(ready, tasks[i])
				continue
			}
			if err := s.prepare(r.Context(), &tasks[i]); err != nil {
				s.cfg.Logf("asset %s: a task could not be prepared: %v", tasks[i].Asset.Name, err)
				continue
			}
			ready = append(ready, tasks[i])
		}
		if len(ready) > 0 || !time.Now().Before(deadline) {
			writeJSON(w, agentapi.Work{Tasks: ready})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(min(250*time.Millisecond, time.Until(deadline))):
		}
	}
}

// beat is an agent saying it is still at a task.
func (s *Server) beat(w http.ResponseWriter, r *http.Request) {
	host, ok := s.agent(w, r)
	if !ok {
		return
	}
	var b agentapi.Working
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.assets[b.Asset]
	if t == nil || t.asset.Host != host {
		http.Error(w, "no such asset on this host", http.StatusForbidden)
		return
	}
	for _, task := range []*issued{t.task, t.recoveryTask()} {
		if task != nil && task.id == b.Task && task.host == host {
			task.at = s.cfg.Now()
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	http.Error(w, "no such task, or it was handed out again", http.StatusConflict)
}

// recoveryTask is the step of the asset's recovery that is out, if one is. Under
// Server.mu.
func (t *tracked) recoveryTask() *issued {
	if t.recovery == nil {
		return nil
	}
	return t.recovery.task
}

func (s *Server) done(w http.ResponseWriter, r *http.Request) {
	host, ok := s.agent(w, r)
	if !ok {
		return
	}
	var d agentapi.Done
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, agentapi.MaxDone))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		http.Error(w, "a report that does not read: "+err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	t, ok := s.assets[d.Asset]
	var task *issued
	ofRecovery := false
	if ok {
		task = t.task
		ofRecovery = t.recovery != nil && t.recovery.task != nil && t.recovery.task.id == d.Task
	}
	s.mu.Unlock()
	switch {
	case !ok || t.asset.Host != host:
		http.Error(w, "no such asset on this host", http.StatusForbidden)
		return
	case ofRecovery:
		code, err := s.recoveryDone(r.Context(), t, host, d)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		select {
		case s.kick <- t.asset.Name:
		default:
		}
		w.WriteHeader(code)
		return
	case task == nil || task.id != d.Task || task.host != host:
		http.Error(w, "no such task, or it was handed out again", http.StatusConflict)
		return
	}
	ctx := r.Context()
	if d.Error != "" {
		s.mu.Lock()
		t.task, t.retryAt = nil, s.cfg.Now().Add(s.cfg.RetryAfter)
		s.mu.Unlock()
		msg := clean(d.Error, 500)
		if _, _, err := t.ledger.Append(ctx, ledger.KindNote, entry.Failure{Note: "snapshot failed", Host: host, Task: d.Task, Error: msg}, nil); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		s.cfg.Logf("asset %s: the agent on %s could not snapshot: %s", d.Asset, host, msg)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.recordDone(ctx, t, host, task, d); err != nil {
		var bad badReport
		switch {
		case errors.As(err, &bad):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case errors.Is(err, meta.ErrSwept):
			s.mu.Lock()
			if t.task == task {
				t.task = nil
			}
			s.mu.Unlock()
			http.Error(w, agentapi.ErrSwept, http.StatusConflict)
		default:
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		}
		return
	}
	s.mu.Lock()
	if t.task == task {
		t.task = nil
	}
	s.mu.Unlock()
	select {
	case s.kick <- t.asset.Name:
	default:
	}
	w.WriteHeader(http.StatusNoContent)
}

type badReport struct{ error }

// recordDone records a snapshot an agent says it committed: the snapshot as the
// catalog has it, the report beside it, and the canaries, if any were planted, as
// the snapshot's manifest shows them.
func (s *Server) recordDone(ctx context.Context, t *tracked, host string, task *issued, d agentapi.Done) error {
	rep := d.Report
	switch {
	case d.Snapshot.IsZero() || rep == nil:
		return badReport{errors.New("a snapshot and its report are needed")}
	case rep.Snapshot != d.Snapshot || rep.Asset != d.Asset || rep.Host != host:
		return badReport{errors.New("the report is of another snapshot, asset or host")}
	case len(rep.Changes) > snapshot.MaxChanges:
		return badReport{fmt.Errorf("a report of more than %d changes", snapshot.MaxChanges)}
	}
	if err := s.commit(ctx, t, task, d); err != nil {
		return err
	}
	if err := s.syncCatalog(ctx, t); err != nil {
		return err
	}
	s.mu.Lock()
	inCatalog := t.recorded[d.Snapshot]
	unchanged := d.Snapshot == t.lastID && !rep.First && len(rep.Changes) == 0 && len(rep.Planted) == 0
	s.mu.Unlock()
	if !inCatalog {
		return badReport{fmt.Errorf("snapshot %s is not in the catalog's set %s", d.Snapshot, t.asset.SnapshotSet())}
	}
	if unchanged {
		// The same tree as last time: nothing to keep but the time.
		s.mu.Lock()
		t.last = s.cfg.Now()
		s.mu.Unlock()
		return nil
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	sum := entry.Report{Snapshot: d.Snapshot, Host: host, Files: rep.Files, Bytes: rep.Bytes, First: rep.First,
		Added: rep.Added, Modified: rep.Modified, Deleted: rep.Deleted, Renamed: rep.Renamed, BecameRandom: rep.BecameRandom}
	r, _, err := t.ledger.Append(ctx, ledger.KindReport, sum, map[string][]byte{entry.ReportEvidence: raw})
	if err != nil {
		return err
	}
	s.mu.Lock()
	t.last, t.lastID = later(t.last, r.At), d.Snapshot
	s.mu.Unlock()
	if len(task.baits) > 0 {
		if err := s.recordCanaries(ctx, t, d.Snapshot, task.baits); err != nil {
			s.cfg.Logf("asset %s: looking for the canaries in %s: %v", t.asset.Name, d.Snapshot, err)
		}
	}
	return nil
}

// commit checks the manifest an agent sent and commits it to the asset's set, in
// the task's session. Every chunk it names must be held by the cluster, but those
// of a snapshot still in the catalog, which collection keeps.
func (s *Server) commit(ctx context.Context, t *tracked, task *issued, d agentapi.Done) error {
	if chunk.Sum(d.Manifest) != d.Snapshot {
		return badReport{errors.New("the manifest is not the snapshot's")}
	}
	m, err := manifest.Decode(d.Manifest)
	if err != nil {
		return badReport{err}
	}
	cl, err := s.cfg.Conn.Chunks(ctx)
	if err != nil {
		return err
	}
	bs, err := s.cfg.Conn.Meta.Backups(ctx, t.asset.SnapshotSet())
	if err != nil {
		return err
	}
	kept := map[chunk.Hash]bool{}
	if len(bs) > 0 {
		newest := slices.MaxFunc(bs, func(a, b meta.Backup) int { return a.At.Compare(b.At) })
		if pm, err := client.Open(ctx, cl, newest.ID); err == nil {
			for _, e := range pm.Entries {
				for _, h := range e.Chunks {
					kept[h] = true
				}
			}
		}
	}
	var files int
	var bytes int64
	var check []chunk.Hash
	for _, e := range m.Entries {
		if e.Kind != manifest.File {
			continue
		}
		files++
		bytes += e.Size
		for _, h := range e.Chunks {
			if !kept[h] {
				kept[h] = true
				check = append(check, h)
			}
		}
	}
	missing, err := missingChunks(ctx, cl, check)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		// A sweep since the task was handed out takes chunks no backup names yet; an
		// agent that lies names chunks it never sent. Either way nothing is committed
		// and the snapshot is taken again, and the ledger says so.
		msg := fmt.Sprintf("the manifest of %s names %d chunks the cluster does not hold, %s among them", d.Snapshot, len(missing), missing[0])
		if _, _, err := t.ledger.Append(ctx, ledger.KindNote, entry.Failure{Note: "chunks missing", Host: task.host, Task: task.id, Error: msg}, nil); err != nil {
			return err
		}
		return fmt.Errorf("%s: %w", msg, meta.ErrSwept)
	}
	if err := cl.Put(ctx, d.Snapshot, d.Manifest); err != nil {
		return err
	}
	return s.cfg.Conn.Meta.RecordBackup(ctx, meta.Backup{Set: t.asset.SnapshotSet(), ID: d.Snapshot, Files: files, Bytes: bytes}, task.session)
}

// missingChunks asks, a few at a time, which chunks of hs the cluster does not hold.
func missingChunks(ctx context.Context, cl *client.Cluster, hs []chunk.Hash) ([]chunk.Hash, error) {
	var mu sync.Mutex
	var missing []chunk.Hash
	var first error
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, h := range hs {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			have, err := cl.Has(ctx, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && first == nil {
				first = err
			}
			if err == nil && !have {
				missing = append(missing, h)
			}
		})
	}
	wg.Wait()
	return missing, first
}

func (s *Server) recordCanaries(ctx context.Context, t *tracked, id chunk.Hash, baits []canary.Bait) error {
	cl, err := s.cfg.Conn.Chunks(ctx)
	if err != nil {
		return err
	}
	m, err := client.Open(ctx, cl, id)
	if err != nil {
		return err
	}
	found := canary.Find(m, baits)
	if len(found) == 0 {
		return errors.New("none of them is in the snapshot")
	}
	if _, _, err := t.ledger.Append(ctx, ledger.KindCanary, entry.Canary{Snapshot: id, Canaries: found}, nil); err != nil {
		return err
	}
	s.mu.Lock()
	t.canaries = true
	s.mu.Unlock()
	return nil
}

// clean keeps the first n bytes of what an agent said, without control characters
// or anything else that hides or reorders text.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
	}
	return api.Printable(s)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
