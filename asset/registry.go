package asset

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// ErrNotFound is an asset the registry does not have.
var ErrNotFound = errors.New("no such asset")

// Registry is the control plane's list of assets: one JSON file each, in a
// directory of its own. The ledger records every change, so the registry is a
// convenience the ledger can rebuild.
type Registry struct {
	dir    string
	mu     sync.Mutex
	assets map[string]Asset
}

// OpenRegistry reads the assets in dir, making it if it is not there, and checks
// them, and the graph of their dependencies, as Put would.
func OpenRegistry(dir string) (*Registry, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	r := &Registry{dir: dir, assets: map[string]Asset{}}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !e.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		a, err := Decode(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if a.Name != name {
			return nil, fmt.Errorf("%s holds the asset %q", e.Name(), a.Name)
		}
		r.assets[name] = a
	}
	if err := checkGraph(r.assets); err != nil {
		return nil, err
	}
	return r, nil
}

// Get is the asset called name.
func (r *Registry) Get(name string) (Asset, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.assets[name]
	if !ok {
		return a, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	return a, nil
}

// List is every asset, by name.
func (r *Registry) List() []Asset {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Asset, 0, len(r.assets))
	for _, a := range r.assets {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b Asset) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Put adds an asset or replaces one, with the defaults applied, after checking it
// and that the dependencies it names exist and make no cycle. It returns the asset
// as stored.
func (r *Registry) Put(a Asset) (Asset, error) {
	a = a.WithDefaults()
	if err := a.Check(); err != nil {
		return a, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[string]Asset, len(r.assets)+1)
	for k, v := range r.assets {
		next[k] = v
	}
	next[a.Name] = a
	if err := checkGraph(next); err != nil {
		return a, err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return a, err
	}
	if err := writeFile(filepath.Join(r.dir, a.Name+".json"), append(b, '\n')); err != nil {
		return a, err
	}
	r.assets = next
	return a, nil
}

// Remove takes an asset out of the registry. Its snapshots and ledger stay in
// ARK, locked as they were. An asset that another depends on is not removed.
func (r *Registry) Remove(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.assets[name]; !ok {
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	for _, a := range r.assets {
		if slices.Contains(a.DependsOn, name) {
			return fmt.Errorf("asset %s depends on %s", a.Name, name)
		}
	}
	if err := os.Remove(filepath.Join(r.dir, name+".json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	delete(r.assets, name)
	return nil
}

// Order is the order in which the named assets, and every asset they depend on,
// are recovered: each after the ones it depends on, and otherwise by name.
func (r *Registry) Order(names ...string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return order(r.assets, names)
}

func order(assets map[string]Asset, names []string) ([]string, error) {
	const (
		visiting = 1
		done     = 2
	)
	state := map[string]int{}
	var out []string
	var visit func(n string, from []string) error
	visit = func(n string, from []string) error {
		switch state[n] {
		case done:
			return nil
		case visiting:
			return fmt.Errorf("the dependencies make a cycle: %s", strings.Join(append(from, n), " -> "))
		}
		a, ok := assets[n]
		if !ok {
			if len(from) == 0 {
				return fmt.Errorf("%w: %q", ErrNotFound, n)
			}
			return fmt.Errorf("asset %s depends on %s, which is not registered", from[len(from)-1], n)
		}
		state[n] = visiting
		path := slices.Concat(from, []string{n})
		for _, d := range slices.Sorted(slices.Values(a.DependsOn)) {
			if err := visit(d, path); err != nil {
				return err
			}
		}
		state[n] = done
		out = append(out, n)
		return nil
	}
	for _, n := range slices.Sorted(slices.Values(names)) {
		if err := visit(n, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func checkGraph(assets map[string]Asset) error {
	names := make([]string, 0, len(assets))
	for n := range assets {
		names = append(names, n)
	}
	_, err := order(assets, names)
	return err
}

// writeFile replaces p with data, so that a crash leaves the old file or the new.
func writeFile(p string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(p)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
