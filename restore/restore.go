// Package restore is the agent's half of a recovery: it writes the tree a person
// approved into a clean room beside the target, reads it back, and cuts over,
// moving the target aside, kept, and putting the clean room in its place.
//
// Every step can be done again after a crash, and each leaves the tree that was
// there or the tree that was restored at the target; between the two renames of a
// cutover, the target is briefly not there, and both trees are beside it under
// names that say which is which. Cutover, run again, finishes it.
package restore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/ark/manifest"
)

// Paths are a recovery's directories: the target, the clean room it is restored
// into, and where the tree it replaces is kept.
type Paths struct {
	Target, Room, Old string
}

// PathsFor are the paths of recovery id of target: hidden siblings of it, named
// for the recovery.
func PathsFor(target, id string) (Paths, error) {
	if id == "" || strings.Trim(id, "0123456789abcdef") != "" {
		return Paths{}, fmt.Errorf("%q is not a recovery's id", id)
	}
	target = filepath.Clean(target)
	if !filepath.IsAbs(target) || filepath.Dir(target) == target {
		return Paths{}, fmt.Errorf("%q is not a directory a recovery can replace", target)
	}
	dir, base := filepath.Split(target)
	return Paths{
		Target: target,
		Room:   filepath.Join(dir, "."+base+".haven-room-"+id),
		Old:    filepath.Join(dir, "."+base+".haven-old-"+id),
	}, nil
}

// Source is where a tree's chunks come from: the control plane, which hands out
// only those of the tree approved. Get checks what it returns against its hash,
// and is called for several chunks at once.
type Source interface {
	Get(ctx context.Context, h chunk.Hash) ([]byte, error)
}

// Result is a clean room written and read back.
type Result struct {
	Files int
	Bytes int64
	// Tree is the hash of the manifest the clean room reads back as: the tree's, or
	// CleanRoom fails.
	Tree chunk.Hash
}

// CleanRoom restores tree into room, through ARK's restore: every chunk checked
// as it is read, every file's size as it is written, nothing outside room. A room
// left by an earlier try is removed first. What was written is then read back,
// cut into chunks again and hashed: it must be the tree.
func CleanRoom(ctx context.Context, src Source, tree chunk.Hash, room string) (Result, error) {
	switch fi, err := os.Lstat(room); {
	case err == nil && !fi.IsDir():
		return Result{}, fmt.Errorf("%s is there and is not a directory", room)
	case err == nil:
		if err := removeAll(room); err != nil {
			return Result{}, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return Result{}, err
	}
	if err := client.GetWith(ctx, chunks{src}, tree, room, client.DefaultPrefetch); err != nil {
		return Result{}, err
	}
	m, err := client.Open(ctx, chunks{src}, tree)
	if err != nil {
		return Result{}, err
	}
	r, err := ReadBack(room, m)
	if err != nil {
		return r, err
	}
	if r.Tree != tree {
		return r, fmt.Errorf("%w: it reads back as %s, the tree is %s", ErrNotTheTree, r.Tree, tree)
	}
	return r, syncDir(filepath.Dir(room))
}

// ErrNotTheTree is a clean room written that does not read back as the tree.
var ErrNotTheTree = errors.New("the clean room is not the tree")

// removeAll removes a clean room an earlier try left, read-only directories too.
func removeAll(dir string) error {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// ReadBack is what dir holds, as a manifest's hash: each file cut into chunks and
// hashed as a snapshot would, with its mode; each directory with the mode tree
// gives it, as directories are read through and may not allow that until they are
// given it.
func ReadBack(dir string, tree manifest.Manifest) (Result, error) {
	var r Result
	modes := map[string]uint32{}
	for _, e := range tree.Entries {
		if e.Kind == manifest.Dir {
			modes[e.Path] = e.Mode
		}
	}
	// Read through directories the tree makes unreadable, and give them their
	// modes back after.
	var locked []string
	defer func() {
		slices.Reverse(locked)
		for _, p := range locked {
			os.Chmod(filepath.Join(dir, filepath.FromSlash(p)), fs.FileMode(modes[p]))
		}
	}()
	var entries []manifest.Entry
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			mode, ok := modes[rel]
			if !ok {
				return fmt.Errorf("%s: a directory the tree does not have", rel)
			}
			if uint32(info.Mode().Perm()) != mode {
				return fmt.Errorf("%s: mode %o, the tree says %o", rel, info.Mode().Perm(), mode)
			}
			if mode&0o500 != 0o500 {
				if err := os.Chmod(p, 0o700); err != nil {
					return err
				}
				locked = append(locked, rel)
			}
			entries = append(entries, manifest.Entry{Path: rel, Kind: manifest.Dir, Mode: mode})
		case info.Mode().IsRegular():
			e := manifest.Entry{Path: rel, Kind: manifest.File, Mode: uint32(info.Mode().Perm()), Size: info.Size()}
			if err := cut(p, &e); err != nil {
				return err
			}
			entries = append(entries, e)
			r.Files++
			r.Bytes += e.Size
		default:
			return fmt.Errorf("%s: neither a file nor a directory", rel)
		}
		return nil
	})
	if err != nil {
		return r, err
	}
	raw, err := manifest.Encode(manifest.Manifest{Entries: entries})
	if err != nil {
		return r, err
	}
	r.Tree = chunk.Sum(raw)
	return r, nil
}

func cut(p string, e *manifest.Entry) error {
	locked := e.Mode&0o400 == 0
	if locked {
		if err := os.Chmod(p, 0o600); err != nil {
			return err
		}
		defer os.Chmod(p, fs.FileMode(e.Mode))
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	var n int64
	err = chunk.Split(f, func(c []byte) error {
		e.Chunks = append(e.Chunks, chunk.Sum(c))
		n += int64(len(c))
		return nil
	})
	if err == nil && n != e.Size {
		err = fmt.Errorf("%s changed as it was read", e.Path)
	}
	return err
}

// Cutover puts the clean room in the target's place, and the target where the old
// tree is kept. Run again after a crash, it finishes what it began; run once it is
// done, it does nothing.
func Cutover(p Paths) error {
	target, err := exists(p.Target)
	if err != nil {
		return err
	}
	room, err := exists(p.Room)
	if err != nil {
		return err
	}
	old, err := exists(p.Old)
	if err != nil {
		return err
	}
	switch {
	case !room && old && target:
		return nil
	case !room:
		return fmt.Errorf("the clean room %s is not there", p.Room)
	case target && old:
		return fmt.Errorf("%s is there already: the target cannot be moved aside", p.Old)
	}
	if target {
		if err := os.Rename(p.Target, p.Old); err != nil {
			return err
		}
		if err := syncDir(filepath.Dir(p.Target)); err != nil {
			return err
		}
		if err := crashAt(1); err != nil {
			return err
		}
	}
	if err := os.Rename(p.Room, p.Target); err != nil {
		return err
	}
	return syncDir(filepath.Dir(p.Target))
}

// crashAt stands in for a crash after a step, in tests.
var crashAt = func(step int) error { return nil }

func exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}

// chunks is a Source as ARK's restore takes it: it only reads.
type chunks struct{ Source }

func (chunks) Has(context.Context, chunk.Hash) (bool, error) {
	return false, errors.New("a clean room only reads")
}

func (chunks) Put(context.Context, chunk.Hash, []byte) error {
	return errors.New("a clean room only reads")
}

// Checked is a Source whose chunks are fetched by get and checked here, so that
// whatever serves them need not be trusted to.
func Checked(get func(ctx context.Context, h chunk.Hash) (io.ReadCloser, error)) Source {
	return checked(get)
}

type checked func(ctx context.Context, h chunk.Hash) (io.ReadCloser, error)

func (c checked) Get(ctx context.Context, h chunk.Hash) ([]byte, error) {
	rc, err := c(ctx, h)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, chunk.Max+1))
	if err != nil {
		return nil, err
	}
	if len(b) > chunk.Max || chunk.Sum(b) != h {
		return nil, fmt.Errorf("chunk %s: what came is not it", h)
	}
	return b, nil
}
