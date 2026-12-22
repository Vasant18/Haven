package analyze

import (
	"path"
	"slices"
	"strings"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
)

// change is one file that differs between two manifests.
type change struct {
	kind     string // added, modified, deleted, moved
	path     string
	from     string // a moved file's old path
	old, new manifest.Entry
}

// diff compares two manifests' files. A file added with exactly the chunks of one
// deleted was moved; a file whose chunks are the same and whose mode is not is
// modified, as the agent counts it, but its contents are not new.
func diff(prev, cur manifest.Manifest) []change {
	before, after := files(prev), files(cur)
	var out []change
	var added, deleted []string
	for p, e := range after {
		o, ok := before[p]
		switch {
		case !ok:
			added = append(added, p)
		case !slices.Equal(o.Chunks, e.Chunks) || o.Size != e.Size || o.Mode != e.Mode:
			out = append(out, change{kind: "modified", path: p, old: o, new: e})
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			deleted = append(deleted, p)
		}
	}
	slices.Sort(added)
	slices.Sort(deleted)
	gone := map[string][]string{}
	for _, p := range deleted {
		if e := before[p]; e.Size > 0 {
			k := chunksKey(e.Chunks)
			gone[k] = append(gone[k], p)
		}
	}
	moved := map[string]bool{}
	for _, p := range added {
		e := after[p]
		k := chunksKey(e.Chunks)
		if from := gone[k]; e.Size > 0 && len(from) > 0 {
			gone[k] = from[1:]
			moved[from[0]] = true
			out = append(out, change{kind: "moved", path: p, from: from[0], old: before[from[0]], new: e})
			continue
		}
		out = append(out, change{kind: "added", path: p, new: e})
	}
	for _, p := range deleted {
		if !moved[p] {
			out = append(out, change{kind: "deleted", path: p, old: before[p]})
		}
	}
	slices.SortFunc(out, func(a, b change) int { return strings.Compare(a.path+"\x00"+a.kind, b.path+"\x00"+b.kind) })
	return out
}

func files(m manifest.Manifest) map[string]manifest.Entry {
	out := map[string]manifest.Entry{}
	for _, e := range m.Entries {
		if e.Kind == manifest.File {
			out[e.Path] = e
		}
	}
	return out
}

func chunksKey(hs []chunk.Hash) string {
	var b strings.Builder
	for _, h := range hs {
		b.Write(h[:])
	}
	return b.String()
}

// stems indexes deleted files by their directory and their name without its
// extension, for renamedFrom.
type stems struct {
	exact map[string]bool
	stem  map[string][]string
}

func indexStems(deleted []string) stems {
	st := stems{exact: map[string]bool{}, stem: map[string][]string{}}
	for _, d := range slices.Sorted(slices.Values(deleted)) {
		st.exact[d] = true
		dir, base := path.Split(d)
		if ext := path.Ext(base); ext != "" && ext != base {
			k := dir + strings.TrimSuffix(base, ext)
			st.stem[k] = append(st.stem[k], d)
		}
	}
	return st
}

// renamedFrom is the deleted file an added one may be the encrypted copy of: the
// same name with an extension added ("q1.xlsx" for "q1.xlsx.locked"), or the
// same name with its extension swapped ("q1.xlsx" for "q1.crypt").
func (st stems) renamedFrom(added string) (string, bool) {
	dir, base := path.Split(added)
	ext := path.Ext(base)
	if ext == "" || ext == base {
		return "", false
	}
	stem := strings.TrimSuffix(base, ext)
	if st.exact[dir+stem] {
		return dir + stem, true
	}
	for _, d := range st.stem[dir+stem] {
		if d != added {
			return d, true
		}
	}
	return "", false
}
