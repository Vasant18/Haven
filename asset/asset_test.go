package asset

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func docs() Asset {
	return Asset{Name: "docs", Host: "laptop", Path: "/home/v/docs"}
}

func TestAnAssetWithOnlyANameAHostAndAPathGetsTheDefaults(t *testing.T) {
	a := docs().WithDefaults()
	must(t, a.Check())
	if a.Policy.Every.D() != time.Hour || a.Policy.Margin.Snapshots != 2 || a.Policy.Sensitivity != Normal || a.Policy.KeepLast == 0 || a.Policy.Canaries != 8 {
		t.Errorf("%+v", a.Policy)
	}
	if a.Policy.IsolationHold.D() != 14*24*time.Hour || a.Policy.EvidenceLock.D() != 365*24*time.Hour {
		t.Errorf("the hold and the evidence lock: %v %v", a.Policy.IsolationHold, a.Policy.EvidenceLock)
	}
	if a.SnapshotSet() != "haven/docs" || a.LedgerSet() != "haven/docs/ledger" {
		t.Error(a.SnapshotSet(), a.LedgerSet())
	}
	if p := a.SnapshotPolicy(); p.Lock != 30*24*time.Hour || p.KeepLast != a.Policy.KeepLast {
		t.Errorf("%+v", p)
	}
	if p := a.LedgerPolicy(); p.Lock < a.SnapshotPolicy().Lock || p.KeepLast != 0 {
		t.Errorf("the ledger's policy %+v", p)
	}
	// One keep rule asked for is the only one.
	b := docs()
	b.Policy.KeepLast = 10
	if b = b.WithDefaults(); b.Policy.KeepDaily != 0 || b.Policy.KeepWeekly != 0 {
		t.Errorf("%+v", b.Policy)
	}
	// A margin in time alone does not gain a margin in snapshots.
	c := docs()
	c.Policy.Margin.Time = Duration(24 * time.Hour)
	if c = c.WithDefaults(); c.Policy.Margin.Snapshots != 0 {
		t.Errorf("%+v", c.Policy.Margin)
	}
	must(t, c.Check())
}

func TestCheckRefusesAssetsThatMakeNoSense(t *testing.T) {
	cases := map[string]func(a *Asset){
		"no name":                     func(a *Asset) { a.Name = "" },
		"a name with a slash":         func(a *Asset) { a.Name = "a/b" },
		"a name in capitals":          func(a *Asset) { a.Name = "Docs" },
		"a name with dots":            func(a *Asset) { a.Name = "a..b" },
		"a name starting with a dash": func(a *Asset) { a.Name = "-a" },
		"a long name":                 func(a *Asset) { a.Name = strings.Repeat("a", 65) },
		"a host with a space":         func(a *Asset) { a.Host = "my laptop" },
		"a relative path":             func(a *Asset) { a.Path = "home/docs" },
		"the root":                    func(a *Asset) { a.Path = "/" },
		"a path not clean":            func(a *Asset) { a.Path = "/home/../etc" },
		"a path with a newline":       func(a *Asset) { a.Path = "/home/a\nb" },
		"snapshots every second":      func(a *Asset) { a.Policy.Every = Duration(time.Second) },
		"a lock under the interval":   func(a *Asset) { a.Policy.Lock = Duration(time.Minute) },
		"a ledger lock under the snapshots'": func(a *Asset) {
			a.Policy.LedgerLock = Duration(time.Hour)
		},
		"a hold of an hour":   func(a *Asset) { a.Policy.IsolationHold = Duration(time.Hour) },
		"a hold of two years": func(a *Asset) { a.Policy.IsolationHold = Duration(2 * 365 * 24 * time.Hour) },
		"an evidence lock shorter than the hold": func(a *Asset) {
			a.Policy.IsolationHold, a.Policy.EvidenceLock = Duration(30*24*time.Hour), Duration(7*24*time.Hour)
		},
		"a ledger lock shorter than the evidence lock": func(a *Asset) {
			a.Policy.EvidenceLock, a.Policy.LedgerLock = Duration(2*365*24*time.Hour), Duration(365*24*time.Hour)
		},
		"a negative keep rule":   func(a *Asset) { a.Policy.KeepDaily = -1 },
		"a negative margin":      func(a *Asset) { a.Policy.Margin.Snapshots = -1 },
		"too many canaries":      func(a *Asset) { a.Policy.Canaries = 1000 },
		"an unknown sensitivity": func(a *Asset) { a.Policy.Sensitivity = "paranoid" },
		"an absolute exclusion":  func(a *Asset) { a.Policy.Exclude = []string{"/tmp"} },
		"a bad glob":             func(a *Asset) { a.Policy.Exclude = []string{"[a"} },
		"itself as a dependency": func(a *Asset) { a.DependsOn = []string{"docs"} },
		"a dependency twice":     func(a *Asset) { a.DependsOn = []string{"db", "db"} },
		"a bad dependency name":  func(a *Asset) { a.DependsOn = []string{"../db"} },
	}
	for name, change := range cases {
		a := docs().WithDefaults()
		change(&a)
		if err := a.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExclusionsCoverWhatIsInsideThem(t *testing.T) {
	a := docs()
	a.Policy.Exclude = []string{"node_modules", "build/*", "*.tmp"}
	for rel, want := range map[string]bool{
		"node_modules":           true,
		"node_modules/x/y.js":    true,
		"src/node_modules":       false,
		"build/out.o":            true,
		"build":                  false,
		"notes.tmp":              true,
		"notes.txt":              false,
		"deep/dir/file.tmp":      false,
		"a/node_modules_not/x.y": false,
	} {
		if got := a.Excluded(rel); got != want {
			t.Errorf("%s: excluded %v, want %v", rel, got, want)
		}
	}
}

func TestDecodeRefusesUnknownFieldsAndReadsDurations(t *testing.T) {
	a, err := Decode([]byte(`{"name":"db","host":"srv1","path":"/var/lib/db","policy":{"every":"15m","lock":"720h","margin":{"snapshots":3,"time":"6h"}}}`))
	must(t, err)
	if a.Policy.Every.D() != 15*time.Minute || a.Policy.Margin.Time.D() != 6*time.Hour || a.Policy.Margin.Snapshots != 3 {
		t.Errorf("%+v", a.Policy)
	}
	b, _ := json.Marshal(a)
	if !strings.Contains(string(b), `"every":"15m0s"`) {
		t.Errorf("%s", b)
	}
	again, err := Decode(b)
	must(t, err)
	if b2, _ := json.Marshal(again); string(b2) != string(b) {
		t.Errorf("%s\n%s", b2, b)
	}
	for _, bad := range []string{
		`{"name":"db","host":"srv1","path":"/var/lib/db","policy":{"every":"often"}}`,
		`{"name":"db","host":"srv1","path":"/var/lib/db","colour":"red"}`,
		`{"name":"db","host":"srv1","path":"/var/lib/db"} {}`,
		`{"name":"db","host":"srv1"}`,
	} {
		if _, err := Decode([]byte(bad)); err == nil {
			t.Errorf("decoded %s", bad)
		}
	}
}

func TestTheRegistryKeepsAssetsAcrossARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "assets")
	r, err := OpenRegistry(dir)
	must(t, err)
	db := Asset{Name: "db", Host: "srv1", Path: "/var/lib/db"}
	app := Asset{Name: "app", Host: "srv1", Path: "/srv/app", DependsOn: []string{"db"}}
	if _, err := r.Put(app); err == nil {
		t.Fatal("an asset depending on one not registered was put")
	}
	stored, err := r.Put(db)
	must(t, err)
	if stored.Policy.Every == 0 {
		t.Error("Put did not apply the defaults")
	}
	_, err = r.Put(app)
	must(t, err)

	r2, err := OpenRegistry(dir)
	must(t, err)
	if got := r2.List(); len(got) != 2 || got[0].Name != "app" || got[1].Name != "db" {
		t.Fatalf("%+v", got)
	}
	got, err := r2.Get("app")
	must(t, err)
	if !slices.Equal(got.DependsOn, []string{"db"}) {
		t.Errorf("%+v", got)
	}
	if _, err := r2.Get("web"); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
	if err := r2.Remove("db"); err == nil {
		t.Error("an asset another depends on was removed")
	}
	must(t, r2.Remove("app"))
	must(t, r2.Remove("db"))
	r3, err := OpenRegistry(dir)
	must(t, err)
	if len(r3.List()) != 0 {
		t.Errorf("%+v", r3.List())
	}
}

func TestACycleOfDependenciesIsRefused(t *testing.T) {
	r, err := OpenRegistry(t.TempDir())
	must(t, err)
	for _, a := range []Asset{
		{Name: "a", Host: "h", Path: "/a"},
		{Name: "b", Host: "h", Path: "/b", DependsOn: []string{"a"}},
		{Name: "c", Host: "h", Path: "/c", DependsOn: []string{"b"}},
	} {
		_, err := r.Put(a)
		must(t, err)
	}
	_, err = r.Put(Asset{Name: "a", Host: "h", Path: "/a", DependsOn: []string{"c"}})
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("a cycle was put: %v", err)
	}
	// The refused change is not kept.
	if a, _ := r.Get("a"); len(a.DependsOn) != 0 {
		t.Errorf("%+v", a)
	}
}

func TestRecoveryOrderPutsDependenciesFirst(t *testing.T) {
	r, err := OpenRegistry(t.TempDir())
	must(t, err)
	for _, a := range []Asset{
		{Name: "db", Host: "h", Path: "/db"},
		{Name: "cache", Host: "h", Path: "/cache"},
		{Name: "api", Host: "h", Path: "/api", DependsOn: []string{"db", "cache"}},
		{Name: "web", Host: "h", Path: "/web", DependsOn: []string{"api"}},
		{Name: "docs", Host: "h", Path: "/docs"},
	} {
		_, err := r.Put(a)
		must(t, err)
	}
	got, err := r.Order("web")
	must(t, err)
	if want := []string{"cache", "db", "api", "web"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
	got, err = r.Order("docs", "api", "db")
	must(t, err)
	if want := []string{"cache", "db", "api", "docs"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
	if _, err := r.Order("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestTheRegistryRefusesFilesThatAreWrong(t *testing.T) {
	for name, content := range map[string]string{
		"misnamed.json": `{"name":"other","host":"h","path":"/x"}`,
		"bad.json":      `{"name":"bad","host":"h","path":"relative"}`,
		"cycle.json":    `{"name":"cycle","host":"h","path":"/x","depends_on":["cycle2"]}`,
	} {
		dir := t.TempDir()
		must(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
		if name == "cycle.json" {
			must(t, os.WriteFile(filepath.Join(dir, "cycle2.json"), []byte(`{"name":"cycle2","host":"h","path":"/y","depends_on":["cycle"]}`), 0o600))
		}
		if _, err := OpenRegistry(dir); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// Files that are not assets are left alone.
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "README"), []byte("hello"), 0o600))
	if _, err := OpenRegistry(dir); err != nil {
		t.Error(err)
	}
}
