// Package asset is what Haven protects: a directory on a host, with a policy for
// how often it is snapshotted, how long its snapshots are kept and locked, and how
// far before an attack its clean point is taken.
package asset

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Vasant18/ark/meta"
)

// Asset is one protected directory.
type Asset struct {
	Name string `json:"name"`
	// Host is the agent that protects it, by the name it registers with.
	Host string `json:"host"`
	// Path is the directory on the host: absolute, clean, not the root.
	Path   string `json:"path"`
	Policy Policy `json:"policy"`
	// DependsOn names the assets that must be recovered before this one (the
	// database before the application that uses it).
	DependsOn []string `json:"depends_on,omitempty"`
}

// Policy says how an asset is snapshotted and kept.
type Policy struct {
	// Every is the time between snapshots.
	Every Duration `json:"every"`
	// Lock is how long every snapshot is locked against being forgotten, from its
	// commit. ARK's locks only grow, so a shorter lock later changes nothing kept.
	Lock Duration `json:"lock"`
	// The retention ARK applies once a snapshot's lock has ended. With none set,
	// everything is kept.
	KeepLast   int `json:"keep_last,omitempty"`
	KeepDaily  int `json:"keep_daily,omitempty"`
	KeepWeekly int `json:"keep_weekly,omitempty"`
	// LedgerLock is how long each ledger record is locked. It is evidence, so it is
	// long.
	LedgerLock Duration `json:"ledger_lock"`
	// IsolationHold is how long the snapshots of an open incident are held: locked
	// against being forgotten for this long from now, and again, before it runs out,
	// for as long as the incident is open. A dismissed incident's hold is not
	// renewed, so it lapses.
	IsolationHold Duration `json:"isolation_hold"`
	// EvidenceLock is how long those snapshots are locked from the moment a
	// recovery is cut over, as the evidence of what happened.
	EvidenceLock Duration `json:"evidence_lock"`
	// Margin is how far before the onset of an incident the clean point is taken.
	Margin Margin `json:"margin"`
	// Canaries is how many canary files the agent plants and watches.
	Canaries int `json:"canaries"`
	// Sensitivity scales the detection rules' thresholds against the asset's own
	// baseline.
	Sensitivity Sensitivity `json:"sensitivity"`
	// Exclude lists paths, as slash-separated globs relative to the asset's
	// directory, that are not snapshotted (caches, build output).
	Exclude []string `json:"exclude,omitempty"`
	// Approvals is how many people must approve a recovery plan, each with their
	// own operator's token.
	Approvals int `json:"approvals"`
}

// Margin is how far before the onset the clean point must be: at least Snapshots
// snapshots, and at least Time, if it is set.
type Margin struct {
	Snapshots int      `json:"snapshots"`
	Time      Duration `json:"time,omitzero"`
}

// Sensitivity is how readily the rules fire.
type Sensitivity string

const (
	Low    Sensitivity = "low"
	Normal Sensitivity = "normal"
	High   Sensitivity = "high"
)

// Defaults is the policy an asset gets for each field it leaves unset.
var Defaults = Policy{
	Every:         Duration(time.Hour),
	Lock:          Duration(30 * 24 * time.Hour),
	KeepLast:      24 * 14,
	KeepDaily:     60,
	KeepWeekly:    52,
	LedgerLock:    Duration(3 * 365 * 24 * time.Hour),
	IsolationHold: Duration(14 * 24 * time.Hour),
	EvidenceLock:  Duration(365 * 24 * time.Hour),
	Margin:        Margin{Snapshots: 2},
	Canaries:      8,
	Sensitivity:   Normal,
	Approvals:     1,
}

// MinHold and MaxHold bound an isolation hold, and MinEvery is the least time
// between snapshots. Tests lower MinHold and MinEvery to work in seconds.
var (
	MinHold  = 24 * time.Hour
	MinEvery = time.Minute
)

const MaxHold = 365 * 24 * time.Hour

const (
	maxCanaries = 64
	maxExclude  = 256
	maxDepends  = 32
	maxApprove  = 5
)

// WithDefaults fills in the fields of the policy that are unset. Retention is
// filled in only if no keep rule is set at all, so that "keep the last 10" does not
// gain a daily and a weekly rule it did not ask for.
func (a Asset) WithDefaults() Asset {
	p, d := &a.Policy, Defaults
	if p.Every == 0 {
		p.Every = d.Every
	}
	if p.Lock == 0 {
		p.Lock = d.Lock
	}
	if p.KeepLast == 0 && p.KeepDaily == 0 && p.KeepWeekly == 0 {
		p.KeepLast, p.KeepDaily, p.KeepWeekly = d.KeepLast, d.KeepDaily, d.KeepWeekly
	}
	if p.LedgerLock == 0 {
		p.LedgerLock = d.LedgerLock
	}
	if p.IsolationHold == 0 {
		p.IsolationHold = d.IsolationHold
	}
	if p.EvidenceLock == 0 {
		p.EvidenceLock = d.EvidenceLock
	}
	if p.Margin.Snapshots == 0 && p.Margin.Time == 0 {
		p.Margin = d.Margin
	}
	if p.Canaries == 0 {
		p.Canaries = d.Canaries
	}
	if p.Sensitivity == "" {
		p.Sensitivity = d.Sensitivity
	}
	if p.Approvals == 0 {
		p.Approvals = d.Approvals
	}
	return a
}

// Check says what is wrong with an asset, if anything. It expects WithDefaults to
// have been applied.
func (a Asset) Check() error {
	if err := CheckName(a.Name); err != nil {
		return err
	}
	if err := CheckName(a.Host); err != nil {
		return fmt.Errorf("asset %s: host: %w", a.Name, err)
	}
	if !path.IsAbs(a.Path) || path.Clean(a.Path) != a.Path || a.Path == "/" || strings.ContainsFunc(a.Path, isControl) {
		return fmt.Errorf("asset %s: the path %q is not an absolute, clean directory below the root", a.Name, a.Path)
	}
	p := a.Policy
	switch {
	case p.Every.D() < MinEvery:
		return fmt.Errorf("asset %s: snapshots at least %v apart, not %v", a.Name, MinEvery, p.Every)
	case p.Lock.D() < p.Every.D():
		return fmt.Errorf("asset %s: a lock of %v is shorter than the %v between snapshots", a.Name, p.Lock, p.Every)
	case p.LedgerLock.D() < p.Lock.D():
		return fmt.Errorf("asset %s: the ledger's lock (%v) is shorter than the snapshots' (%v)", a.Name, p.LedgerLock, p.Lock)
	case p.IsolationHold.D() < MinHold || p.IsolationHold.D() > MaxHold:
		return fmt.Errorf("asset %s: an isolation hold of %v is outside %v to %v", a.Name, p.IsolationHold, MinHold, MaxHold)
	case p.EvidenceLock.D() < p.IsolationHold.D():
		return fmt.Errorf("asset %s: the evidence lock (%v) is shorter than the isolation hold (%v)", a.Name, p.EvidenceLock, p.IsolationHold)
	case p.LedgerLock.D() < p.EvidenceLock.D():
		return fmt.Errorf("asset %s: the ledger's lock (%v) is shorter than the evidence lock (%v)", a.Name, p.LedgerLock, p.EvidenceLock)
	case p.KeepLast < 0 || p.KeepDaily < 0 || p.KeepWeekly < 0:
		return fmt.Errorf("asset %s: a negative keep rule", a.Name)
	case p.Margin.Snapshots < 0 || p.Margin.Time < 0 || p.Margin.Snapshots == 0 && p.Margin.Time == 0:
		return fmt.Errorf("asset %s: the margin must be at least one snapshot or some time", a.Name)
	case p.Canaries < 1 || p.Canaries > maxCanaries:
		return fmt.Errorf("asset %s: between 1 and %d canaries, not %d", a.Name, maxCanaries, p.Canaries)
	case p.Sensitivity != Low && p.Sensitivity != Normal && p.Sensitivity != High:
		return fmt.Errorf("asset %s: sensitivity %q is not low, normal or high", a.Name, p.Sensitivity)
	case p.Approvals < 1 || p.Approvals > maxApprove:
		return fmt.Errorf("asset %s: between 1 and %d approvals, not %d", a.Name, maxApprove, p.Approvals)
	case len(p.Exclude) > maxExclude:
		return fmt.Errorf("asset %s: more than %d exclusions", a.Name, maxExclude)
	case len(a.DependsOn) > maxDepends:
		return fmt.Errorf("asset %s: more than %d dependencies", a.Name, maxDepends)
	}
	for _, g := range p.Exclude {
		if g == "" || strings.HasPrefix(g, "/") || strings.ContainsFunc(g, isControl) {
			return fmt.Errorf("asset %s: the exclusion %q is not a relative glob", a.Name, g)
		}
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("asset %s: the exclusion %q: %w", a.Name, g, err)
		}
	}
	seen := map[string]bool{}
	for _, d := range a.DependsOn {
		if err := CheckName(d); err != nil {
			return fmt.Errorf("asset %s: a dependency: %w", a.Name, err)
		}
		if d == a.Name || seen[d] {
			return fmt.Errorf("asset %s: depends on %s twice or on itself", a.Name, d)
		}
		seen[d] = true
	}
	return nil
}

// Excluded reports whether rel, a slash-separated path relative to the asset's
// directory, is excluded, by itself or by a directory it is in.
func (a Asset) Excluded(rel string) bool {
	for p := rel; p != "." && p != ""; p = path.Dir(p) {
		for _, g := range a.Policy.Exclude {
			if ok, _ := path.Match(g, p); ok {
				return true
			}
		}
	}
	return false
}

// CheckName says whether s is a name Haven uses for assets and hosts: 1 to 64
// lowercase letters, digits, dots, dashes and underscores, starting with a letter
// or digit. A name is part of ARK set names and of paths, so it has no slash.
func CheckName(s string) error {
	if len(s) == 0 || len(s) > 64 {
		return fmt.Errorf("the name %q is not 1 to 64 characters", s)
	}
	for i, c := range []byte(s) {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '.' || c == '-' || c == '_')
		if !ok {
			return fmt.Errorf("the name %q has a character other than a-z, 0-9, '.', '-' and '_', or does not start with a letter or digit", s)
		}
	}
	if strings.Contains(s, "..") {
		return fmt.Errorf("the name %q has '..'", s)
	}
	return nil
}

func isControl(r rune) bool { return r < ' ' || r == 0x7f }

// SnapshotSet is the ARK set the asset's snapshots are committed to.
func (a Asset) SnapshotSet() string { return SnapshotSet(a.Name) }

// LedgerSet is the ARK set the asset's ledger is kept in.
func (a Asset) LedgerSet() string { return LedgerSet(a.Name) }

func SnapshotSet(name string) string { return "haven/" + name }
func LedgerSet(name string) string   { return "haven/" + name + "/ledger" }

// SnapshotPolicy is the ARK retention of the snapshot set.
func (a Asset) SnapshotPolicy() meta.Policy {
	p := a.Policy
	return meta.Policy{Lock: p.Lock.D(), KeepLast: p.KeepLast, KeepDaily: p.KeepDaily, KeepWeekly: p.KeepWeekly}
}

// LedgerPolicy is the ARK retention of the ledger set: everything kept, locked.
func (a Asset) LedgerPolicy() meta.Policy {
	return meta.Policy{Lock: a.Policy.LedgerLock.D()}
}

// Duration is a time.Duration written as "90m" or "720h" in JSON.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }
func (d Duration) String() string   { return time.Duration(d).String() }

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Decode reads an asset as written by json.Marshal, refusing fields it does not
// know, and applies the defaults.
func Decode(b []byte) (Asset, error) {
	var a Asset
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("asset: %w", err)
	}
	if dec.More() {
		return a, errors.New("asset: data after the asset")
	}
	a = a.WithDefaults()
	return a, a.Check()
}
