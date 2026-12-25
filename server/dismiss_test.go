package server

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/haven/api"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/internal/arktest"
	"github.com/Vasant18/haven/ledger"
)

// hold is the isolation hold the tests run with: long enough for a test to act
// within it, short enough to wait out.
const hold = 6 * time.Second

// holdEnv is an asset whose snapshots are locked for two seconds and whose
// isolation hold is a few seconds, so that locks lapse within a test.
func holdEnv(t *testing.T, tweak func(*asset.Policy)) *env {
	t.Helper()
	was := asset.MinHold
	wasEvery := asset.MinEvery
	asset.MinHold, asset.MinEvery = time.Second, time.Second
	t.Cleanup(func() { asset.MinHold, asset.MinEvery = was, wasEvery })
	return newEnvPolicy(t, arktest.Options{Grace: time.Second}, func(p *asset.Policy) {
		p.Every, p.Lock = asset.Duration(time.Second), asset.Duration(2*time.Second)
		p.IsolationHold, p.EvidenceLock = asset.Duration(hold), asset.Duration(time.Hour)
		if tweak != nil {
			tweak(p)
		}
	})
}

// honest is a snapshot of an honest day's work: a file that is new each time, so
// that no two snapshots are the same.
func (e *env) honest(state string) {
	e.t.Helper()
	must(e.t, os.WriteFile(filepath.Join(e.tree, fmt.Sprintf("reports/day-%d.txt", time.Now().UnixNano())), []byte("another day's work\n"), 0o644))
	e.snapshotNow(state)
}

// falseAlarm is honest work that sets off a canary, as a tool that rewrites every
// file it finds would, and the snapshot of it.
func (e *env) falseAlarm(state string) {
	e.t.Helper()
	var cn entry.Canary
	must(e.t, e.records(ledger.KindCanary)[0].Decode(&cn))
	must(e.t, os.WriteFile(filepath.Join(e.tree, cn.Canaries[0].Path), bytes.Repeat([]byte{0x5a, 0xa5, 0x3c}, 2000), 0o644))
	e.snapshotNow(state)
	if vs := e.verdicts(); vs[len(vs)-1].Verdict != entry.Infected {
		e.t.Fatalf("%+v", vs[len(vs)-1])
	}
}

func (e *env) lastIncident() (entry.Incident, int) {
	var inc entry.Incident
	rs := e.records(ledger.KindIncident)
	if len(rs) == 0 {
		e.t.Fatal("no incident")
	}
	must(e.t, rs[len(rs)-1].Decode(&inc))
	return inc, len(rs)
}

func (e *env) dismissCode() string {
	e.t.Helper()
	v, err := e.srv.Dismissal("docs")
	must(e.t, err)
	return v.Code
}

func (e *env) locks() map[chunk.Hash]time.Time {
	bs, err := e.c.Meta.Backups(ctx, "haven/docs")
	must(e.t, err)
	out := map[chunk.Hash]time.Time{}
	for _, b := range bs {
		out[b.ID] = b.LockUntil
	}
	return out
}

func (e *env) forgettable() int {
	n := 0
	for _, b := range func() []meta.Backup { bs, _ := e.c.Meta.Backups(ctx, "haven/docs"); return bs }() {
		if e.c.Meta.Forget(ctx, b.Set, b.ID) == nil {
			n++
		}
	}
	return n
}

// A false alarm is isolated, held while it is open, and dismissed: the incident
// closes, the hold is not renewed, and the snapshots can be forgotten once it ends.
func TestAFalseAlarmIsDismissedAndItsHoldLapses(t *testing.T) {
	e := holdEnv(t, nil)
	state := t.TempDir()
	e.honest(state)
	e.honest(state)
	e.falseAlarm(state)
	inc, _ := e.lastIncident()
	if inc.Status != "open" {
		t.Fatalf("%+v", inc)
	}
	is := e.isolations()
	if len(is) != 1 || time.Until(is[0].Until) > hold || time.Until(is[0].Until) < hold-3*time.Second {
		t.Fatalf("an isolation is a hold of %v: %+v", hold, is)
	}
	op, err := AddOperator(e.dir, "alice")
	must(t, err)

	// While it is open, the hold is renewed before it runs out, and not before.
	e.srv.Tick(ctx)
	if n := len(e.isolations()); n != 1 {
		t.Fatalf("renewed with a whole hold left: %d isolations", n)
	}
	time.Sleep(hold/2 + time.Second)
	e.srv.Tick(ctx)
	is = e.isolations()
	if len(is) != 2 || !is[1].Renewal || !is[1].Until.After(is[0].Until) || len(is[1].Locked) != 3 {
		t.Fatalf("no renewal: %+v", is)
	}
	for id, until := range e.locks() {
		if until.Before(is[1].Until) {
			t.Errorf("snapshot %s is locked until %v, not the renewal's %v", id, until, is[1].Until)
		}
	}
	if n := e.forgettable(); n != 0 {
		t.Fatalf("%d held snapshots forgotten", n)
	}

	d, err := e.srv.Dismiss(ctx, DismissRequest{Asset: "docs", Code: e.dismissCode(), Token: op, Reason: "a tool rewrote the files it found", Teach: true})
	must(t, err)
	if !d.Done || len(d.Covered) != 1 || d.Operators[0] != "alice" {
		t.Fatalf("%+v", d)
	}
	inc, _ = e.lastIncident()
	if inc.Status != "closed" || inc.Outcome != entry.OutcomeDismissed {
		t.Fatalf("%+v", inc)
	}

	// Dismissed: nothing renews it, and it lapses.
	held := len(e.isolations())
	time.Sleep(time.Until(is[1].Until) + 2*time.Second)
	e.srv.Tick(ctx)
	if n := len(e.isolations()); n != held {
		t.Errorf("a dismissed incident was renewed: %d isolations", n)
	}
	if n := e.forgettable(); n != 3 {
		t.Errorf("%d of 3 snapshots can be forgotten after the hold", n)
	}
}

// A real attack is held, renewed while the incident is open, and recovered from;
// its snapshots are then kept as evidence for the evidence lock.
func TestARealAttackIsHeldRenewedAndKeptAsEvidenceAfterRecovery(t *testing.T) {
	e := holdEnv(t, func(p *asset.Policy) { p.IsolationHold = asset.Duration(10 * time.Second) })
	state := t.TempDir()
	seq, code, _ := e.attacked(state)
	op, err := AddOperator(e.dir, "alice")
	must(t, err)
	// Renewal: the hold is lower than half, so Haven extends it.
	time.Sleep(6 * time.Second)
	e.srv.Tick(ctx)
	if is := e.isolations(); len(is) < 2 || !is[len(is)-1].Renewal {
		t.Fatalf("no renewal of an open incident: %+v", is)
	}
	if _, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: op, Approve: true}); err != nil {
		t.Fatal(err)
	}
	e.runAgentWith(state, "")
	e.waitFor("the cutover", func() bool { return e.step() == entry.StepCutOver })
	var ev *entry.Isolation
	e.waitFor("the evidence lock", func() bool {
		e.srv.Tick(ctx)
		for _, i := range e.isolations() {
			if i.Evidence {
				ev = &i
			}
		}
		return ev != nil
	})
	if until := time.Now().Add(time.Hour - time.Minute); ev.Until.Before(until) || len(ev.Locked) == 0 {
		t.Fatalf("%+v", ev)
	}
	for _, id := range ev.Locked {
		if u := e.locks()[id]; u.Before(ev.Until) {
			t.Errorf("snapshot %s locked until %v, not the evidence lock's %v", id, u, ev.Until)
		}
	}
	if inc, _ := e.lastIncident(); inc.Status != "closed" || inc.Outcome != entry.OutcomeRecovered {
		t.Fatalf("%+v", inc)
	}
	// Done once.
	n := len(e.isolations())
	e.srv.Tick(ctx)
	if len(e.isolations()) != n {
		t.Error("the evidence lock was applied twice")
	}
	// A recovered incident cannot be dismissed.
	if _, err := e.srv.Dismiss(ctx, DismissRequest{Asset: "docs", Code: "aaaaaaaa", Token: op, Reason: "no"}); err == nil || !strings.Contains(err.Error(), "recovered") {
		t.Errorf("a dismissal after the cutover: %v", err)
	}
}

func TestADismissalIsRefusedUnlessItIsAskedForProperly(t *testing.T) {
	e := holdEnv(t, func(p *asset.Policy) { p.Approvals = 2 })
	state := t.TempDir()
	e.honest(state)
	e.honest(state)
	alice, _ := AddOperator(e.dir, "alice")
	bob, _ := AddOperator(e.dir, "bob")
	reader, _ := AddReader(e.dir, "investigator")
	ask := func(token, code, reason string) error {
		_, err := e.srv.Dismiss(ctx, DismissRequest{Asset: "docs", Code: code, Token: token, Reason: reason, Teach: true})
		return err
	}
	if err := ask(alice, "aaaaaaaa", "x"); err == nil || !strings.Contains(err.Error(), "no incident") {
		t.Fatalf("no incident: %v", err)
	}
	e.falseAlarm(state)
	code := e.dismissCode()

	// Not a host's token, not a reader's, not a wrong code, not without a reason.
	if err := ask(e.token, code, "x"); !errors.Is(err, ErrNotOperator) {
		t.Errorf("a host's token: %v", err)
	}
	if err := ask(reader, code, "x"); !errors.Is(err, ErrNotOperator) {
		t.Errorf("a reader's token: %v", err)
	}
	for _, token := range []string{e.token, reader} {
		r := e.do("POST", strings.ReplaceAll(api.DismissalPath, "{asset}", "docs"), token, api.Dismiss{Code: code, Reason: "x"})
		if r.StatusCode != http.StatusUnauthorized {
			t.Errorf("the API accepted a dismissal with a %q token: %d", token[:3], r.StatusCode)
		}
	}
	if err := ask(alice, "aaaaaaaa", "x"); err == nil {
		t.Error("a wrong code")
	}
	if err := ask(alice, code, "  "); err == nil {
		t.Error("no reason")
	}
	if err := ask(alice, code, strings.Repeat("x", 501)); err == nil {
		t.Error("a reason of 501 characters")
	}
	if n := len(e.records(ledger.KindDismissal)); n != 0 {
		t.Fatalf("%d records of refused dismissals", n)
	}

	// Two approvals are asked for: one dismisses nothing, and one person counts once.
	must(t, ask(alice, code, "a tool rewrote the files it found"))
	if err := ask(alice, code, "again"); err == nil {
		t.Error("one person said it twice")
	}
	if inc, _ := e.lastIncident(); inc.Status != "open" {
		t.Fatalf("one approval of two closed it: %+v", inc)
	}
	// A snapshot since: what was approved was another state.
	e.honest(state)
	if code2 := e.dismissCode(); code2 == code {
		t.Fatal("the code did not change with a new snapshot")
	}
	if err := ask(bob, code, "agreed"); err == nil {
		t.Error("an approval of a state that is gone")
	}
	v, err := e.srv.Dismissal("docs")
	must(t, err)
	if len(v.Approvals) != 0 {
		t.Errorf("old approvals count: %+v", v.Approvals)
	}
	// A verdict since, with no new snapshot, is a new state as well: what an
	// operator was shown did not include it.
	must(t, ask(alice, v.Code, "still a false alarm"))
	l, _ := e.srv.Ledger("docs")
	last := e.verdicts()[len(e.verdicts())-1]
	last.Verdict, last.Score = entry.Suspect, 40
	_, _, err = l.Append(ctx, ledger.KindVerdict, last, nil)
	must(t, err)
	if v2, _ := e.srv.Dismissal("docs"); v2.Code == v.Code || len(v2.Approvals) != 0 {
		t.Fatalf("a verdict made since left the state as it was: %+v", v2)
	}
	if err := ask(bob, v.Code, "agreed"); err == nil {
		t.Error("an approval of a state from before a verdict")
	}
	v, _ = e.srv.Dismissal("docs")
	must(t, ask(alice, v.Code, "a false alarm all the same"))
	if inc, _ := e.lastIncident(); inc.Status != "open" {
		t.Fatalf("%+v", inc)
	}
	must(t, ask(bob, v.Code, "agreed"))
	if inc, _ := e.lastIncident(); inc.Outcome != entry.OutcomeDismissed {
		t.Fatalf("%+v", inc)
	}
	if err := ask(alice, v.Code, "again"); err == nil || !strings.Contains(err.Error(), "dismissed") {
		t.Errorf("a dismissed incident dismissed again: %v", err)
	}
}

// A recovery under way cannot be dismissed out from under it.
func TestAnIncidentUnderRecoveryCannotBeDismissed(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	seq, code, _ := e.attacked(state)
	op, _ := AddOperator(e.dir, "alice")
	_, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: op, Approve: true})
	must(t, err)
	if e.step() != entry.StepApproved {
		t.Fatalf("%q", e.step())
	}
	v, err := e.srv.Dismissal("docs")
	must(t, err)
	if v.Refusal == "" {
		t.Error("the view says it can be dismissed")
	}
	if _, err := e.srv.Dismiss(ctx, DismissRequest{Asset: "docs", Code: v.Code, Token: op, Reason: "a false alarm"}); err == nil || !strings.Contains(err.Error(), "recovery is under way") {
		t.Fatalf("%v", err)
	}
	if n := len(e.records(ledger.KindDismissal)); n != 0 {
		t.Errorf("%d dismissal records", n)
	}
}

// After a dismissal the same snapshots do not open the incident again, and an
// attack that follows is a new incident, not part of the dismissed one.
func TestADismissedAlarmIsNotJudgedAgainAndAnAttackAfterItIsNew(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	e.honest(state)
	e.honest(state)
	e.falseAlarm(state)
	op, _ := AddOperator(e.dir, "alice")
	_, err := e.srv.Dismiss(ctx, DismissRequest{Asset: "docs", Code: e.dismissCode(), Token: op, Reason: "a false alarm", Teach: true})
	must(t, err)
	_, n := e.lastIncident()
	for range 3 {
		e.srv.Tick(ctx)
	}
	if _, m := e.lastIncident(); m != n {
		t.Fatalf("the dismissed incident came back: %d records, was %d", m, n)
	}
	if _, _, err := e.srv.Plan(ctx, "docs"); err == nil {
		t.Error("a plan for a dismissed incident")
	}
	// The raw verdict is as it was judged; the baseline sees it as dismissed.
	if vs := e.verdicts(); vs[2].Verdict != entry.Infected {
		t.Fatalf("the recorded verdict was changed: %+v", vs[2])
	}
	l, _ := e.srv.Ledger("docs")
	if !dismissed(l)[e.verdicts()[2].Snapshot] {
		t.Error("the dismissed snapshot does not teach")
	}
	// An attack within a day of it: a new incident, with its own onset.
	first, _ := e.lastIncident()
	e.attackedAgain(state)
	inc, m := e.lastIncident()
	if m != n+1 || inc.Onset == first.Onset || inc.Status != "open" {
		t.Fatalf("%d records, %+v after %+v", m, inc, first)
	}
}

// attackedAgain is an attack with a canary, on a tree that has had a false alarm.
func (e *env) attackedAgain(state string) {
	e.t.Helper()
	e.snapshotNow(state)
	original, _ := os.ReadFile(filepath.Join(e.tree, "notes.txt"))
	ciphertext := make([]byte, len(original))
	for i := range ciphertext {
		ciphertext[i] = byte(i*131 + 7)
	}
	must(e.t, os.WriteFile(filepath.Join(e.tree, "notes.txt"), ciphertext, 0o644))
	var cn entry.Canary
	must(e.t, e.records(ledger.KindCanary)[0].Decode(&cn))
	must(e.t, os.WriteFile(filepath.Join(e.tree, cn.Canaries[1].Path), bytes.Repeat([]byte{0x3c, 0xa5, 0x5a}, 2000), 0o644))
	e.snapshotNow(state)
}

// A dismissal that stopped between its two records is finished by the next tick.
func TestADismissalLeftHalfDoneIsFinishedAtTheNextTick(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	e.honest(state)
	e.honest(state)
	e.falseAlarm(state)
	st := e.srv.dismissalState(e.srv.assets["docs"])
	l, _ := e.srv.Ledger("docs")
	_, _, err := l.Append(ctx, ledger.KindDismissal, entry.Dismissal{Incident: st.inc.Onset, IncidentSeq: st.incSeq, Newest: st.newest, Judged: st.judged, Plan: st.plan, Operator: "alice", Reason: "x",
		Teach: true, Done: true, Operators: []string{"alice"}, Covered: covered(l, st.inc, st.judged)}, nil)
	must(t, err)
	e.srv.Tick(ctx)
	if inc, _ := e.lastIncident(); inc.Outcome != entry.OutcomeDismissed {
		t.Fatalf("%+v", inc)
	}
}
