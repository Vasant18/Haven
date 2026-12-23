package server

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/agentapi"
	"github.com/Vasant18/haven/entry"
	"github.com/Vasant18/haven/ledger"
)

// attacked takes snapshots of honest work, encrypts notes.txt and a canary with
// honest work beside it, and plans a recovery: the plan's seq and code.
func (e *env) attacked(state string) (seq int64, code string, original []byte) {
	e.t.Helper()
	e.snapshotNow(state)
	must(e.t, os.WriteFile(filepath.Join(e.tree, "reports/q2.txt"), []byte("the second quarter, written before the attack\n"), 0o644))
	e.snapshotNow(state)
	e.snapshotNow(state)
	original, _ = os.ReadFile(filepath.Join(e.tree, "notes.txt"))
	ciphertext := make([]byte, len(original))
	for i := range ciphertext {
		ciphertext[i] = byte(i*131 + 7)
	}
	must(e.t, os.WriteFile(filepath.Join(e.tree, "notes.txt"), ciphertext, 0o644))
	var cn entry.Canary
	must(e.t, e.records(ledger.KindCanary)[0].Decode(&cn))
	must(e.t, os.WriteFile(filepath.Join(e.tree, cn.Canaries[0].Path), bytes.Repeat([]byte{0x5a, 0xa5, 0x3c}, 2000), 0o644))
	must(e.t, os.WriteFile(filepath.Join(e.tree, "minutes.txt"), []byte("minutes of the meeting held during the attack\n"), 0o644))
	e.snapshotNow(state)
	if vs := e.verdicts(); vs[len(vs)-1].Verdict != entry.Infected {
		e.t.Fatalf("%+v", vs[len(vs)-1])
	}
	_, seq, err := e.srv.Plan(ctx, "docs")
	must(e.t, err)
	code, err = e.srv.PlanCode("docs", seq)
	must(e.t, err)
	return seq, code, original
}

func (e *env) recoveries() []entry.Recovery {
	var out []entry.Recovery
	for _, r := range e.records(ledger.KindRecovery) {
		var rec entry.Recovery
		must(e.t, r.Decode(&rec))
		out = append(out, rec)
	}
	return out
}

func (e *env) step() string {
	rs := e.recoveries()
	if len(rs) == 0 {
		return ""
	}
	return rs[len(rs)-1].Step
}

func TestARecoveryIsApprovedRestoredVerifiedAndCutOver(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	seq, code, original := e.attacked(state)
	op, err := AddOperator(e.dir, "alice")
	must(t, err)
	// A host's token approves nothing; a wrong code approves nothing.
	if _, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: e.token, Approve: true}); !errors.Is(err, ErrNotOperator) {
		t.Fatalf("a host's token: %v", err)
	}
	if _, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: "aaaaaaaa", Token: op, Approve: true}); err == nil {
		t.Fatal("a wrong code")
	}
	a, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: op, Approve: true})
	must(t, err)
	if a.Operator != "alice" || e.step() != entry.StepApproved {
		t.Fatalf("%+v %q", a, e.step())
	}
	rec := e.recoveries()[0]
	// No snapshot is handed out while it is under way: the step is.
	e.clock.Add(61 * 60e9)
	tasks := e.srv.claim("laptop")
	if len(tasks) != 1 || tasks[0].Kind != agentapi.KindRestore || tasks[0].Recovery.Tree != rec.Tree {
		t.Fatalf("%+v", tasks)
	}
	// The chunk the agent may read, and one it may not.
	for path, want := range map[string]int{
		strings.NewReplacer("{id}", rec.ID, "{hash}", rec.Tree.String()).Replace(agentapi.ChunkPath):                      200,
		strings.NewReplacer("{id}", rec.ID, "{hash}", chunk.Sum([]byte("anything")).String()).Replace(agentapi.ChunkPath): 403,
		strings.NewReplacer("{id}", "0000000000000000", "{hash}", rec.Tree.String()).Replace(agentapi.ChunkPath):          404,
	} {
		if r := e.do("GET", path, e.token, nil); r.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, r.StatusCode, want)
		}
	}
	e.srv.mu.Lock()
	e.srv.assets["docs"].recovery.task = nil
	e.srv.mu.Unlock()
	e.runAgentWith(state, "")
	e.waitFor("the cutover", func() bool { return e.step() == entry.StepCutOver })
	rs := e.recoveries()
	if len(rs) != 3 || rs[1].Step != entry.StepVerified || rs[1].Verdict != entry.Clean || rs[1].Files == 0 {
		t.Fatalf("%+v", rs)
	}
	// The target is the plan's tree; the old one is kept beside it.
	if b, _ := os.ReadFile(filepath.Join(e.tree, "notes.txt")); !bytes.Equal(b, original) {
		t.Error("notes.txt is not as it was")
	}
	if b, _ := os.ReadFile(filepath.Join(e.tree, "minutes.txt")); !strings.HasPrefix(string(b), "minutes of the meeting") {
		t.Error("the minutes written during the attack are not kept")
	}
	if b, _ := os.ReadFile(filepath.Join(rec.Old, "notes.txt")); bytes.Equal(b, original) {
		t.Error("the old tree is not the attacked one")
	}
	if _, err := os.Stat(rec.Room); err == nil {
		t.Error("the clean room is still there")
	}
	var inc entry.Incident
	incs := e.records(ledger.KindIncident)
	must(t, incs[len(incs)-1].Decode(&inc))
	if inc.Status != "closed" {
		t.Errorf("%+v", inc)
	}
	// A snapshot at once, judged against the tree it restored: clean.
	n := len(e.verdicts())
	e.waitFor("a snapshot after the cutover", func() bool { e.srv.Tick(ctx); return len(e.verdicts()) > n })
	if v := e.verdicts()[n]; v.Verdict != entry.Clean || v.Previous != rec.Tree {
		t.Errorf("%+v", v)
	}
	if _, _, err := e.srv.Plan(ctx, "docs"); err == nil {
		t.Error("a plan for an incident recovered from")
	}
}

func TestAPlanMustBeTheNewestAndApprovedByEnough(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	seq, code, _ := e.attacked(state)
	alice, _ := AddOperator(e.dir, "alice")
	other, _ := AddOperator(e.dir, "other")
	must(t, os.WriteFile(filepath.Join(e.tree, "later.txt"), []byte("written after the plan\n"), 0o644))
	e.snapshotNow(state)
	if _, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: alice, Approve: true}); err == nil || !strings.Contains(err.Error(), "plan again") {
		t.Fatalf("a plan older than the newest snapshot: %v", err)
	}
	_, seq, err := e.srv.Plan(ctx, "docs")
	must(t, err)
	code, _ = e.srv.PlanCode("docs", seq)
	// Two approvals asked for: one starts nothing, the same person twice counts once.
	e.srv.mu.Lock()
	e.srv.assets["docs"].asset.Policy.Approvals = 2
	e.srv.mu.Unlock()
	_, err = e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: alice, Approve: true})
	must(t, err)
	if _, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: alice, Approve: true}); err == nil {
		t.Error("one person approved twice")
	}
	if e.step() != "" {
		t.Fatal("one approval of two started it")
	}
	_, err = e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: other, Approve: true})
	must(t, err)
	if e.step() != entry.StepApproved {
		t.Fatalf("two approvals: %q", e.step())
	}
	if _, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: other, Approve: false}); err == nil {
		t.Error("decided on after it began")
	}
}

func TestARefusalEndsAPlan(t *testing.T) {
	e := newEnv(t)
	seq, code, _ := e.attacked(t.TempDir())
	alice, _ := AddOperator(e.dir, "alice")
	other, _ := AddOperator(e.dir, "other")
	_, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: other, Approve: false})
	must(t, err)
	if _, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: alice, Approve: true}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("%v", err)
	}
}

// A clean room the host's scanner does not pass fails the recovery: the target is
// left as it is.
func TestAFailedVerificationLeavesTheTarget(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	seq, code, original := e.attacked(state)
	op, _ := AddOperator(e.dir, "alice")
	_, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: op, Approve: true})
	must(t, err)
	scanner := filepath.Join(t.TempDir(), "scan.sh")
	must(t, os.WriteFile(scanner, []byte("#!/bin/sh\necho found something in \"$1\"\nexit 3\n"), 0o755))
	e.runAgentWith(state, scanner)
	e.waitFor("the verification", func() bool { return e.step() == entry.StepFailed })
	rs := e.recoveries()
	last := rs[len(rs)-1]
	if !strings.Contains(last.ScannerSaid, "found something") || !strings.Contains(strings.Join(last.Why, " "), "scanner") {
		t.Errorf("%+v", last)
	}
	if b, _ := os.ReadFile(filepath.Join(e.tree, "notes.txt")); bytes.Equal(b, original) {
		t.Error("the target was replaced")
	}
	if _, err := os.Stat(last.Old); err == nil {
		t.Error("the target was moved aside")
	}
}

// A control plane restarted with a recovery under way carries on with it.
func TestARestartedControlPlaneCarriesOnARecovery(t *testing.T) {
	e := newEnv(t)
	state := t.TempDir()
	seq, code, original := e.attacked(state)
	op, _ := AddOperator(e.dir, "alice")
	_, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: op, Approve: true})
	must(t, err)
	e.open()
	e.runAgentWith(state, "")
	e.waitFor("the cutover", func() bool { return e.step() == entry.StepCutOver })
	if b, _ := os.ReadFile(filepath.Join(e.tree, "notes.txt")); !bytes.Equal(b, original) {
		t.Error("notes.txt is not as it was")
	}
}

// What an agent says is checked: another host's agent reads none of the chunks;
// a clean room that does not read back as the tree, or a tree the analyzer does
// not judge clean, fails the recovery.
func TestAClaimedCleanRoomIsChecked(t *testing.T) {
	for _, c := range []string{"another host", "not the tree", "a canary missing"} {
		t.Run(c, func(t *testing.T) {
			e := newEnv(t)
			seq, code, _ := e.attacked(t.TempDir())
			op, _ := AddOperator(e.dir, "alice")
			_, err := e.srv.Decide(ctx, Decision{Asset: "docs", Plan: seq, Code: code, Token: op, Approve: true})
			must(t, err)
			rec := e.recoveries()[0]
			task := e.srv.claim("laptop")[0]
			switch c {
			case "another host":
				other, _ := AddHost(e.dir, "desktop")
				e.srv.reload(ctx)
				path := strings.NewReplacer("{id}", rec.ID, "{hash}", rec.Tree.String()).Replace(agentapi.ChunkPath)
				if r := e.do("GET", path, other, nil); r.StatusCode != 404 {
					t.Errorf("another host's agent: %d", r.StatusCode)
				}
				return
			case "not the tree":
				r := e.do("POST", agentapi.DonePath, e.token, agentapi.Done{Task: task.ID, Asset: "docs", Restored: &agentapi.Restored{Tree: chunk.Sum([]byte("other")), Files: 1}})
				if r.StatusCode != 204 {
					t.Fatalf("%d", r.StatusCode)
				}
			case "a canary missing":
				var cn entry.Canary
				must(t, e.records(ledger.KindCanary)[0].Decode(&cn))
				e.srv.mu.Lock()
				rv := e.srv.assets["docs"].recovery
				var kept []manifest.Entry
				for _, en := range rv.tree.Entries {
					if en.Path != cn.Canaries[0].Path {
						kept = append(kept, en)
					}
				}
				rv.tree.Entries = kept
				e.srv.mu.Unlock()
				r := e.do("POST", agentapi.DonePath, e.token, agentapi.Done{Task: task.ID, Asset: "docs", Restored: &agentapi.Restored{Tree: rec.Tree, Files: 1}})
				if r.StatusCode != 204 {
					t.Fatalf("%d", r.StatusCode)
				}
			}
			if e.step() != entry.StepFailed {
				t.Fatalf("%q: %+v", e.step(), e.recoveries())
			}
			if tasks := e.srv.claim("laptop"); len(tasks) != 0 && tasks[0].Kind != agentapi.KindSnapshot {
				t.Errorf("a failed recovery goes on: %+v", tasks)
			}
		})
	}
}
