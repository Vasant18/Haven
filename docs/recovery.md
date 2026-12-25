# Recovery

A plan restores nothing. Recovery is what happens after a person approves one:

```
plan ──▶ approval ──▶ clean room ──▶ verify ──▶ cutover ──▶ the next snapshot
```

Each step is a record in the asset's ledger, so the ledger always says how far a
recovery got, and a control plane restarted in the middle of one carries on from
there.

## Approval

A plan is approved with `Server.Decide`, by a person: an **operator**, made with
`haven-server operator add NAME`, whose token is shown once and kept as a hash in
`operators.json`. Hosts' tokens are kept apart from them and approve nothing.

Approving takes the plan's **code**, eight characters from the hash of the plan's
record. It is no credential (the operator's token is); it shows the person read
this plan and not another, as WAYNE's approvals do. A person approves either the
plan's tree or the tree with the files waiting for review taken too.

A plan can be decided on only while:

- it is the asset's latest plan, and no snapshot has been recorded since it was
  made: what it would restore over is what it was made from;
- its incident is open, and no recovery is under way (an incident can also be
  [dismissed](operate.md#a-false-alarm) as a false alarm, which is refused while a
  recovery is under way and after its cutover);
- nobody has refused it. One refusal ends a plan; another must be made.

The asset's policy says how many people must approve (`approvals`, one by
default, up to five). Each person counts once, and approvals of the two trees do
not add up. When there are enough, the recovery is recorded as `approved`, with
its id, the tree, and the three directories it uses: the target (the asset's
directory), the clean room beside it (`.NAME.haven-room-ID`) and where the old
tree is kept (`.NAME.haven-old-ID`). While a recovery is under way, no snapshots
are taken of the asset.

## The clean room

The agent is given the clean room to write. It still holds no ARK credential of
any kind. It reads the tree's chunks from the control plane, which hands out the
tree's manifest and its chunks to that host's agent only, only while the clean
room is due, and no chunk that is not in the tree.

The agent writes the tree through ARK's own restore (every chunk checked against
its hash as it is read, every file's size as it is written, nothing written
outside the clean room, directory modes set last), into a clean room made anew:
one an earlier try left is removed first. It then **reads the clean room back**:
every file cut into chunks again and hashed, with its mode, and every directory
with its mode, into a manifest, whose hash must be the tree's.

If the host has a scanner of its own (`haven-agent -scanner PROGRAM`), the agent
runs it over the clean room with its path as the one argument. It must exit 0.
The scanner is the host's choice, set on the host. The control plane cannot name
a program for the host to run.

## Verification

The control plane records the clean room `verified` only if:

- the agent read it back as the tree;
- the host's scanner, if there is one, passed it;
- the analyzer, comparing the tree with the clean point exactly as it would
  compare a snapshot with the one before, judges it **clean**, canaries and all. A
  canary missing or changed is infected, as it always is.

Otherwise the recovery is recorded `failed`, with why, and ends. The target is
left as it was, and another plan must be made. The analyzer's measurements of the
tree are kept as the record's evidence.

## Cutover

The agent moves the target aside, to where the old tree is kept, and puts the
clean room in its place: two renames in the same directory. The old tree is not
deleted. It is evidence, and it holds whatever the asset's exclusions kept out of
the snapshots (build output and caches), which the restored tree does not.

A crash leaves either the old tree at the target or the new one. Between the two
renames, the target is briefly not there, and both trees are beside it under
names that say which is which. The cutover, done again, finishes it, and done
once more, does nothing. So the control plane can hand it out again after a crash
on either side.

Once the agent says it is done, the recovery is recorded `cut-over`, the
incident is closed as `recovered`, the snapshots it held are given the asset's
evidence lock (a year by default, [isolation.md](isolation.md)), and a snapshot is
due at once. That snapshot is judged
against the tree the recovery restored, not the attacked snapshot before it, and
from then on the asset is snapshotted and judged as before. A plan for the
incident recovered from is refused.

## What it does not do

- **It does not clean the host.** A clean room is only as clean as the host it is
  written on. The agent reads it back and the scanner runs on the host, so a host
  still in an attacker's hands can lie about both. Only the analyzer's judgement
  of the tree is the control plane's own. Recovering onto a host that is still
  compromised is something no verification can fix: rebuild the host first.
- **Ownership is not restored**, only modes: ARK's manifests do not keep owners.
  The tree takes its modes from the clean point, not from after it (see the plan).
- **The swap is not atomic.** On filesystems and systems that can exchange two
  directories in one call, the moment without a target could be closed; Haven
  uses two renames everywhere, and says so.

## How it was checked

- In the control plane, with an ARK cluster and a real agent: a plan approved
  with the right code by an operator, then written, read back, judged clean and cut
  over. At the cutover the incident closes as `recovered`, and the snapshots it
  held get the evidence lock, once. Notes the attack encrypted are as they were,
  minutes written during the attack are kept, the old tree is beside the target with the ciphertext in it,
  the incident is closed, and the next snapshot is judged clean against the
  restored tree. Also checked: a host's token, a wrong code, a stale plan, one
  person approving twice, too few approvals and a refusal are each refused; a
  scanner that fails leaves the target untouched; a control plane restarted after
  approval carries on.
- What an agent says is checked: another host's agent gets none of the chunks; a
  chunk outside the tree is refused; a clean room claimed that does not read back
  as the tree fails, and so does a tree with a canary missing.
- In the agent's half: a clean room is the tree, modes and read-only directories
  too; one cut short is written again; a chunk that is not what was asked for is
  refused; reading back finds a changed file, an added file, a symlink and a
  directory's mode; a cutover crashed between its renames is finished by the next,
  and the one after that does nothing.
- Planted bugs: each check above turned off in turn, and a test failed for each.
