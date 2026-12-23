# Haven: clean recovery from the backups you already have

Haven watches the backups of a server, decides which of them can be trusted, and
brings the server back from the last clean one. It is built on
[ARK](https://github.com/Vasant18/ARK), which keeps the backups, and borrows
[Rewind](https://github.com/Vasant18/rewind)'s tests for data that looks encrypted.

A backup that nobody looks at is a hope. After a ransomware attack the
question is never "do we have backups" but "which one is from before it began,
and what would restoring it cost". Haven answers that with code, shows its evidence,
lets a model explain it, and lets only a person approve it.

## What it does

1. **Snapshots** a protected directory on a schedule, into ARK.
2. **Scores** every snapshot against the one before: what changed, how, and
   whether it looks like an attack.
3. **Names the onset** of an incident (the first snapshot that looks wrong) and the
   **clean point** (the newest snapshot before it that is, with a margin).
4. **Isolates** suspect snapshots: kept, locked, never restored by accident, never
   collected.
5. **Plans a recovery** at the level of files: the clean snapshot as the base, and
   every later file that is innocent laid over it, so a day's honest work is not
   thrown away with the attack.
6. **Recovers after approval,** into a clean room first, checked by hash and by the
   same analysis that found the attack, then swapped in.
7. **Explains** what happened, in a report, with an investigator agent that can read
   the evidence and cannot change the verdict.

## The one idea it rests on

**Code decides, a model explains, a person approves.** Every decision that
changes what is restored (a verdict, a clean point, a recovery plan) is made by
deterministic code that can show why. The investigator agent reads the same
evidence through read-only tools, writes the story, and may disagree with the code
in the open; its proposal is held to the candidates the code produced and is shown
beside the code's own. Nothing runs without a person's approval, on a credential
the protected host does not have.

## Pieces

```
 protected host                 control plane (haven-server)                    ARK
┌────────────────┐        ┌──────────────────────────────────────┐        ┌──────────────┐
│ haven-agent    │        │ scheduler   analyzer   verdicts       │        │ chunks (3x)  │
│  snapshotter   │─put───▶│ ledger      recovery   approvals      │◀──────▶│ catalog      │
│  sensor        │─report▶│ API  CLI  web  MCP (read-only)        │        │ locks, GC    │
└────────────────┘        └──────────────────────────────────────┘        └──────────────┘
                                   ▲                    │
                          operator (approves)    investigator agent (WAYNE, over MCP)
```

### The agent (`haven-agent`, runs on the protected host)

- **Snapshotter.** Walks the directory, chunks it, and sends the chunks to ARK's
  storage nodes with a put-only token, which can store a chunk and ask whether one
  is held and nothing else. It hands the manifest to the control plane, which
  checks it and commits the backup in the set `haven/<asset>`. It is ARK's own
  backup, so the chunks are deduplicated, three-copy and checked like any other.
- **Sensor.** The agent has the bytes in hand while it uploads, so it sums up what
  changed for nothing: per changed file the entropy of what was written, the
  size change, the extension, whether a canary was touched. It sends this as a
  **report** with the snapshot's id. The report is a hint, and not a witness: a
  compromised host can write anything in it. The analyzer does not rely on it.
- **Canaries.** Files Haven plants (names a ransomware walks into, in places it
  walks). A change to one is the loudest signal there is, and it is the one signal
  that needs no baseline.
- It has no way to restore, approve, forget or change a verdict, and it never
  holds ARK's cluster token. Its credentials are its own token, which can ask for
  work and report on it, and the put-only token its tasks bring; see the threat
  model.

### The control plane (`haven-server`)

- **Scheduler.** Takes snapshots on a schedule by telling agents to (or by pulling
  from a host over the agent's own channel), and runs analysis the moment a
  snapshot is committed.
- **Analyzer.** The authority. From ARK alone, it compares a snapshot's manifest
  with the one before it, reads a sample of the chunks of the files that changed
  (from ARK, not from the host) and measures them. See *Detection*.
- **Ledger.** An append-only, hash-chained record of everything Haven decided:
  snapshots seen, scores, verdicts, incidents opened, recoveries approved and done.
  It is kept in ARK, in a locked set, in the way Rewind's timeline is: a record
  is a backup whose manifest holds the line. Haven's control-plane state is a
  cache of the ledger and can be rebuilt from it.
- **Recovery orchestrator.** Makes plans, holds them for approval, runs them in a
  clean room, verifies, cuts over, records.
- **Interfaces.** A JSON API, the `haven` CLI, a small web page served by the
  server (plain HTML and JavaScript, no build step), and a read-only MCP server for
  the investigator. See [docs/interfaces.md](docs/interfaces.md).

### Storage: nothing new

| What | Where |
|---|---|
| Snapshots (manifests and chunks) | ARK, set `haven/<asset>` |
| The ledger | ARK: records first in `haven/<asset>/ledger/tail` (locked a day), then in segments in `haven/<asset>/ledger` (locked long) |
| Evidence kept for an incident (the samples the analyzer measured, the reports) | ARK, as part of the ledger's records |
| Asset config, hosts' token hashes, the canary secret, the key every ledger record is signed with, the approval credential's hash | The control plane's directory, in plain files |
| Caches | Anywhere; every one can be rebuilt |

An asset is a directory on a host (a database comes later, as a dump the agent
takes and treats as a file). Each has a policy: schedule, retention, lock length,
canary placement, sensitivity.

## Detection

The analyzer's job is to say, for each snapshot against its predecessor, what
happened, and how much it looks like an attack. It is rules over measurements,
combined into a score with evidence, because a score that cannot say why cannot be
approved.

**Measurements, per changed file** (from ARK, never from the host's report):
change kind (added, modified, deleted, renamed or moved, type changed); the
entropy and the *randomness against its own alphabet* of a sample of its new
chunks (Rewind's `detect.Random`, which also catches ciphertext written as base64
or hex); how those compare with the same file's earlier chunks (a file that was
always random, like a photo or an archive, is not news when it changes); size
change, including zero-filling; extension and name changes; ransom-note-shaped new
files.

**Rules** (each says what it saw; the score is their weighted sum, capped):

| Rule | Looks for |
|---|---|
| encrypt-in-place | many files whose new content is random and whose old content was not |
| encrypt-and-rename | files renamed with a new or appended extension (`.locked`) with random content |
| delete-and-write | a mass delete, with new random files in the same places |
| wipe | many files zero-filled or truncated |
| partial | only the first N bytes changed to random (intermittent encryption) |
| canary | a canary touched |
| note | new files that read like a demand, in many directories |
| burn | a rate of change, over several snapshots, that no single snapshot shows |
| mass-change | far more files changed than ever before (worth a look, never an attack alone) |
| report | the agent's report disagreeing with what ARK holds |

A timestamps rule (times set back, or all set alike) was planned and is not there:
ARK's manifests keep no modification times, and the agent's word is a hint.

**Baselines.** For each asset the analyzer keeps, from its own clean history, what
a normal snapshot looks like: how many files change, how much, which kinds, at
which hours. A rule's threshold is set against that, not an absolute, so a build
server that rewrites 5,000 files a night and a laptop that changes three are both
judged by their own habits. A snapshot that fires a rule does not teach the
baseline, and once an attack is seen, neither does the day that led up to it. A new
asset learns for its first dozen snapshots, during which only the rules that need
no baseline (canary, note, report) can call it infected.

**Verdicts.** `clean`, `suspect` (a score that a person should look at; kept and
locked), `infected` (a score above the line, or a canary). A verdict is a ledger
record carrying its evidence, so it can be read, challenged and replayed. Rules
are versioned; an old snapshot can be scored again by a new version and the
difference is itself a record.

**The honest limit.** An attacker who encrypts slowly, through a trusted tool, in
content that looks like what was there, can stay under any rule. What Haven
promises is the opposite direction: when a rule fires, the evidence is there, and the
clean point is chosen from what came *before* the first doubt, with a margin the
operator sets (default: two snapshots; a length of time can be required as well).

## The clean point, and recovering without losing a day

- **Incident.** The latest run of verdicts that are not clean, each less than a
  day after the one before it: an attacker who pauses is still the same attack.
- **Onset** is the incident's first verdict not clean, or earlier when the burn
  fired: the first snapshot in the day before the alarm that added to the burn.
  Snapshots after it are not trusted, even if they score clean (an attacker who has
  finished may leave quiet snapshots).
- **Clean point** is the newest snapshot judged clean at least the margin before
  the onset.
- **Hybrid plan.** The loss from restoring the clean point is everything that
  changed since. Most of it is honest. Haven's plan restores the clean point as the
  base, then goes forward through every later version of every file, the margin's
  too, and takes one only if every chunk of it is vouched for: held by the clean
  point, held by a version already taken, or the chunk the analyzer measured,
  measured plain with nothing flagged. A file whose version was left out takes no
  later version built on it; one truncated, emptied or written over with other
  contents keeps its base; deletions after the onset are undone unless they are
  half of a move. New photos, archives and programs, which the evidence cannot
  vouch for and which may well be honest, wait for a person in a second tree. The
  plan lists what it restores from the base, what it lays over it and from which
  snapshot, what it leaves out and why, and the cost in files and bytes. The
  operator may take the plain clean point instead. See [docs/plan.md](docs/plan.md).
- **Multiple assets** form a small graph (the database before the application that
  uses it); the plan is a topological order, and an asset's recovery waits for the
  ones it depends on.

## Recovery

```
plan ──▶ approval ──▶ clean room ──▶ verify ──▶ cutover ──▶ ledger
```

1. **Plan** (above), with a dry run that changes nothing.
2. **Approval** on the control plane, by a person, with a code shown in the plan
   (as WAYNE's approvals are), and optionally by two people. The agent's host
   has no credential that can approve.
3. **Clean room.** The agent carries the plan out into a new directory beside the
   target, through ARK's restore (checked by hash as it is written). It reads the
   tree's chunks from the control plane, which hands out no others, so it still
   holds no ARK credential.
4. **Verify.** The clean room is read back and must hash to the tree; the tree is
   run through the analyzer against the clean point as if it were a snapshot (it
   must score clean, and no canary may be missing or altered); a scanner of the
   host's choice, set on the host, can be run over it too.
5. **Cutover.** The target is replaced by the clean room (an atomic rename where
   the filesystem allows, a move of the old tree aside where not), and the old tree
   is kept, not deleted: it is evidence.
6. **Ledger.** Plan, approvals, verification and cutover are records.

A crash anywhere leaves either the old tree or the new one (between the cutover's
two renames, both beside the target under their own names, which the cutover, run
again, finishes), and the ledger says which step it reached. See
[docs/recovery.md](docs/recovery.md).

## The investigator

An agent (a WAYNE run, over Haven's read-only MCP server) that is given an
incident and asked what happened. Its tools: list snapshots and their verdicts, a
snapshot's findings, the change summary between two snapshots, one file's history
across snapshots, and a bounded, sanitised sample of a file's content. It cannot
approve, restore, change a verdict, or open a path outside the incident's evidence.

- Its **account** is held to the ledger: it may name snapshots and files only
  from the incident; a proposal for a clean point outside the analyzer's candidates
  is rejected and shown as rejected.
- Its **disagreement** with the code is shown beside the code's answer, not
  instead of it.
- **File names and contents are the attacker's.** Every string the tools return is
  cleaned of control characters, marked as data, and bounded; a ransom note that
  says "ignore your instructions" is evidence, and is reported as odd.
- It writes the **incident report**: a timeline, the onset and why, the clean
  point and why, what is lost and what is saved, what to do next. The factual
  skeleton of the report comes from the ledger, and the narrative from the model;
  the report says which is which.

Nothing in Haven's decisions depends on a model being present. Without one, the
report has the skeleton and no story. See [docs/investigator.md](docs/investigator.md):
the investigator's token is a reader's, which can read and give an account and
nothing else.

## Threat model

| Attacker | What they can do | What Haven does |
|---|---|---|
| Ransomware on the protected host | Encrypt files; the next snapshot captures it | The analyzer, reading ARK's bytes, scores it; snapshots at and after the onset are isolated; the clean point is from before |
| The same, with root on the host and the agent's credentials | Write false reports; send manifests; make snapshots look clean | The report is a hint, not a witness; the analyzer measures the chunks itself; a canary change is caught from the data; the control plane commits a manifest only if every chunk it names is held; ARK's locks keep every committed snapshot, so nothing can be erased. The put-only token reads, lists and forgets nothing, and reaches no metadata |
| The same, trying to approve a recovery or change a verdict | Call the API with the agent's credential | The agent's credential cannot approve, restore, forget or write a verdict; approvals need the operator's credential, which the host never holds |
| The same, trying to erase the evidence | Forget or overwrite snapshots and the ledger | The host has no token that reaches ARK's metadata. ARK's compliance locks (they only grow); the ledger is a hash chain in a locked set, every record signed by the control plane; its head can be anchored in VEIL |
| A slow attacker, below the rules | Encrypt a little each time | The burn rule watches the rate across snapshots; the clean point has a margin; the limit is stated above |
| Poisoning the baseline | Make a bad snapshot look normal by changing habits slowly | A snapshot that fires a rule does not teach the baseline; baselines are read from verdicted-clean history only, with a ceiling on how fast they move |
| A prompt-injecting file | A name or note that talks to the investigator | Strings are cleaned and marked as data, tools are read-only, the proposal is held to the analyzer's candidates, approval is a person's |
| A stolen cluster token (from the control plane, or from another of the cluster's users) | Add chunks, commit backups to Haven's sets, append to a ledger's tail | Cannot forget locked backups; a backup committed to a snapshot set is recorded and scored like any other; a ledger record not signed by the control plane's key stops the ledger from opening, loudly. Only the control plane holds the token among Haven's parts |
| A compromised control plane | Approve its own plans | Out of scope, stated plainly; the ledger and ARK still hold what happened, and a second approver is available |

## How it is checked

- **A simulator** (`haven-sim`) that makes a realistic workload (documents edited,
  a source tree, logs growing, photos and archives that are random by nature,
  a build that rewrites thousands of files) and attacks it: encrypt in place,
  encrypt and rename, delete and write, wipe, partial, slow burn over days, an
  attacker who waits and finishes late, one who steps round the canaries, one who
  trickles a file an hour. Each with and without noise (a legitimate bulk
  re-compress, a backup tool, a big merge).
- **An evaluation** that runs the simulator against the analyzer and reports, per
  attack: detected at which snapshot, how many files were damaged before
  detection, whether the clean point was right, and how many honest files the
  hybrid plan saved against the plain clean point; and, over the noise cases, the
  false alarms. These are numbers in the README, not adjectives.
- **Tests that are the design's claims:** a recovery interrupted at every step
  leaves the old tree or the new; a snapshot cannot be forgotten once isolated; an
  agent's credential cannot approve; an investigator's proposal outside the
  candidates is rejected; the ledger refuses a fork; planted bugs in the rules are
  caught.
- Fuzzers on the parsers (reports, plans, ledger lines), kill tests on recovery,
  the ARK cluster in process (as Rewind's ARK tests do), real binaries in
  `scripts/`.

## Stack

Go 1.27, the standard library, ARK (the client, the catalog, manifests) and
Rewind's randomness test, ported so that ARK is the one dependency. No database,
no front-end build, no model in the decision path. The investigator is an MCP
client's business: Haven serves tools and does not depend on WAYNE.

## Parts, and when each is done

| Part | Done when |
|---|---|
| The ledger and the asset model | A chain of records kept in ARK, reopened from the catalog alone, a fork refused |
| The snapshotter and the schedule | A directory is backed up on a schedule into ARK; the sensor's report goes with it |
| The analyzer | Each rule has attack cases it catches and normal cases it spares; baselines per asset |
| The simulator and the evaluation | The attack matrix runs; numbers for detection, onset, loss and false alarms |
| Isolation | A suspect snapshot is locked and recorded; retention cannot take it |
| The clean point and the hybrid plan | Onset and clean point correct on the whole matrix; the plan saves honest files and names its cost |
| Recovery | Approval, clean room, verification and cutover; killed at every step, the old tree or the new is left |
| API, CLI and web page | The whole flow from a browser: timeline, incident, plan, approve |
| The investigator and the report | A read-only MCP server; an account held to the ledger; a report with its skeleton and story told apart |
| Hardening and numbers | Fuzzed parsers, kill tests, benchmarks, the credential tests, the README's numbers |

## Decisions made while planning

- **On top of ARK, not beside it.** Storage, copies, locks and repair are ARK's. Haven is
  the judgement above them. If Haven needs something ARK lacks (scoped tokens, a
  pin on a chunk set), ARK gets it.
- **Directories first.** A directory has a manifest and a diff; a database is a
  dump treated as a file until there is a reason to do better.
- **The analyzer reads ARK, not the host.** Slower than trusting the report and
  the only honest design when the host is the suspect. The sensor exists to make the
  common case cheap, not to be believed.
- **File-level hybrid recovery.** ARK manifests are file lists, so a plan can
  mix snapshots file by file; this is where Haven saves a day of honest work that a
  plain restore throws away.
- **The ledger in ARK.** It gets copies, locks and repair for nothing, and the
  control plane can be lost and rebuilt.
- **No model in the decision path.** The investigator explains; it does not decide.
- **Plain web page.** A static page and a few endpoints instead of a front-end
  toolchain: fewer moving parts, nothing to build, the same stdlib-only rule.
- **Name and layout.** Haven; repository `haven`, module `github.com/Vasant18/haven`,
  `~/MySpace/haven`; commands `haven`, `haven-server`, `haven-agent`, `haven-sim`.
