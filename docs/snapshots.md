# Snapshots and the schedule

A protected directory is backed up into ARK on a schedule. The control plane says
when, the agent on the host does it, and the control plane records what ARK's
catalog shows was committed. This part is the agent, the sensor that rides along
with it, the canaries, and the control plane's side of the conversation.

```
haven-agent                      haven-server                         ARK
   │  GET /v1/agent/work  ─────────▶  a snapshot due? open an upload session ─▶ metadata
   │  ◀─────────────────────────────  task: the asset, canaries, nodes, put-only token
   │  plant canaries, walk, chunk, PUT/HEAD chunks (put-only) ────────▶ storage nodes
   │  POST /v1/agent/done ─────────▶  manifest's chunks held? commit it ─▶ haven/<asset>
   │       (manifest + report)        record: snapshot, report, canaries ─▶ ledger
```

## The agent

`haven-agent` asks for work with a long poll, takes the snapshots it is given, and
says what it did. Its token comes from `haven-server host add` and lets it do
exactly two things: ask for its own host's work, and report on it. It cannot
approve, restore, forget or judge, and it can only report on assets registered to
its host.

**It holds no ARK token of its own.** ARK has one cluster token, and whoever holds
it can commit to any set, change keep rules, add nodes, and read every backup. A
host that may be the attacker's should hold none of that. So:

- ARK's storage nodes take **put-only tokens** (`ARK_PUT_TOKENS`): a holder may
  `PUT` a chunk and `HEAD` one, to ask whether it is held, and nothing else. It
  cannot read a chunk, list a node, or reach the metadata.
- The control plane opens the **upload session** when it hands the task out, and
  the task brings the live storage nodes and the put-only token.
- The agent sends the chunks with that token, and sends the **manifest back** in
  its report, without committing anything.
- The control plane checks that the manifest hashes to the snapshot the agent
  names. It checks that the cluster holds every chunk the manifest names, apart
  from those of the newest snapshot still in the catalog, which collection keeps.
  Then it **commits the backup itself**, in the session it opened.
- A manifest that names a chunk the cluster does not hold is not committed. That
  is either a sweep of ARK's collection since the task went out, which takes
  chunks no backup names yet, or an agent that lies. The ledger gets a note
  (`chunks missing`) and the snapshot is taken again. An upload that a sweep
  overlapped (ARK refuses the commit) is taken again the same way.

The control plane is then the only one of Haven's parts that holds the cluster
token.

### Taking a snapshot

1. **Canaries first**, if the task brings any (below).
2. **Walk** the directory through an `os.Root`, so a directory swapped for a link
   in the middle of a walk cannot take the snapshot outside the tree. Links,
   sockets and devices are skipped and listed. Excluded paths are not entered. The
   agent's own directory is left out if it lies inside the asset, and an asset
   inside the agent's directory is refused.
3. **The stat cache.** A file whose size, mode, modification time, change time,
   inode and device are as they were is not read again: its chunks from the last
   snapshot are used. The change time is the one a program cannot set back, so
   ransomware that rewrites a file to the same size and puts the modification time
   back is still read. Before any cached chunk is used, the cluster is asked
   whether it still holds it, and a file with a chunk gone is read again. Every
   24th snapshot (`-full-every`) reads every file regardless. The cache lives in
   the agent's directory. A cache that is missing, broken, of another asset or
   path, or that names a path outside the tree is thrown away, and everything is
   read.
4. **Upload**, eight chunks at a time, each sent once and only if the cluster does
   not have it, inside the session the control plane opened.
5. **Hand back** the manifest. The stat cache is saved only once the control plane
   says it has committed the snapshot: a snapshot not committed must not let the
   next one take its chunks for stored.

An unchanged tree makes the same manifest, so the same backup. ARK does not list
it twice; it locks it afresh from now.

**ARK's limit.** A backup's file list is one chunk of at most 4 MiB, about 15,000
to 20,000 files. A larger tree is refused with a message that says so.

### The sensor's report

The agent has every changed file's bytes in hand while it uploads, so it sums them
up for nothing. A report looks like this (shortened):

```json
{"asset":"docs","host":"laptop","snapshot":"…","files":7,"bytes":36813,
 "added":1,"modified":1,"deleted":0,"renamed":0,"became_random":0,
 "changes":[{"path":"notes.txt","kind":"modified","size":7330,"old_size":7288,"entropy":4.21},…]}
```

For each file that changed: added, modified, deleted, or renamed. A file added with
exactly the contents of one deleted was moved, with the old path given. The
report also gives the size before and after, and the entropy and randomness of the
first 64 KiB of the new contents, against the old ones. Randomness is Rewind's
test, which measures a sample against its own alphabet, so ciphertext written as
base64 or hex counts as random too (`measure`). `became_random` counts files that
were not random and now are. A report lists up to 2,000 changes and counts the
rest. The first snapshot, with nothing to compare, says so and counts nothing.

**A hint, not a witness.** A host that is compromised can write anything in its
report. The control plane keeps it whole as evidence beside the snapshot, and the
analyzer measures the snapshot from ARK itself.

## Canaries

Files planted to be walked into. Their names sort early in a directory listing,
which is the order many ransomware walks go in: `!budget-final.csv`,
`_payroll-q4.xml`, `0-audit-signed.log`. Their contents are a few kilobytes of plain
text in the shape the extension suggests: rows of dates, references and amounts,
records, minutes. That is low in entropy, and it turns random the moment it is
encrypted.

- **Made by the control plane**, from a secret of its own (`canary.key`) and the
  asset's name: the same asset always gets the same canaries, and the host has no
  say in what they contain.
- **Planted by the agent**, the first time, in the directory and the directories
  just below it (not hidden, not excluded), round in turn. A file of the same name
  that is somebody's own is never overwritten.
- **Found by the control plane** in the snapshot's manifest, by name and by the
  hash of the contents. A canary is far below ARK's smallest chunk, so its
  contents are one chunk whose name is their hash. Where the canaries are is
  recorded from that (`canary` in the ledger), not from the agent's report. Until
  they are found, every task brings them again.

A canary that changes, moves or goes is the loudest signal there is, and the one
that needs no baseline. Telling it is the analyzer's job.

## The control plane's side

`haven-server` keeps, per asset, what its ledger says: the snapshots recorded, when
the last one was, whether the canaries are planted. All of it is read back from the
ledger when it starts.

- **When a snapshot is due**: `every` after the last snapshot recorded or report
  kept (both dated by the control plane's clock), with at most one task out per
  asset. While an agent is at a task it says so every 20 seconds; a task its
  agent has fallen silent on for two minutes (it crashed, or its host did) is
  handed out again. A second agent run by mistake for the same host cannot take a
  task from one still at it. After a failure, the next try waits a minute.
- **The catalog decides.** Every `poll` (5 s), the control plane reads each asset's
  set in ARK's catalog and records every backup it has not recorded yet, whoever
  committed it, as a `snapshot` record with the catalog's time, file count and
  size.
- **A report** is taken only if it is for a task handed to that host, for a
  snapshot that is in that asset's set in the catalog, with the same asset, host
  and snapshot inside it, and with no field the control plane does not know. It is
  kept as a `report` record that sums it up, with the whole report as evidence
  (`report.json`). A snapshot that is the same tree as the last one, with nothing
  changed or planted, adds nothing to the ledger: the schedule moves on and the
  ledger does not grow by a record an hour for an idle directory.
- **A failure** an agent reports is kept as a `note` (`snapshot failed`, with the
  agent's message cut to 500 bytes and cleaned of control characters).
- **The asset's policy** goes to ARK: the snapshot set's lock and keep rules, and
  the ledger's lock. A lock is never asked to shrink, since ARK refuses that, and
  what was kept under the longer lock stays kept. A changed asset is recorded as a
  new `asset` record.

The control plane's directory:

| File | What |
|---|---|
| `assets/<name>.json` | the registry |
| `hosts.json` | each host's name and the SHA-256 of its token |
| `canary.key` | the canary secret |
| `ledger.key`, `ledger.pub` | the Ed25519 key every ledger record is signed with, and its public half |

```
haven-server init -dir cp
haven-server host add -dir cp laptop          # prints the agent's token, once
haven-server asset put -dir cp docs.json
haven-server run -dir cp                       # ARK_META, ARK_TOKEN, and ARK_PUT_TOKEN for the agents
HAVEN_TOKEN=… haven-agent -host laptop -state /var/lib/haven-agent   # nothing of ARK's
haven-server ledger -dir cp -verify docs       # the ledger, read from ARK, changing nothing
```

## The ledger in ARK, revisited

ARK's catalog holds at most 30,000 backups, for everything. One locked backup per
ledger record, kept three years, would fill it. The ledger is therefore kept in two
sets (see [the ledger](ledger.md)):

- a record is committed at once as a backup of its own in `haven/<asset>/ledger/tail`,
  locked for a day;
- every 64 records, or within an hour of the oldest, the records not yet in a
  segment are written as one backup of `haven/<asset>/ledger`, a segment, locked
  for the ledger's lock. A segment lists the same chunks as the tail, so nothing is
  uploaded twice;
- tail backups that a segment covers are forgotten once their day is up.

A ledger then takes about a day of records and a few segments a year from the
catalog. A tail record forgotten before a segment held it (only someone with the
cluster token can do that) leaves a gap, and the ledger refuses to open.

## How it was checked

- `snapshot`, against an ARK cluster in the test process: a snapshot restores to the
  same tree; an unchanged tree is not read again and makes the same backup; every
  so many snapshots read everything; the report names an edit, an encryption
  (`became_random`), an addition, a deletion and a move; a file rewritten to the
  same size with its modification time put back is still read; a chunk the cluster
  lost is sent again; exclusions, links, a directory swapped for a link to outside,
  and the agent's own directory; canaries planted and found in the snapshot; a
  cache that is lost, broken, foreign or naming a path outside the tree.
- `canary`: the same canaries each time, different for another asset or secret,
  none random to begin with; planted round the directories, idempotent, never over
  someone's file; found by name and contents only.
- `server`, with a real agent against it and a clock the test moves: the first
  snapshot at once, with its canaries; nothing before the next is due; the next
  recorded with its changes; an unchanged one adding nothing; a task that holds the
  put-only token and never the cluster's; an agent held to its own host's assets,
  its tasks and the catalog (nine refusals, among them a manifest that is not the
  snapshot's and one naming a chunk nobody stored, which commit nothing); an upload
  a sweep overlapped, taken again; a backup committed
  without the agent recorded from the catalog; a restarted control plane carrying
  on without repeating anything; a failure recorded and retried after the wait; the
  asset's policy in ARK, a lock never shortened.
- `ledger`: segments take over from the tail and read the same alone; a segment is
  due by age as well as count, and the age survives a restart; a tail record
  forgotten too soon stops the ledger; a ledger opened to be read changes nothing.
- ARK's node: a put-only token stores and asks, and reads, lists and learns
  nothing else.
- `scripts/schedule.sh`, with the real binaries, the agent run with no ARK
  variable at all, and the put-only token refused a read (403).
- All of it under the race detector, and planted bugs: each check, removed in turn,
  makes a test fail.
