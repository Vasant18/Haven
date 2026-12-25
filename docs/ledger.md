# The ledger and the asset model

Everything Haven decides is written down before it acts on it, in a ledger that
neither Haven nor an attacker can quietly rewrite. This part is that ledger, and
the model of what is protected.

## Assets

An **asset** is a directory on a host: a name, the agent (host) that protects it, an
absolute path, and a policy.

```json
{
  "name": "docs",
  "host": "laptop",
  "path": "/home/v/docs",
  "policy": {
    "every": "1h0m0s",
    "lock": "720h0m0s",
    "keep_last": 336, "keep_daily": 60, "keep_weekly": 52,
    "isolation_hold": "336h0m0s",
    "evidence_lock": "8760h0m0s",
    "ledger_lock": "26280h0m0s",
    "margin": { "snapshots": 2 },
    "canaries": 8,
    "sensitivity": "normal",
    "exclude": ["node_modules", "*.tmp"]
  },
  "depends_on": ["db"]
}
```

| Field | What it does |
|---|---|
| `every` | time between snapshots, at least a minute |
| `lock` | every snapshot is locked for this long from its commit; at least `every` |
| `keep_*` | the retention ARK applies once a lock has ended; with none set, everything is kept |
| `isolation_hold` | how long an incident's snapshots are held, renewed while it is open (a day to a year) |
| `evidence_lock` | how long the snapshots of an incident recovered from are kept; at least `isolation_hold` |
| `ledger_lock` | each ledger record's lock; at least `evidence_lock`, since it is the evidence |
| `margin` | how far before an incident's onset the clean point must be: so many snapshots, and if `time` is set, at least that long too |
| `canaries` | how many canary files the agent plants (1 to 64) |
| `sensitivity` | `low`, `normal` or `high`: how readily the detection rules fire against the asset's own baseline |
| `exclude` | slash-separated globs relative to the directory; a match excludes everything inside it too |
| `depends_on` | assets that are recovered before this one |

Unset fields get defaults (`asset.Defaults`): a snapshot an hour, a thirty-day lock,
two weeks of hourly snapshots and two months of daily ones, a fourteen-day isolation hold, a one-year evidence lock, a three-year ledger lock,
a margin of two snapshots, eight canaries. A retention rule that is asked for is the
only one: "keep the last 10" does not quietly gain a daily and a weekly rule.

Names (of assets, hosts and pieces of evidence) are 1 to 64 characters of `a-z`,
`0-9`, `.`, `-`, `_`, starting with a letter or digit, with no `..`. A name ends up
in ARK set names and paths, so it can never hold a slash.

**In ARK**, an asset has three sets:

| Set | Holds | Policy |
|---|---|---|
| `haven/<name>` | the snapshots | `lock` and the `keep_*` rules |
| `haven/<name>/ledger` | the ledger, in segments | `ledger_lock`, and nothing is ever let go |
| `haven/<name>/ledger/tail` | the ledger's newest records, until a segment holds them | a day |

**The registry** is the control plane's list of assets: one JSON file per asset in a
directory, each written to a temporary file and renamed into place, so a crash leaves
the old file or the new. Opening it checks every file as a new asset would be
checked: a file whose name does not match the asset in it, an unknown field, or a
dependency cycle stops it opening. Dependencies must exist, may not form a cycle,
and an asset another depends on cannot be removed. `Order` gives the recovery
order: every asset after the ones it depends on, ties broken by name.

## The ledger

One ledger per asset. A record is one line of JSON:

```json
{"seq":3,"prev":"5c1e…","at":"…","asset":"docs","kind":"verdict",
 "body":{"snapshot":"…","score":0.82,"verdict":"infected"},
 "evidence":[{"name":"sample.bin","hash":"9f2a…","size":5000}]}
```

- `seq` counts from 1, without a gap.
- `prev` is the SHA-256 of the line before (zero for the first), so each record
  vouches for everything before it.
- `at` is in UTC and never earlier than the record before. A clock that went back
  is clamped, not trusted.
- `kind` is one of `asset`, `snapshot`, `report`, `canary`, `verdict`, `incident`,
  `isolation`, `dismissal`, `plan`, `approval`, `recovery`, `note`. The body is a JSON object
  whose shape belongs to the part that writes that kind.
- `evidence` names, by hash and size, the blobs kept with the record: the samples
  the analyzer measured, an agent's report. Since the line names them by hash, the
  chain covers the evidence as well as the records. At most 32 pieces, each at most
  one ARK chunk (4 MiB).
- `sig` is the control plane's Ed25519 signature of the line without it, under a
  label of its own (`haven ledger record`). Every reader checks every record
  against the control plane's public key (`ledger.pub`). A record not signed, or
  signed by another key, stops the ledger from opening, however well it fits the
  chain. ARK's cluster token lets whoever holds it commit to any set, a ledger's
  tail included. The chain alone would take a record that names the right hash
  before it as genuine; the signature does not. A ledger opened with the public key
  alone can be read and not appended to.

**One spelling.** A line is accepted only in the form `encoding/json` writes for it:
no spaces, fields in order, lowercase hex, `Z` for UTC, no unknown fields, no
trailing bytes. `Parse` re-encodes every line it reads and refuses one that comes out
different. So a record has exactly one hash, and nobody can write "the same" record
in a way that hashes differently.

### Kept in ARK

A record is committed the moment it is appended, as a backup of its own in the
**tail**, the set `haven/<asset>/ledger/tail`, locked for a day. Every 64 records,
or within an hour of the oldest, the records not yet in one are written together as
a **segment**: one backup of `haven/<asset>/ledger`, locked for the ledger's lock.
A segment lists the same chunks as the tail's backups, so nothing is uploaded
twice. Tail backups a segment covers are forgotten once their day is up. ARK's
catalog holds at most 30,000 backups for everything, and one locked backup per
record would fill it; this way a ledger takes about a day of records and a few
segments a year.

Every backup's manifest lists:

```
r/000000000003            a record's line (one chunk, named by the record's hash)
e/000000000003/sample.bin each piece of its evidence
```

A tail backup holds one record, a segment a run of records with no gap. The
catalog shows the last record's number as the backup's file count. That gives a
second writer a way to see it is behind: before it commits record *n*, a writer
looks in both sets for a backup numbered *n* or more and stops with `ErrConflict`
if there is one. This is a look, not a lock. ARK has no lock to give, and two
writers that look at the same moment can both commit record *n*. That is a
**fork**, and every reader refuses it from then on.

Opening a ledger reads the two sets' manifests and nothing else. No local state is
needed, so the control plane can be lost and rebuilt. It checks:

- every backup is records and their own evidence: one record in the tail, a run
  with no gap in a segment, numbered in the catalog by its last record. A backup of
  anything else in the sets, evidence filed under a record the backup does not hold,
  or a path in another spelling is refused;
- one line per place: the same line kept twice (a retried commit) is fine, two
  different lines are a fork;
- no gaps, and each record names the hash of the one before;
- the evidence kept with each record is exactly what the record names, by name and
  hash.

Evidence is read lazily: `Evidence(seq, name)` fetches one piece and checks it
against the record's hash and size. `Verify` fetches all of it.

**Locks.** Segments get a compliance lock (`ledger_lock`), the tail a day's. Opening
never shortens a lock: ARK refuses that anyway, and Haven asks only for a longer
one. A locked record cannot be forgotten, and neither can the chunks it lists.
Segments are never let go after their lock: the set has no keep rules. A tail
record forgotten before a segment held it (only someone with the cluster token can
do that once its day is up) leaves a gap, and the ledger refuses to open.

A ledger opened to be read (`ReadOnly`, as `haven-server ledger` does) sets no
policy and refuses appends.

### What it does not stop

- **The control plane's key.** Whoever holds `ledger.key` can sign records. Nothing
  after the last record vouches for it but its signature, so with the key a last
  record could be replaced before it is anchored somewhere else (in VEIL, as
  Rewind's chain is); that is a later part.
- **A writer with the cluster token** can still add records to a ledger's tail,
  which then refuses to open: a denial of service, loud, not silent. They cannot
  erase or change what is locked. Haven's agents do not hold the token (see
  [snapshots](snapshots.md)); the control plane does.

## How it was checked

- `ledger`: records read back from the backend the same, byte for byte; evidence
  fetched and checked; a record signed by another key, or not at all, refused even
  when it fits the chain; a changed last record refused by its signature; a ledger
  opened with the public key alone read and not appended to; a fork (two writers committing the same place), a gap, a
  changed body, a record of another asset, evidence dropped or added, records
  swapped: all refused. A second writer that is behind is turned away and can append
  once it has read the ledger again. The clock going back is clamped. Twelve
  non-canonical spellings of a valid line are refused.
- The same against an ARK cluster in the test process (`internal/arktest`): a
  ledger written by one process is reopened by another from the catalog alone, with
  a storage node down; records are locked and cannot be forgotten; a race between two
  writers leaves a fork that is refused; foreign backups in the sets are refused,
  each with its own reason; segments take over from the tail, by count and by age,
  and read the same alone; a tail record forgotten too soon stops the ledger.
- `asset`: defaults, every check, exclusions, durations, the registry across a
  restart, cycles, recovery order, and files that are wrong.
- Fuzzers on the line parser (whatever parses encodes back to the same bytes) and on
  the manifest reader.
- Planted bugs: each check above, removed in turn, makes a test fail.
