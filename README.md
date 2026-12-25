# Haven

**Ransomware recovery from the backups you already have.** Haven watches the backups
of a file server, tells you which of them can be trusted, and brings the server back
from the last clean one, keeping the honest work done since.

After a ransomware attack the question is never "do we have backups?" but "which one
is from before it began, and what do we lose by restoring it?" Haven answers that with
code and shows its evidence, lets a model explain it if you want one to, and lets only
a person approve the restore. It is for the person at a small or mid-size company who
has to answer "if we were hit tonight, how fast could we be back?", and who runs a file
server, a NAS or a few shared folders.

Haven keeps its backups in [ARK](https://github.com/Vasant18/ARK), a store that
ransomware or a stolen password cannot wipe, so you run three things: an ARK cluster, one
Haven control plane, and a small agent on each machine you protect.

> **Early release (v0.1).** Built and tested hard (see [Measured results](#measured-results)),
> not yet audited. It speaks plain HTTP, so run it on a private network or in a VPN
> ([Security model](#security-model)).

![Haven between your hosts, ARK and your people](docs/diagrams/haven-overview.png)

## What you get

- **Detection from the data, not from the host.** Every snapshot is judged from the bytes
  ARK holds: files turned random, files renamed and rewritten, wiped, partly encrypted,
  ransom notes, and canary files that move. A compromised host cannot say it is fine.
- **A clean point you can defend.** Haven finds where the attack began (not only where it
  showed), and picks the newest snapshot that was clean a margin before it.
- **A restore that keeps the honest work.** The plan starts from the clean point and lays
  over it every later version whose contents the evidence vouches for. The attack's
  writes are left out; this morning's edits stay.
- **Nothing happens without a person.** One or more operators approve a plan with the code
  it prints. The agent writes the tree into a clean room beside the folder, reads it
  back, runs your scanner, and only then swaps it in, keeping the replaced tree.
- **Evidence that cannot be rewritten.** Snapshots, verdicts, plans, approvals and recovery
  steps are signed records in a hash chain, kept in locked ARK sets.
- **An assistant that can look but not touch.** An AI investigator can read an incident
  over MCP and write an account, kept apart from the ledger's facts.

## How you would use it

**Day 1: protect a file server.** Start an ARK cluster, run `haven-server` on a small
machine that is not the file server, register the file server's folder as an asset, and
start `haven-agent` there:

```
$ haven-server init -dir /var/lib/haven
$ haven-server host add -dir /var/lib/haven fileserver   # prints a token, once
$ haven-server asset put -dir /var/lib/haven docs.json   # /data/docs on the host "fileserver"
$ systemctl enable --now haven-server haven-agent
$ haven assets
ASSET  HOST        PATH        VERDICT  SCORE  NEWEST               INCIDENT  RECOVERY
docs   fileserver  /data/docs  clean    0      2026-12-25 06:37:31  -         -
```

Within a minute there is a first snapshot, canary files planted among your real ones (8
by default, 4 in the demo below), and a clean verdict, "while learning" the folder's usual
change. [docs/deploy.md](docs/deploy.md) has a whole set-up for a 50-person company.

**Day 30: live with it.** A check script exits non-zero on a suspect verdict or an open
incident, for cron or your monitoring. Tune an asset's `sensitivity` once a few weeks of
verdicts have shown what is normal. A false alarm, say an editor that re-exported a whole
photo library, is dismissed with `haven dismiss` and a reason; its snapshots are held 14
days, not three years. Once a quarter, run a restore drill on a throwaway asset so the first
real recovery is not the first ([docs/operate.md](docs/operate.md)).

**The bad day.** Ransomware encrypts two documents and one canary and drops a note.
Within one snapshot:

```
$ haven assets
ASSET  HOST        PATH        VERDICT   SCORE  NEWEST               INCIDENT  RECOVERY
docs   fileserver  /data/docs  infected  100    2026-12-25 06:47:33  open      -
$ haven timeline docs
   14  2026-12-25 06:47:33  verdict    judged infected, score 100
                            - canary (100 points): 1 of the canaries changed, moved or gone
                            - encrypt-in-place (43 points): 3 files rewritten with contents that are random
   15  2026-12-25 06:47:33  isolation  isolated: 4 snapshots held until 2027-01-08
   16  2026-12-25 06:47:33  incident   incident open
                            - the clean point is snapshot 1, the newest judged clean at least the margin (2 snapshots) before the onset
```

You read the plan, which restores nothing until you approve it:

```
$ haven plan docs
plan 17, made 2026-12-25 06:49:24, from the clean point a55a12e1ba01...
  10 files restored; 3 taken from after the clean point; 0 put back; 0 waiting for review

  ACTION    FILE                WHY
  base      !!payroll-old.rtf   a canary: put back as it was planted
  left-out  README_DECRYPT.txt  holds a ransom note, in snapshot 3
  later     minutes.txt         changed in snapshot 3, every chunk vouched for
  later     notes.txt           changed in snapshot 2, every chunk vouched for
  base      reports/q1.txt      turned random in snapshot 3
  later     reports/q3.txt      changed in snapshot 2, every chunk vouched for

  approve with: haven approve docs 17 3lvx4vfy   (0 of 1 approvals)
```

The encrypted files come back from the clean point, the edits made before the attack and
the file written during it are kept, and the ransom note is left out. Approve it, and
Haven does the rest:

```
$ haven approve docs 17 3lvx4vfy
approved: 1 of 1 approvals
$ haven recovery docs
  verified   the analyzer: clean, score 0
             read back as the tree, and judged clean against the clean point
  cut-over   the clean room is the target; the tree it replaced is kept at /data/.docs.haven-old-bd48926c039b9947
```

The next snapshot is judged clean, the incident closes, and the ledger verifies.

## Quick start

You need Docker. This runs ARK's three nodes, the Haven control plane and an agent on
one machine, with a pretend file server, and takes about eight minutes, most of it
waiting for the one-minute snapshots.

```sh
git clone https://github.com/Vasant18/Haven && cd Haven
export COMPOSE_PROGRESS=quiet
docker compose up -d --build            # about a minute the first time
docker compose run --rm haven assets    # clean, after the first snapshot (about half a minute)
sh examples/demo-isolation.sh           # the agent container holds only its own token
docker compose run --rm work            # pretend office work...
sleep 70; docker compose run --rm work  # ...recorded in a snapshot each time
sleep 70
docker compose run --rm attack          # pretend ransomware in the data volume
sleep 70; docker compose run --rm haven assets      # infected, incident open

docker compose run --rm haven plan docs             # ends with the approve command and its code
docker compose run --rm haven approve docs PLAN CODE
docker compose run --rm haven recovery docs         # until it says cut-over
docker compose --profile tools down -v              # remove everything
```

Everything is on `127.0.0.1` (control plane `18060`, ARK's nodes `18061` to `18063`). The
tokens in the Compose file are public: never use them for anything real.

The agent container stands in for a protected host that an attacker may own, so it holds
its own token and nothing else; the operator's and reader's tokens, ARK's token and the
signing key live in other containers, and each ARK node holds only its own private keys.
`examples/demo-isolation.sh` checks all of it, for example that the agent's token is refused:

```
  ok: the operator's and reader's token file does not exist in the agent container
  ok: the agent's token is refused as an operator's: it cannot read the assets or approve a recovery
```

## How it works

### A snapshot, from the agent to a verdict

![One snapshot, from the agent to a verdict](docs/diagrams/haven-snapshot.png)

The agent asks the control plane for work and is handed a task: which asset, which canary
files to plant, which ARK nodes to use, and a **put-only token** that can send chunks and
ask whether one is held, and nothing else. It walks the folder, skips files whose size,
mode, times and inode have not changed (a file's change time is one a program cannot set
back, so ransomware that restores the modification time is still seen), and sends the new
chunks to ARK. It returns the manifest of the snapshot and what it saw.

The control plane never believes that report. It checks that the manifest hashes to the
snapshot named and that ARK holds every chunk it lists, then commits the backup itself,
diffs it against the last manifest, samples the first changed chunk before and after, and
scores the rules. The agent's report is a hint, and a mismatch with ARK is itself a
finding. A snapshot that changed nothing adds no record.

**What the analyzer looks for:** files that turned random (encryption), files renamed with
a new extension and rewritten, mass deletions and rewrites, zeroed or partly encrypted
files, files that lost their format (a JPEG that no longer starts as one), ransom notes
that name a way to pay, and canaries that changed. Compressed data is told from encrypted
data; the thresholds are learned from each folder's own history and never from a snapshot
that fired a rule. Every rule and its limits are in [docs/analyzer.md](docs/analyzer.md).

### An incident, from a verdict to a cutover

![An incident, from the first bad snapshot to a cutover](docs/diagrams/haven-incident.png)

The moment a verdict is not clean, the control plane **isolates** it: the snapshot and the
48 before it are held in ARK for a short hold (14 days), which Haven renews while the
incident is open, so retention cannot take what a recovery needs. A recovery keeps them a
year as evidence; a dismissal lets the hold lapse. It then walks back to the **onset**, where the attack began even if it did not show
until later, and takes the **clean point**: the newest snapshot judged clean at least a
margin earlier. The **plan** starts there and adds every later version of every file
whose chunks the evidence vouches for. New photos, archives and programs wait for a
person to look.

A recovery needs as many different operators as the asset asks for (one to five), each
with the plan's code, which shows they read this plan and not another. Only then does the
agent write the clean room, read it back, hash it against the plan, run your scanner, and
let the analyzer judge it. The cutover is two renames, so killed at any point there is the
old tree or the new one. [docs/recovery.md](docs/recovery.md) has the steps and what was
killed to prove it.

### Who can do what

![Who holds which credential, and what each can do](docs/diagrams/haven-trust.png)

The host is the part an attacker is most likely to own, so it holds the least: its own
token, which can ask for its own work and report, and a put-only ARK token for one task at a
time. It cannot read, list or forget a backup, cannot reach ARK's catalog, cannot approve,
and cannot write a verdict. The control plane alone holds ARK's cluster token and signs
the ledger. People use their own tokens: operators plan and approve, readers read and
give an account.

## What is in it

| Capability | Status |
|---|---|
| Scheduled snapshots into ARK with a put-only token, a change-time cache, canaries | ready |
| Detection rules scored against each asset's own history | ready |
| Isolation, onset, clean point and a hybrid plan that keeps honest work | ready |
| Approval by one to five operators; clean room, verify, cutover that survives a kill | ready |
| A renewable isolation hold; dismissing a false alarm, with the same approvals | ready |
| Signed, hash-chained ledger in locked ARK sets | ready |
| `haven` command, a web page, `haven-sim` evaluation | ready |
| Investigator over MCP (`haven-mcp`) and an incident report | early: tested with a scripted client, not a real model |
| Alerts, metrics, TLS, per-asset roles, a standby ([roadmap](docs/roadmap.md)) | planned |

## Configuration

An asset is a JSON file. These are the settings people change; every one, with its
limits, is in [docs/configure.md](docs/configure.md).

```json
{ "name": "files", "host": "files", "path": "/srv/files",
  "policy": { "every": "1h", "approvals": 2, "sensitivity": "normal", "exclude": ["tmp", "*.iso"] } }
```

| Setting | Default | What it does |
|---|---|---|
| `every` | `1h` | Time between snapshots (at least `1m`) |
| `lock` | `720h` | How long a snapshot is locked against being forgotten |
| `approvals` | 1 | How many different operators must approve a recovery or a dismissal (1 to 5) |
| `isolation_hold` | `336h` | How long an incident's snapshots are held; renewed while it is open (`24h` to `8760h`) |
| `sensitivity` | `normal` | `low`, `normal` or `high`: how readily the rules fire |
| `canaries` | 8 | Decoy files planted and watched |
| `margin` | 2 snapshots | How far before the onset the clean point is taken |
| `exclude` | none | Globs of paths not snapshotted (caches, build output) |

## Running it for real

- **What runs where:** an ARK cluster of three or more nodes on separate machines or
  sites; `haven-server` on its own small machine, never the file server; `haven-agent`
  on every host you protect; people use `haven` and the web page.
- **Install:** release tarballs for Linux and macOS (amd64 and arm64) with checksums, a
  container image, or `go install`. Every program answers `--version`.
- **Size it:** ARK stores every chunk three times, so plan three times your data plus the
  changes you keep. The agent reads only what changed; the control plane judges a
  2,000-file snapshot in milliseconds.
- **Back up the control plane's directory.** It holds the key that signs the ledger and
  is not in ARK ([docs/operate.md](docs/operate.md#backing-up-the-control-plane)).
- **Watch it:** `examples/check.sh` for cron, `GET /v1/health`, `haven assets`.

Set-up with systemd units: [docs/deploy.md](docs/deploy.md). Day-to-day, the bad day, a restore drill: [docs/operate.md](docs/operate.md).

## Security model

**Built to withstand:** ransomware on the host; the same with root and the agent's
credentials, trying to fake a clean report, approve a recovery, change a verdict, or erase
the evidence; slow attackers; a poisoned baseline; a file name that talks to the
investigator; a stolen ARK token. The table is in [DESIGN.md](DESIGN.md#threat-model).
Every endpoint was tried with every credential, the parsers were fuzzed, and the agent and
the control plane were killed mid-upload, mid-clean-room and mid-recovery.

**Not covered, stated plainly:**

- Traffic is not encrypted: plain HTTP with bearer tokens. Use a private network, a VPN or a TLS proxy.
- Haven restores files; it does not clean a machine. Rebuild a host that may still be the attacker's.
- A compromised control plane can approve its own plans: give it its own host and two approvers.
- A slow, careful attack is caught late, and attacks that encrypt into text or keep photo
  headers are not in the evaluation.
- An operator can dismiss a real attack, or teach the baseline an attack's pattern. A
  dismissal takes a recovery's approvals, from operators' tokens only, and never while a
  recovery is under way; a canary or a ransom note is never taught. A host cannot dismiss.

[SECURITY.md](SECURITY.md) says how to report a problem.

## Measured results

`haven-sim -seeds 3` runs four workloads, twelve attacks and five kinds of honest work
that looks like an attack ([docs/evaluation.md](docs/evaluation.md)).

| | |
|---|---|
| Attack runs caught | 144 of 144 |
| Ten attacks at full speed | caught at the first snapshot after they began |
| One file an hour, below every line | caught on the 19th to 21st snapshot, 5 to 13 % of files encrypted |
| Honest work called an attack | none in 60 noise runs and 648 quiet snapshots |
| Plans holding a chunk an attack wrote | none |
| Honest work kept beyond restoring the clean point | 47 to 75 % office, 87 to 99 % developer, 33 to 50 % server |

A 2,000-file snapshot is judged in 7.5 ms and a plan over 10,000 files in 0.14 s, on an
Apple M2 laptop with ARK on loopback ([docs/numbers.md](docs/numbers.md)). The scenarios
were written by the same people as the rules: read these as a regression suite, not a
promise about your files.

## Works with

- **ARK** keeps everything Haven stores: the backups and the ledgers, locked so nothing
  can be erased. Haven is its main customer.
- **An MCP client**: the investigator is any one, a [WAYNE](https://github.com/Vasant18/Wayne)
  agent for example, running `haven-mcp` with a reader's token.
- **Your antivirus and monitoring**: `haven-agent -scanner` runs a program of yours over
  every clean room; `examples/check.sh` turns the verdicts into an exit code.

## Status and support

Version 0.1: working end to end, early, unaudited; known gaps in the [roadmap](docs/roadmap.md).
Report vulnerabilities privately ([SECURITY.md](SECURITY.md)). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md). Licence: MIT.

[Deploying](docs/deploy.md) · [Configuring](docs/configure.md) · [Operating](docs/operate.md) ·
[How it was built and checked](DESIGN.md) · [All docs](docs) · [Changelog](CHANGELOG.md)
