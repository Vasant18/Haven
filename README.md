# Haven

Clean recovery for hosts hit by ransomware, built on [ARK](https://github.com/Vasant18/ARK):
back to the last trustworthy state, keeping the honest work done since.

## One incident

Haven's agent snapshots a folder into ARK every hour. At 06:00 the analyzer,
reading the snapshot from ARK, finds a canary file changed and documents turned
random: **infected**. That snapshot and the 48 before it are locked at once, so
retention cannot take what a recovery needs.

Haven walks back to where the attack began and picks the **clean point**: the
newest snapshot judged clean a margin before it, 04:00. The plan starts there and
lays over it every later version of every file whose chunks the evidence vouches
for. The attack's writes are left out; the morning's honest edits stay. New
photos, archives and programs wait for a person to look.

An operator approves with the code printed in the plan. The agent writes the tree
into a **clean room** beside the folder, reads it back, and runs the host's
scanner; the analyzer judges it against the clean point. Only then does the agent
swap it in, keeping the replaced tree as evidence.

![One incident, snapshot by snapshot](docs/diagrams/haven-recovery-timeline.svg)

## Why the result can be trusted

- **The host is not believed.** Verdicts come from the bytes ARK holds, never
  from what the agent reports.
- **The agent cannot erase history.** It holds a put-only ARK token; the control
  plane checks each snapshot's manifest and commits it.
- **Every decision is evidence.** Snapshots, verdicts, plans, approvals and
  recovery steps are records signed by the control plane, hash-chained, and kept
  in locked ARK sets with what was measured.
- **Code decides, a model may explain, a person approves.** An investigator agent
  can read an incident over MCP and write an account; the report keeps it apart
  from the ledger's facts.

![Haven's architecture](docs/diagrams/haven-architecture.svg)

## Evidence

`haven-sim -seeds 3`: four workloads, twelve attacks, five kinds of honest work
that looks like an attack ([docs/evaluation.md](docs/evaluation.md)).

| | |
|---|---|
| attacks caught | 144 of 144 runs; the slowest, one file an hour, by the 19th to 21st hour |
| honest work called an attack | none in 60 runs of noise and 648 quiet snapshots |
| plans holding a chunk an attack wrote | none |
| honest work kept, beyond restoring the clean point | 47–75 % office, 87–99 % developer, 33–50 % server |

A snapshot of 2,000 files is judged in 7.5 ms; a plan over 10,000 files and 30
snapshots takes 0.14 s ([docs/numbers.md](docs/numbers.md)).

## Try it

```sh
go test ./...              # an ARK cluster inside the test; ARK expected at ../ark
scripts/recovery.sh        # the real binaries, through an attack and a recovery
```

By hand: `haven-server init`, add a host, an asset and an operator, run the server
and `haven-agent`; then `haven plan`, `haven approve`, `haven report`.
[docs/interfaces.md](docs/interfaces.md) has the commands and the web page.

## Not covered

- It does not clean the host. Rebuild a host that may still be the attacker's
  before recovering onto it.
- Slow, careful attacks are caught late; attacks that encrypt into text or keep
  photos' headers are not in the evaluation.
- Owners are not restored, only modes.

[DESIGN.md](DESIGN.md) · [docs](docs) · [RUNNING.md](RUNNING.md) · [Diagrams](docs/diagrams) · MIT
