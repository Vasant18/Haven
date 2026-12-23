# Haven

Clean recovery for hosts hit by ransomware, built on [ARK](https://github.com/Vasant18/ARK).

Haven snapshots a host's directories into ARK and judges every snapshot from the
bytes ARK holds, never from what the host says. When an attack shows, it finds
where the attack began and the newest snapshot that can be trusted, and plans a
recovery that keeps the honest work done since. A person approves it. The agent
writes the plan into a clean room beside the target, the control plane checks
it, and the agent swaps it in, keeping the old tree as evidence. Code decides, a
model may explain, a person approves.

![Architecture](docs/diagrams/haven-architecture.svg)

## How it works

- **The agent holds no ARK credential.** Each task brings the storage nodes and a
  put-only token: the agent can store chunks and nothing else. It sends the
  snapshot's manifest back, and the control plane, the one holder of ARK's token,
  checks it and commits it.
- **The analyzer reads ARK.** It diffs each snapshot's manifest against the one
  before, samples the chunks that changed, and asks whether they turned random,
  lost their format, were zeroed or partly encrypted, whether a ransom note
  appeared or a canary changed. Ten rules score that against the asset's own clean
  history, and the verdict is clean, suspect or infected.
- **The ledger is evidence.** Every snapshot, verdict, isolation, incident, plan,
  approval and recovery step is a record, signed by the control plane, chained to
  the one before, and kept in a locked ARK set with what was measured.
- **A snapshot not judged clean is isolated**: it and the 48 before it are locked
  for years, so retention cannot take what a recovery needs.
- **The plan keeps honest work.** From the clean point (the newest snapshot judged
  clean a margin before the attack began) it goes forward through every later
  version of every file and takes those whose every chunk the evidence vouches
  for. What it cannot vouch for stays at the clean point; new photos, archives and
  programs wait for a person.
- **Recovery is a clean room.** Once enough operators approve with the plan's
  code, the agent writes the tree beside the target from chunks the control plane
  hands out, reads it back, and runs the host's scanner over it. The analyzer
  judges the tree against the clean point. Only then does the agent cut over, by
  two renames, keeping the tree it replaced.
- **An investigator can explain.** A WAYNE agent, over `haven-mcp` and a reader's
  token, reads the incident and gives an account. The incident report keeps the
  ledger's facts and the model's account apart.

![One incident, snapshot by snapshot](docs/diagrams/haven-recovery-timeline.svg)

### More diagrams

| | |
|---|---|
| [The pieces, and who talks to whom](docs/diagrams/components.svg) | ![](docs/diagrams/components.svg) |
| [A snapshot: taken, committed, judged](docs/diagrams/snapshot-flow.svg) | ![](docs/diagrams/snapshot-flow.svg) |
| [A recovery: plan, approve, clean room, verify, cut over](docs/diagrams/recovery-flow.svg) | ![](docs/diagrams/recovery-flow.svg) |
| [A snapshot's verdict, and a recovery's steps](docs/diagrams/incident-states.svg) | ![](docs/diagrams/incident-states.svg) |
| [The ledger's records](docs/diagrams/ledger-model.svg) | ![](docs/diagrams/ledger-model.svg) |

The PlantUML sources and the Excalidraw files are beside the renders in
[docs/diagrams](docs/diagrams), and [tools](tools) draws them through the
PlantUML and Excalidraw MCP servers (`python3 tools/plantuml.py`,
`python3 tools/excalidraw.py`; both need `npx`).

## Numbers

From `haven-sim -seeds 3` ([docs/evaluation.md](docs/evaluation.md)): four
workloads (office, developer, photo library, server), twelve attacks, five kinds
of honest work that looks like an attack, three seeds each.

- **Every attack caught**: 144 of 144 runs. The ten fast attacks at the first
  snapshot after they began; two files an hour, stepping round the canaries, at
  the sixth hour; one file an hour, below every line, at the nineteenth to
  twenty-first, with 5 to 13 % of the files encrypted by then.
- **No honest work called an attack**: 60 runs of noise, none infected; 648
  snapshots of the workloads left alone, every one clean.
- **No plan holds a chunk an attack wrote**, and every file the attack destroyed
  comes back (photos imported in the margin, after review).
- **Honest work kept**, which restoring the clean point alone would lose: 47 to
  75 % for the office, 87 to 99 % for the developer, 33 to 50 % for the server,
  and 95 % of the photo library's once its new photos are reviewed.
- **Fast enough**: a snapshot of 2,000 files with 200 changed judged in 7.5 ms; a
  plan over 10,000 files and 30 snapshots in 0.14 s; a clean room of 113 MB
  written again, verified and cut over 3 s after its control plane was killed and
  restarted. More in [docs/numbers.md](docs/numbers.md).

## What is in it

| Package | What it does |
|---|---|
| `agent`, `cmd/haven-agent` | runs on the protected host: snapshots, clean rooms, cutovers |
| `snapshot`, `canary` | a directory walked into ARK with a stat cache; canaries planted and found |
| `restore` | a clean room written through ARK's restore, read back, and cut over |
| `server`, `cmd/haven-server` | the control plane: schedule, agent API, analysis, isolation, incidents, plans, recovery, the API and the web page |
| `analyze`, `measure` | the verdict on a snapshot, and the measures of a sample |
| `plan` | the incident, its onset and clean point, and the plan |
| `ledger`, `entry` | the signed, chained ledger kept in ARK, and what its records say |
| `asset` | assets, their policies, and the registry |
| `api`, `cmd/haven` | the API for people, and the command line |
| `investigator`, `cmd/haven-mcp`, `report` | the investigator's MCP server, and the incident report |
| `sim`, `cmd/haven-sim` | the workloads, attacks and noise, and the evaluation |
| `cluster`, `internal/arktest` | ARK as Haven uses it, and an ARK cluster inside a test |

## Building and testing

Go 1.27, the standard library and [ARK](https://github.com/Vasant18/ARK), which is
expected in a directory beside this one (`../ark`, see `go.mod`).

```
go test ./...           # an ARK cluster inside the test process; no fixed ports
go test -short ./...    # without the evaluation's matrix
scripts/recovery.sh     # the real binaries, through an attack and a recovery
```

[RUNNING.md](RUNNING.md) lists every test, script, fuzzer and benchmark, and the
ports the scripts use.

## Trying it

```
haven-server init -dir cp
haven-server host add -dir cp laptop          # the agent's token, shown once
haven-server asset put -dir cp docs.json      # {"name":"docs","host":"laptop","path":"/home/me/docs"}
haven-server operator add -dir cp alice       # a person who may approve recoveries
ARK_META=… ARK_TOKEN=… ARK_PUT_TOKEN=… haven-server run -dir cp
HAVEN_TOKEN=… haven-agent -host laptop -state ~/.haven-agent

HAVEN_OPERATOR_TOKEN=… haven assets           # or http://127.0.0.1:17800/ in a browser
haven plan docs                               # after an incident: a plan, which restores nothing
haven approve docs SEQ CODE                   # the code is in the plan
haven recovery docs
haven report docs                             # the incident report
haven-server ledger -dir cp -verify docs      # every record, checked
```

## What it does not do

- **It does not clean the host.** A clean room is as clean as the host it is
  written on: rebuild a host that may still be the attacker's before recovering
  onto it.
- **Slow, careful attacks can stay under the rules.** One file an hour is caught,
  but late; an attack that encrypts into text, or keeps photos' headers, is not
  in the evaluation. [docs/analyzer.md](docs/analyzer.md) says what the analyzer
  cannot see.
- **Owners are not restored**, only modes: ARK's manifests do not keep owners.
- **The swap is two renames**, so the target is briefly not there between them;
  the cutover, run again, finishes it.
- **The web page has been tested under a stand-in for a browser, and the
  investigator with scripted clients**, not by a person clicking through it or a
  model doing the work.

## Documentation

- [DESIGN.md](DESIGN.md): what each piece does, the threat model, and the design choices.
- [PROGRESS.md](PROGRESS.md): each part, and how it was checked.
- [docs/ledger.md](docs/ledger.md): the ledger and the asset model.
- [docs/snapshots.md](docs/snapshots.md): the agent, the sensor's report, canaries and the schedule.
- [docs/analyzer.md](docs/analyzer.md): how a snapshot is judged, the rules and their baselines.
- [docs/evaluation.md](docs/evaluation.md): every attack and every noise on four workloads.
- [docs/isolation.md](docs/isolation.md): what is locked when a snapshot is not judged clean.
- [docs/plan.md](docs/plan.md): the incident, the clean point, and the plan.
- [docs/recovery.md](docs/recovery.md): approval, the clean room, verification and the cutover.
- [docs/interfaces.md](docs/interfaces.md): the API, the `haven` command and the web page.
- [docs/investigator.md](docs/investigator.md): the investigator's MCP server, its account and the report.
- [docs/numbers.md](docs/numbers.md): what was measured, how fast it runs, and how it was hardened.

## License

MIT, in [LICENSE](LICENSE).
