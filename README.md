# Haven

Clean recovery for hosts that have been hit by ransomware, built on [ARK](https://github.com/Vasant18/ARK).

Haven takes snapshots of a host into ARK, reads them back from ARK (never from the host) to decide when the damage started, and rebuilds the newest tree that was provably clean. Code decides, a model explains, a person approves.

![Architecture](docs/diagrams/haven-architecture.svg)

![One incident, snapshot by snapshot](docs/diagrams/haven-recovery-timeline.svg)

- [DESIGN.md](DESIGN.md): what each piece does, the detection rules, the recovery plan, the threat model.
- [PROGRESS.md](PROGRESS.md): which parts are built, and how each was checked.
- [docs/ledger.md](docs/ledger.md): the ledger and the asset model.
- [docs/snapshots.md](docs/snapshots.md): the agent, the sensor's report, canaries, and the schedule.
- [docs/analyzer.md](docs/analyzer.md): how a snapshot is judged, the rules and their baselines.
- [docs/evaluation.md](docs/evaluation.md): every attack and every noise on four workloads, and what was caught when.
- [docs/isolation.md](docs/isolation.md): what is locked when a snapshot is not judged clean.
- [docs/plan.md](docs/plan.md): where an incident began, the clean point, and the plan that keeps honest work.
- [docs/recovery.md](docs/recovery.md): approval, the clean room, verification and the cutover.
- [docs/interfaces.md](docs/interfaces.md): the API, the `haven` command and the web page.
- [docs/investigator.md](docs/investigator.md): the investigator's MCP server, its account, and the incident report.
- [docs/numbers.md](docs/numbers.md): what was measured, how fast it runs, and how it was hardened.
- [RUNNING.md](RUNNING.md): tests, scripts and the ports they use.
- [docs/diagrams](docs/diagrams): PlantUML sources and renders (components, snapshot flow, incident states, ledger model, recovery flow) and the two Excalidraw diagrams above.
- [tools](tools): the scripts that render the diagrams through the PlantUML and Excalidraw MCP servers (`python3 tools/plantuml.py`, `python3 tools/excalidraw.py`; needs `npx`).

## Numbers

From `haven-sim -seeds 3` ([docs/evaluation.md](docs/evaluation.md)): four workloads
(office, developer, photo library, server), twelve attacks, five kinds of honest
work that looks like an attack, three seeds each, every snapshot judged.

- Every attack caught, on every workload and seed: 144 of 144 runs.
- The ten attacks that work at speed: infected at the first snapshot after they
  began.
- Two files an hour, stepping round the canaries: infected at the sixth hour.
  One file an hour, below every line: infected at the nineteenth to twenty-first,
  with 5 to 13 % of the files encrypted by then.
- No honest work called an attack: 60 runs of noise, none infected; 648 snapshots
  of the workloads left alone, every one clean.
- The recovery planned after each attack: the clean point two snapshots before
  it began (one, in the single cell whose first hour reached no snapshot); no plan holding a single chunk the attack wrote; everything the attack
  destroyed back (photos imported in the margin, with review); and of the honest
  work done since, which restoring the clean point alone would lose, 47 to 75 %
  kept for office, 87 to 99 % for developer, 33 to 50 % for server, and 95 % of
  the photo library's once its new photos are reviewed.
- A snapshot of 2,000 files with 200 changed, judged in 7.5 ms; a plan over 10,000
  files and 30 snapshots in 0.14 s; a clean room of 113 MB written again, verified
  and cut over 3 s after its control plane was killed and restarted. More in
  [docs/numbers.md](docs/numbers.md).

## Building and testing

Go 1.27, the standard library and [ARK](https://github.com/Vasant18/ARK), which is
expected in a directory beside this one (`../ark`, see `go.mod`).

```
go test ./...
```

The tests start an ARK cluster inside the test process; nothing listens on a fixed port.
`scripts/schedule.sh` runs the real binaries end to end (see RUNNING.md).

## Trying it

```
haven-server init -dir cp
haven-server host add -dir cp laptop        # the agent's token, shown once
haven-server asset put -dir cp docs.json    # {"name":"docs","host":"laptop","path":"/home/me/docs"}
ARK_META=… ARK_TOKEN=… ARK_PUT_TOKEN=… haven-server run -dir cp   # the one holder of ARK's token
HAVEN_TOKEN=… haven-agent -host laptop -state ~/.haven-agent      # needs nothing of ARK's
haven-server ledger -dir cp -verify docs    # what the control plane has recorded
haven-server operator add -dir cp alice    # a person who may approve recoveries
HAVEN_OPERATOR_TOKEN=… haven assets         # or http://127.0.0.1:17800/ in a browser
haven plan docs                             # after an incident: a plan, which restores nothing
haven approve docs SEQ CODE                 # the code is in the plan
haven report docs                           # the incident report
haven-server reader add -dir cp investigator   # for haven-mcp, an investigator's MCP server
```
