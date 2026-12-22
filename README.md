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
- [RUNNING.md](RUNNING.md): tests, scripts and the ports they use.
- [docs/diagrams](docs/diagrams): PlantUML sources and renders (components, snapshot flow, incident states, ledger model, recovery flow) and the two Excalidraw diagrams above.
- [tools](tools): the scripts that render the diagrams through the PlantUML and Excalidraw MCP servers (`python3 tools/plantuml.py`, `python3 tools/excalidraw.py`; needs `npx`).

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
```
