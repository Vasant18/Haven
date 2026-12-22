# Haven

Clean recovery for hosts that have been hit by ransomware, built on [ARK](https://github.com/Vasant18/ARK).

Haven takes snapshots of a host into ARK, reads them back from ARK (never from the host) to decide when the damage started, and rebuilds the newest tree that was provably clean. Code decides, a model explains, a person approves.

![Architecture](docs/diagrams/haven-architecture.svg)

![One incident, snapshot by snapshot](docs/diagrams/haven-recovery-timeline.svg)

- [DESIGN.md](DESIGN.md): what each piece does, the detection rules, the recovery plan, the threat model.
- [PROGRESS.md](PROGRESS.md): which parts are built, and how each was checked.
- [docs/ledger.md](docs/ledger.md): the ledger and the asset model.
- [docs/diagrams](docs/diagrams): PlantUML sources and renders (components, snapshot flow, incident states, ledger model, recovery flow) and the two Excalidraw diagrams above.
- [tools](tools): the scripts that render the diagrams through the PlantUML and Excalidraw MCP servers (`python3 tools/plantuml.py`, `python3 tools/excalidraw.py`; needs `npx`).

## Building and testing

Go 1.27, the standard library and [ARK](https://github.com/Vasant18/ARK), which is
expected in a directory beside this one (`../ark`, see `go.mod`).

```
go test ./...
```

The tests start an ARK cluster inside the test process; nothing listens on a fixed port.
